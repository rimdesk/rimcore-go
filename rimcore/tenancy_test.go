package rimcore

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"connectrpc.com/connect"
	"github.com/beego/beego/v2/core/logs"
	"google.golang.org/protobuf/types/known/emptypb"
)

type fakeMembership struct {
	members map[string]bool // tenantID -> member
	err     error
	calls   int
	auth    string
}

func (f *fakeMembership) IsMember(ctx context.Context, authorization, tenantID string) (bool, error) {
	f.calls++
	f.auth = authorization
	if f.err != nil {
		return false, f.err
	}
	return f.members[tenantID], nil
}

func newTenancyMiddleware(mode TenancyMode, checker MembershipChecker) *grpcAuthMiddleware {
	return &grpcAuthMiddleware{loggR: logs.NewLogger(), tenancyMode: mode, membership: newCachingChecker(checker)}
}

// callTenant runs the tenant interceptor for a request naming tenantID, with the
// given claims in context (nil means a public route), and reports the error and
// the tenant id the handler saw.
func callTenant(m *grpcAuthMiddleware, claims *UserAuthClaims, tenantID string) (string, error) {
	ctx := context.Background()
	if claims != nil {
		ctx = context.WithValue(ctx, ContextKeyUser, claims)
	}
	req := connect.NewRequest(&emptypb.Empty{})
	req.Header().Set("Authorization", "Bearer user-token")
	if tenantID != "" {
		req.Header().Set(XTenantKey, tenantID)
	}
	var seen string
	handler := m.UnaryTenantInterceptor()(func(ctx context.Context, req connect.AnyRequest) (connect.AnyResponse, error) {
		seen, _ = ctx.Value(XTenantKey).(string)
		return connect.NewResponse(&emptypb.Empty{}), nil
	})
	_, err := handler(ctx, req)
	return seen, err
}

var alice = &UserAuthClaims{Id: "alice", PreferredUsername: "alice"}

func TestTenantInterceptorEnforce(t *testing.T) {
	checker := &fakeMembership{members: map[string]bool{"tenant-a": true}}
	m := newTenancyMiddleware(TenancyModeEnforce, checker)

	seen, err := callTenant(m, alice, "tenant-a")
	if err != nil || seen != "tenant-a" {
		t.Fatalf("member should pass, got seen=%q err=%v", seen, err)
	}
	if checker.auth != "Bearer user-token" {
		t.Fatalf("caller token not forwarded, got %q", checker.auth)
	}

	seen, err = callTenant(m, alice, "tenant-b")
	if connect.CodeOf(err) != connect.CodePermissionDenied || seen != "" {
		t.Fatalf("non-member should be denied, got seen=%q err=%v", seen, err)
	}
}

func TestTenantInterceptorMissingHeader(t *testing.T) {
	m := newTenancyMiddleware(TenancyModeEnforce, &fakeMembership{})
	if _, err := callTenant(m, alice, ""); connect.CodeOf(err) != connect.CodeInvalidArgument {
		t.Fatalf("expected InvalidArgument, got %v", err)
	}
}

func TestTenantInterceptorAuditAllowsNonMember(t *testing.T) {
	m := newTenancyMiddleware(TenancyModeAudit, &fakeMembership{err: errors.New("down")})
	if seen, err := callTenant(m, alice, "tenant-b"); err != nil || seen != "tenant-b" {
		t.Fatalf("audit should allow, got seen=%q err=%v", seen, err)
	}
	m = newTenancyMiddleware(TenancyModeAudit, &fakeMembership{})
	if _, err := callTenant(m, alice, "tenant-b"); err != nil {
		t.Fatalf("audit should allow non-member, got %v", err)
	}
}

func TestTenantInterceptorOffSkipsCheck(t *testing.T) {
	checker := &fakeMembership{}
	m := newTenancyMiddleware(TenancyModeOff, checker)
	if _, err := callTenant(m, alice, "tenant-b"); err != nil || checker.calls != 0 {
		t.Fatalf("off should not check, got err=%v calls=%d", err, checker.calls)
	}
}

func TestTenantInterceptorEnforceUnavailable(t *testing.T) {
	m := newTenancyMiddleware(TenancyModeEnforce, &fakeMembership{err: errors.New("down")})
	if _, err := callTenant(m, alice, "tenant-a"); connect.CodeOf(err) != connect.CodeUnavailable {
		t.Fatalf("expected Unavailable, got %v", err)
	}
}

func TestTenantInterceptorSkipsServiceAccountsAndPublicRoutes(t *testing.T) {
	checker := &fakeMembership{}
	m := newTenancyMiddleware(TenancyModeEnforce, checker)
	if _, err := callTenant(m, &UserAuthClaims{Id: "svc", PreferredUsername: "service-account-inventory"}, "tenant-a"); err != nil {
		t.Fatalf("service account should pass, got %v", err)
	}
	if _, err := callTenant(m, nil, "tenant-a"); err != nil {
		t.Fatalf("public route should pass, got %v", err)
	}
	if checker.calls != 0 {
		t.Fatalf("expected no membership calls, got %d", checker.calls)
	}
}

func TestTenantInterceptorCachesPerUserAndTenant(t *testing.T) {
	checker := &fakeMembership{members: map[string]bool{"tenant-a": true}}
	m := newTenancyMiddleware(TenancyModeEnforce, checker)
	now := time.Unix(1000, 0)
	m.membership.now = func() time.Time { return now }

	for i := 0; i < 3; i++ {
		if _, err := callTenant(m, alice, "tenant-a"); err != nil {
			t.Fatal(err)
		}
	}
	if checker.calls != 1 {
		t.Fatalf("expected 1 call while cached, got %d", checker.calls)
	}
	if _, err := callTenant(m, &UserAuthClaims{Id: "bob"}, "tenant-a"); err != nil {
		t.Fatal(err)
	}
	if checker.calls != 2 {
		t.Fatalf("expected a separate entry for another user, got %d calls", checker.calls)
	}

	// Membership revoked: the cached "member" answer lasts at most memberCacheTTL.
	checker.members["tenant-a"] = false
	now = now.Add(memberCacheTTL + time.Second)
	if _, err := callTenant(m, alice, "tenant-a"); connect.CodeOf(err) != connect.CodePermissionDenied {
		t.Fatalf("expected denial after expiry, got %v", err)
	}
}

func TestTenantServiceMembershipCheckerWireFormat(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != checkTenantMembershipProcedure {
			t.Errorf("unexpected path %s", r.URL.Path)
		}
		if r.Header.Get("Authorization") != "Bearer user-token" {
			t.Errorf("missing caller token")
		}
		raw, _ := io.ReadAll(r.Body)
		var body map[string]string
		_ = json.Unmarshal(raw, &body)
		w.Header().Set("Content-Type", "application/json")
		if body["tenantId"] == "tenant-a" {
			_, _ = w.Write([]byte(`{"member":true,"accessType":"TENANT_ACCESS_TYPE_MEMBER","roleId":"r1"}`))
			return
		}
		_, _ = w.Write([]byte(`{}`))
	}))
	defer server.Close()

	checker := NewTenantServiceMembershipChecker(server.URL)
	if member, err := checker.IsMember(context.Background(), "Bearer user-token", "tenant-a"); err != nil || !member {
		t.Fatalf("expected member, got %v %v", member, err)
	}
	if member, err := checker.IsMember(context.Background(), "Bearer user-token", "tenant-b"); err != nil || member {
		t.Fatalf("expected non-member, got %v %v", member, err)
	}
}

func TestMembershipCheckerWithoutURLIsUnavailable(t *testing.T) {
	_, err := NewTenantServiceMembershipChecker("").IsMember(context.Background(), "", "tenant-a")
	if !errors.Is(err, ErrMembershipCheckUnavailable) {
		t.Fatalf("expected ErrMembershipCheckUnavailable, got %v", err)
	}
}

func TestTenancyModeFromEnv(t *testing.T) {
	for value, want := range map[string]TenancyMode{"": TenancyModeEnforce, "off": TenancyModeOff, "AUDIT": TenancyModeAudit, "enforce": TenancyModeEnforce, "junk": TenancyModeEnforce} {
		t.Setenv(envTenancyMode, value)
		if got := TenancyModeFromEnv(); got != want {
			t.Fatalf("%q: got %s want %s", value, got, want)
		}
	}
}

func TestGetTenantFallbackUsesOrganizationID(t *testing.T) {
	helper := &contextHelper{}
	withOrg := func(raw string) context.Context {
		claims := &UserAuthClaims{}
		if err := json.Unmarshal([]byte(`{"organization":`+raw+`}`), claims); err != nil {
			t.Fatal(err)
		}
		return context.WithValue(context.Background(), ContextKeyUser, claims)
	}
	got, err := helper.GetTenant(withOrg(`{"acme-ltd":{"id":"0d2f7c1e-1111-4222-8333-944455556666"}}`))
	if err != nil || got != "0d2f7c1e-1111-4222-8333-944455556666" {
		t.Fatalf("expected org id, got %q %v", got, err)
	}
	if got, err := helper.GetTenant(withOrg(`["acme-ltd"]`)); err == nil {
		t.Fatalf("aliases alone must not become a tenant id, got %q", got)
	}
	if _, err := helper.GetTenant(withOrg(`{"a":{"id":"1"},"b":{"id":"2"}}`)); err == nil {
		t.Fatalf("expected error for multiple organizations")
	}
}
