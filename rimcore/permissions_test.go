package rimcore

import (
	"context"
	"errors"
	"testing"

	commonv1 "buf.build/gen/go/rimdesk/common/protocolbuffers/go/rimdesk/common/v1"
	"connectrpc.com/connect"
	"google.golang.org/protobuf/encoding/protowire"
	"google.golang.org/protobuf/types/known/emptypb"
)

type countingSource struct {
	codes map[string][]string // tenant -> codes
	err   error
	calls int
}

func (source *countingSource) MyPermissions(_ context.Context, _ string, tenantID string) ([]string, error) {
	source.calls++
	if source.err != nil {
		return nil, source.err
	}
	return source.codes[tenantID], nil
}

var testPermissions = map[string]*commonv1.Permission{
	"/svc/Read":   {Domain: "inventory", Resource: "item", Action: "read"},
	"/svc/Write":  {Domain: "inventory", Resource: "item", Action: "update"},
	"/svc/System": {Domain: "inventory", Resource: "item", Action: "system"},
	"/svc/Mine":   {Domain: "notification", Resource: "self", Action: "read"},
}

func userCtx(id, username, tenant string) context.Context {
	ctx := context.WithValue(context.Background(), ContextKeyUser, &UserAuthClaims{Id: id, PreferredUsername: username})
	return context.WithValue(ctx, XTenantKey, tenant)
}

func TestPermissionAuthZCheck(t *testing.T) {
	source := &countingSource{codes: map[string][]string{"t1": {"inventory:item:read"}, "t2": {"*:*:*"}}}
	authz := newPermissionAuthZ(source, testPermissions, AuthZModeEnforce, nil)
	cases := []struct {
		name      string
		ctx       context.Context
		procedure string
		want      connect.Code
	}{
		{"holds", userCtx("u1", "alice", "t1"), "/svc/Read", 0},
		{"missing", userCtx("u1", "alice", "t1"), "/svc/Write", connect.CodePermissionDenied},
		{"wildcard", userCtx("u1", "alice", "t2"), "/svc/Write", 0},
		{"system denied to users", userCtx("u1", "alice", "t2"), "/svc/System", connect.CodePermissionDenied},
		{"service account", userCtx("s1", "service-account-tenant", "t1"), "/svc/System", 0},
		{"self is implicit", userCtx("u1", "alice", "t1"), "/svc/Mine", 0},
		{"unannotated", userCtx("u1", "alice", "t2"), "/svc/Other", connect.CodePermissionDenied},
		{"no claims", context.Background(), "/svc/Read", connect.CodeUnauthenticated},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			err := authz.Check(tc.ctx, tc.procedure, "Bearer x")
			if (err == nil && tc.want != 0) || (err != nil && connect.CodeOf(err) != tc.want) {
				t.Fatalf("want %v, got %v", tc.want, err)
			}
		})
	}
}

func TestPermissionAuthZCachesAndInvalidates(t *testing.T) {
	source := &countingSource{codes: map[string][]string{"t1": {"inventory:item:read"}}}
	authz := newPermissionAuthZ(source, testPermissions, AuthZModeEnforce, nil)
	ctx := userCtx("u1", "alice", "t1")
	for i := 0; i < 3; i++ {
		if err := authz.Check(ctx, "/svc/Read", ""); err != nil {
			t.Fatal(err)
		}
	}
	if source.calls != 1 {
		t.Fatalf("expected one lookup, got %d", source.calls)
	}

	// Access says u1's roles changed in t1.
	var payload []byte
	payload = protowire.AppendTag(payload, 1, protowire.BytesType)
	payload = protowire.AppendString(payload, "evt")
	payload = protowire.AppendTag(payload, 2, protowire.BytesType)
	payload = protowire.AppendString(payload, "t1")
	payload = protowire.AppendTag(payload, 3, protowire.BytesType)
	payload = protowire.AppendString(payload, "u1")
	payload = protowire.AppendTag(payload, 5, protowire.VarintType)
	payload = protowire.AppendVarint(payload, 7)
	source.codes["t1"] = []string{"inventory:item:update"}
	authz.HandleAccessEvent(subjectMemberRolesChanged, payload)

	if err := authz.Check(ctx, "/svc/Read", ""); connect.CodeOf(err) != connect.CodePermissionDenied {
		t.Fatalf("expected fresh codes after invalidation, got %v", err)
	}
	if source.calls != 2 {
		t.Fatalf("expected a second lookup, got %d", source.calls)
	}

	// A system role change (empty tenant) drops everything.
	authz.HandleAccessEvent("access.role.updated", nil)
	_ = authz.Check(ctx, "/svc/Write", "")
	if source.calls != 3 {
		t.Fatalf("expected a third lookup, got %d", source.calls)
	}
}

func TestPermissionAuthZModes(t *testing.T) {
	source := &countingSource{err: errors.New("down")}
	ctx := userCtx("u1", "alice", "t1")
	call := func(mode AuthZMode) error {
		interceptor := newPermissionAuthZ(source, testPermissions, mode, nil).UnaryPermissionInterceptor()
		handler := interceptor(func(context.Context, connect.AnyRequest) (connect.AnyResponse, error) { return nil, nil })
		_, err := handler(ctx, &fakeRequest{Request: connect.NewRequest(&emptypb.Empty{}), procedure: "/svc/Read"})
		return err
	}
	if err := call(AuthZModeEnforce); connect.CodeOf(err) != connect.CodeUnavailable {
		t.Fatalf("enforce: expected Unavailable, got %v", err)
	}
	if err := call(AuthZModeAudit); err != nil {
		t.Fatalf("audit should allow, got %v", err)
	}
	if err := call(AuthZModeOff); err != nil {
		t.Fatalf("off should allow, got %v", err)
	}

	// Public routes reach the interceptor without claims and are not checked.
	interceptor := newPermissionAuthZ(source, testPermissions, AuthZModeEnforce, nil).UnaryPermissionInterceptor()
	handler := interceptor(func(context.Context, connect.AnyRequest) (connect.AnyResponse, error) { return nil, nil })
	if _, err := handler(context.Background(), &fakeRequest{Request: connect.NewRequest(&emptypb.Empty{}), procedure: "/svc/Read"}); err != nil {
		t.Fatalf("public route should pass, got %v", err)
	}
}

type fakeRequest struct {
	*connect.Request[emptypb.Empty]
	procedure string
}

func (r *fakeRequest) Spec() connect.Spec { return connect.Spec{Procedure: r.procedure} }
