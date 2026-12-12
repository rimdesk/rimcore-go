package rimcore

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"os"
	"strings"
	"sync"
	"time"

	"connectrpc.com/connect"
	"google.golang.org/protobuf/types/known/structpb"
)

// TenancyMode controls the membership check in UnaryTenantInterceptor.
type TenancyMode string

const (
	// TenancyModeOff trusts x-tenant-id as before.
	TenancyModeOff TenancyMode = "off"
	// TenancyModeAudit checks membership and logs would-be denials without blocking.
	TenancyModeAudit TenancyMode = "audit"
	// TenancyModeEnforce denies callers who are not members of the tenant they name.
	TenancyModeEnforce TenancyMode = "enforce"
)

const (
	envTenancyMode = "TENANCY.MODE"
	envTenantURL   = "TENANT.URL"

	checkTenantMembershipProcedure = "/rimdesk.tenant.v1.TenantService/CheckTenantMembership"
	serviceAccountPrefix           = "service-account-"

	memberCacheTTL    = 60 * time.Second
	nonMemberCacheTTL = 5 * time.Second
	maxCacheEntries   = 10000
)

// TenancyModeFromEnv reads TENANCY.MODE. Anything other than off or audit,
// including an unset value, means enforce.
func TenancyModeFromEnv() TenancyMode {
	switch TenancyMode(strings.ToLower(strings.TrimSpace(os.Getenv(envTenancyMode)))) {
	case TenancyModeOff:
		return TenancyModeOff
	case TenancyModeAudit:
		return TenancyModeAudit
	default:
		return TenancyModeEnforce
	}
}

// MembershipChecker answers whether the caller behind authorization is an
// active member (or the owner) of tenantID.
type MembershipChecker interface {
	IsMember(ctx context.Context, authorization, tenantID string) (bool, error)
}

// ErrMembershipCheckUnavailable is returned when membership cannot be verified.
var ErrMembershipCheckUnavailable = errors.New("tenant membership check is unavailable")

// tenantServiceChecker calls TenantService.CheckTenantMembership over Connect
// with JSON, so rimcore needs no generated tenant client.
type tenantServiceChecker struct {
	client *connect.Client[structpb.Struct, structpb.Struct]
}

// NewTenantServiceMembershipChecker returns a checker that asks the tenant
// service at baseURL. With an empty baseURL every check fails as unavailable.
func NewTenantServiceMembershipChecker(baseURL string) MembershipChecker {
	baseURL = strings.TrimRight(strings.TrimSpace(baseURL), "/")
	if baseURL == "" {
		return unavailableChecker{}
	}
	return &tenantServiceChecker{
		client: connect.NewClient[structpb.Struct, structpb.Struct](
			&http.Client{Timeout: 5 * time.Second},
			baseURL+checkTenantMembershipProcedure,
			connect.WithProtoJSON(),
		),
	}
}

func (checker *tenantServiceChecker) IsMember(ctx context.Context, authorization, tenantID string) (bool, error) {
	body, err := structpb.NewStruct(map[string]any{"tenantId": tenantID})
	if err != nil {
		return false, err
	}
	request := connect.NewRequest(body)
	request.Header().Set("Authorization", authorization)
	response, err := checker.client.CallUnary(ctx, request)
	if err != nil {
		return false, fmt.Errorf("%w: %v", ErrMembershipCheckUnavailable, err)
	}
	member, ok := response.Msg.GetFields()["member"]
	return ok && member.GetBoolValue(), nil
}

type unavailableChecker struct{}

func (unavailableChecker) IsMember(context.Context, string, string) (bool, error) {
	return false, fmt.Errorf("%w: %s is not set", ErrMembershipCheckUnavailable, envTenantURL)
}

// cachingChecker keeps answers per (user, tenant) for a short time: members for
// memberCacheTTL, non-members for nonMemberCacheTTL. Errors are not cached.
type cachingChecker struct {
	next    MembershipChecker
	now     func() time.Time
	mu      sync.Mutex
	entries map[string]cacheEntry
}

type cacheEntry struct {
	member  bool
	expires time.Time
}

func newCachingChecker(next MembershipChecker) *cachingChecker {
	return &cachingChecker{next: next, now: time.Now, entries: make(map[string]cacheEntry)}
}

func (checker *cachingChecker) isMember(ctx context.Context, userID, authorization, tenantID string) (bool, error) {
	key := userID + "|" + tenantID
	now := checker.now()
	checker.mu.Lock()
	if entry, ok := checker.entries[key]; ok && now.Before(entry.expires) {
		checker.mu.Unlock()
		return entry.member, nil
	}
	checker.mu.Unlock()

	member, err := checker.next.IsMember(ctx, authorization, tenantID)
	if err != nil {
		return false, err
	}
	ttl := nonMemberCacheTTL
	if member {
		ttl = memberCacheTTL
	}
	checker.mu.Lock()
	if len(checker.entries) >= maxCacheEntries {
		for k, entry := range checker.entries {
			if !now.Before(entry.expires) {
				delete(checker.entries, k)
			}
		}
		if len(checker.entries) >= maxCacheEntries {
			checker.entries = make(map[string]cacheEntry)
		}
	}
	checker.entries[key] = cacheEntry{member: member, expires: now.Add(ttl)}
	checker.mu.Unlock()
	return member, nil
}

// isServiceAccount reports whether the token belongs to a Keycloak service
// account (client credentials), which acts for the platform rather than a user.
func isServiceAccount(claims *UserAuthClaims) bool {
	return claims != nil && strings.HasPrefix(claims.PreferredUsername, serviceAccountPrefix)
}

func claimsFromContext(ctx context.Context) *UserAuthClaims {
	claims, _ := ctx.Value(ContextKeyUser).(*UserAuthClaims)
	return claims
}
