package scripts_test

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"strings"
	"testing"
	"time"

	auditctx "github.com/project-kessel/parsec/internal/audit"
	"github.com/project-kessel/parsec/internal/httpclient"
	"github.com/project-kessel/parsec/internal/httpfixture"
	luaservices "github.com/project-kessel/parsec/internal/lua"
	"github.com/project-kessel/parsec/internal/trust"
)

const registryAuthURL = "https://container-registry-authorizer.example.com/v1/authentication"

const (
	registryServiceAccountBody = `{"principal":{"type":"registry_service_account","username":"543213|asdf","attributes":{"org_id":"543213"}}}`
	serviceAccessTokenBody     = `{"principal":{"type":"service_access_token","sub":"bf7a56ae-907f-4b96-85fc-4b7c3cee8eee","username":"|service-account-83c9c629-3d7c-468f-83ee-2117c51b0207","attributes":{"org_id":"12510751","client_id":"83c9c629-3d7c-468f-83ee-2117c51b0207","preferred_username":"service-account-83c9c629-3d7c-468f-83ee-2117c51b0207"}}}`
	invalidCredentialsBody     = `{"errors":[{"error":"invalid_credentials"}]}`
)

// registryValidator builds the real validator over the real script, with the
// registry authenticator faked by a single canned response.
func registryValidator(t *testing.T, status int, body string) *trust.CacheableLuaValidator {
	t.Helper()
	return registryValidatorWithConfig(t, map[string]any{
		"registry_url":     registryAuthURL,
		"trust_domain":     "registry.example.com",
		"username_pattern": "^%d*|.+",
	}, status, body)
}

func registryValidatorWithConfig(t *testing.T, cfg map[string]any, status int, body string) *trust.CacheableLuaValidator {
	t.Helper()

	provider := httpfixture.NewFuncProvider(func(req *http.Request) *httpfixture.Fixture {
		if req.Method != http.MethodPost || req.URL.String() != registryAuthURL {
			return nil
		}
		return &httpfixture.Fixture{
			StatusCode: status,
			Headers:    map[string]string{"Content-Type": "application/json"},
			Body:       body,
		}
	})

	client := &http.Client{
		Timeout: 5 * time.Second,
		Transport: httpfixture.NewTransport(httpfixture.TransportConfig{
			Provider: provider,
			Strict:   true,
		}),
	}

	v, err := trust.NewCacheableLuaValidator(
		"registry-auth",
		loadScript(t, "registry_auth.lua"),
		[]trust.CredentialType{trust.CredentialTypeBasicAuth},
		trust.WithLuaConfigSource(luaservices.NewMapConfigSource(cfg)),
		trust.WithLuaHTTP(httpclient.LuaClient{Client: client}),
	)
	if err != nil {
		t.Fatalf("NewCacheableLuaValidator: %v", err)
	}
	return v
}

func registryCredential(username, password string) *trust.BasicAuthCredential {
	return &trust.BasicAuthCredential{Username: username, Password: password}
}

// newRegistryAuditContext returns a context wired to an audit signal
// collector, with the metadata allowlist the registry-auth configs declare.
func newRegistryAuditContext() (context.Context, *auditctx.Collector) {
	collector := auditctx.NewCollector(map[string]bool{
		"dependency_status": true,
		"principal_type":    true,
		"response_body":     true,
	})
	return auditctx.WithReporter(context.Background(), collector), collector
}

// A rejection that reaches CRA must leave an audit trail saying why.
// Without it the script's only output is a bare ErrInvalidToken, which
// cannot distinguish rejected credentials from a misbehaving CRA.
// Asserting on the collector also proves the signals are structurally
// valid: an invalid signal is dropped silently, so a test that only checks
// ErrInvalidToken would pass either way.
func TestRegistryAuth_AuditsRejections(t *testing.T) {
	tests := []struct {
		name           string
		username       string
		status         int
		body           string
		classification string
		reasonCode     string
		principalType  string
		wantBody       bool
	}{
		{
			name: "invalid credentials", username: "543213|asdf", status: 403, body: invalidCredentialsBody,
			classification: "credential_rejected", reasonCode: auditctx.ReasonCredentialInvalid, wantBody: true,
		},
		{
			name: "unauthorized", username: "543213|asdf", status: 401, body: invalidCredentialsBody,
			classification: "credential_rejected", reasonCode: auditctx.ReasonCredentialInvalid, wantBody: true,
		},
		// A CRA outage must not be booked as a bad credential: the
		// dependency-event selector keys on reason_code dependency_failure,
		// so classifying a 5xx as credential_invalid hides the outage behind
		// a flood of apparent authentication failures.
		{
			name: "service unavailable", username: "543213|asdf", status: 503, body: `upstream unavailable`,
			classification: "http_error", reasonCode: auditctx.ReasonDependencyFailure, wantBody: true,
		},
		{
			name: "server error", username: "543213|asdf", status: 500, body: `{}`,
			classification: "http_error", reasonCode: auditctx.ReasonDependencyFailure, wantBody: true,
		},
		{
			name: "bad request", username: "543213|asdf", status: 400, body: `{}`,
			classification: "http_error", reasonCode: auditctx.ReasonDependencyFailure, wantBody: true,
		},
		{
			name: "undecodable body", username: "543213|asdf", status: 200, body: `not json`,
			classification: "decode_error", reasonCode: auditctx.ReasonDependencyFailure, wantBody: true,
		},
		{
			name: "errors alongside a 200", username: "543213|asdf", status: 200, body: invalidCredentialsBody,
			classification: "errors_in_success_response", reasonCode: auditctx.ReasonDependencyFailure, wantBody: true,
		},
		{
			name: "no principal", username: "543213|asdf", status: 200, body: `{}`,
			classification: "invalid_response", reasonCode: auditctx.ReasonDependencyFailure, wantBody: true,
		},
		{
			name: "principal without attributes", username: "543213|asdf", status: 200,
			body:           `{"principal":{"type":"registry_service_account","username":"543213|asdf"}}`,
			classification: "invalid_response", reasonCode: auditctx.ReasonDependencyFailure, wantBody: true,
		},
		{
			name: "unsupported principal type", username: "543213|asdf", status: 200,
			body:           `{"principal":{"type":"something_new","attributes":{"org_id":"543213"}}}`,
			classification: "unsupported_principal_type", reasonCode: auditctx.ReasonDependencyFailure,
			principalType: "something_new",
		},
		{
			name: "username unparseable", username: "asdf", status: 200,
			body:           `{"principal":{"type":"registry_service_account","username":"asdf","attributes":{"org_id":""}}}`,
			classification: "username_unparseable", reasonCode: auditctx.ReasonCredentialMalformed,
			principalType: "registry_service_account",
		},
		{
			name: "service access token without preferred_username", username: "|service-account-abc", status: 200,
			body:           `{"principal":{"type":"service_access_token","sub":"s","attributes":{"org_id":"1"}}}`,
			classification: "missing_preferred_username", reasonCode: auditctx.ReasonDependencyFailure,
			principalType: "service_access_token",
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			ctx, collector := newRegistryAuditContext()
			v := registryValidator(t, tc.status, tc.body)

			if _, err := v.Validate(ctx, registryCredential(tc.username, "thing")); !errors.Is(err, trust.ErrInvalidToken) {
				t.Fatalf("err=%v, want ErrInvalidToken", err)
			}

			signals := collector.Signals()
			if len(signals) != 1 {
				t.Fatalf("expected exactly 1 audit signal, got %d: %+v", len(signals), signals)
			}
			got := signals[0]

			if got.Source != auditctx.SourceValidator {
				t.Errorf("Source=%q, want %q", got.Source, auditctx.SourceValidator)
			}
			if got.Operation != "registry_authentication" {
				t.Errorf("Operation=%q, want registry_authentication", got.Operation)
			}
			if got.Outcome != auditctx.OutcomeFailure {
				t.Errorf("Outcome=%q, want %q", got.Outcome, auditctx.OutcomeFailure)
			}
			if got.Classification != tc.classification {
				t.Errorf("Classification=%q, want %q", got.Classification, tc.classification)
			}
			// A reason_code outside the closed set is demoted into
			// classification, which would silently overwrite the value
			// asserted above; equality here proves it stayed a real code.
			if got.ReasonCode != tc.reasonCode {
				t.Errorf("ReasonCode=%q, want %q", got.ReasonCode, tc.reasonCode)
			}
			if got.Metadata["principal_type"] != tc.principalType {
				t.Errorf("metadata principal_type=%q, want %q", got.Metadata["principal_type"], tc.principalType)
			}
			if tc.wantBody {
				if want := fmt.Sprintf("%d", tc.status); got.Metadata["dependency_status"] != want {
					t.Errorf("metadata dependency_status=%q, want %q", got.Metadata["dependency_status"], want)
				}
				if got.Metadata["response_body"] == "" {
					t.Error("metadata response_body is empty, want the CRA body")
				}
			}
		})
	}
}

// The errors array is the only statement of why a credential was rejected,
// so it has to survive onto the signal.
func TestRegistryAuth_AuditCarriesCRAErrors(t *testing.T) {
	ctx, collector := newRegistryAuditContext()
	v := registryValidator(t, 403, invalidCredentialsBody)

	if _, err := v.Validate(ctx, registryCredential("543213|asdf", "wrong")); !errors.Is(err, trust.ErrInvalidToken) {
		t.Fatalf("err=%v, want ErrInvalidToken", err)
	}

	signals := collector.Signals()
	if len(signals) != 1 {
		t.Fatalf("expected exactly 1 audit signal, got %d", len(signals))
	}
	if got := signals[0].Metadata["response_body"]; !strings.Contains(got, "invalid_credentials") {
		t.Errorf("response_body=%q, want it to contain invalid_credentials", got)
	}
}

// An oversized body must not ride along in full.
func TestRegistryAuth_AuditTruncatesResponseBody(t *testing.T) {
	ctx, collector := newRegistryAuditContext()
	v := registryValidator(t, 403, strings.Repeat("x", 4096))

	if _, err := v.Validate(ctx, registryCredential("543213|asdf", "wrong")); !errors.Is(err, trust.ErrInvalidToken) {
		t.Fatalf("err=%v, want ErrInvalidToken", err)
	}

	signals := collector.Signals()
	if len(signals) != 1 {
		t.Fatalf("expected exactly 1 audit signal, got %d", len(signals))
	}
	if got := len(signals[0].Metadata["response_body"]); got > auditctx.MaxMetadataValueLength {
		t.Errorf("response_body length=%d, want <= %d", got, auditctx.MaxMetadataValueLength)
	}
}

func TestRegistryAuth_AuditsSuccess(t *testing.T) {
	tests := []struct {
		name           string
		username       string
		body           string
		principalType  string
		classification string
	}{
		{
			name: "registry service account", username: "543213|asdf", body: registryServiceAccountBody,
			principalType: "registry_service_account",
		},
		{
			name:     "service access token",
			username: "|service-account-83c9c629-3d7c-468f-83ee-2117c51b0207", body: serviceAccessTokenBody,
			principalType: "service_access_token",
		},
		{
			name:          "service access token without client_id",
			username:      "|service-account-abc",
			body:          `{"principal":{"type":"service_access_token","sub":"s","attributes":{"org_id":"1","preferred_username":"service-account-abc"}}}`,
			principalType: "service_access_token", classification: "missing_client_id",
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			ctx, collector := newRegistryAuditContext()
			v := registryValidator(t, 200, tc.body)

			if _, err := v.Validate(ctx, registryCredential(tc.username, "thing")); err != nil {
				t.Fatalf("Validate: %v", err)
			}

			signals := collector.Signals()
			if len(signals) != 1 {
				t.Fatalf("expected exactly 1 audit signal, got %d: %+v", len(signals), signals)
			}
			got := signals[0]

			if got.Outcome != auditctx.OutcomeSuccess {
				t.Errorf("Outcome=%q, want %q", got.Outcome, auditctx.OutcomeSuccess)
			}
			if got.ReasonCode != "" {
				t.Errorf("ReasonCode=%q, want empty on success", got.ReasonCode)
			}
			if got.Classification != tc.classification {
				t.Errorf("Classification=%q, want %q", got.Classification, tc.classification)
			}
			if got.Metadata["principal_type"] != tc.principalType {
				t.Errorf("metadata principal_type=%q, want %q", got.Metadata["principal_type"], tc.principalType)
			}
			// The credential succeeded; nothing should look like a failure.
			if got.Metadata["response_body"] != "" {
				t.Errorf("metadata response_body=%q, want empty on success", got.Metadata["response_body"])
			}
		})
	}
}

// A credential this validator does not own is ordinary chain fall-through,
// not an authentication failure; auditing it would flood the audit log with
// every unrelated request carrying an Authorization header.
func TestRegistryAuth_DoesNotAuditFallThrough(t *testing.T) {
	tests := []struct {
		name     string
		username string
		password string
	}{
		{"empty username", "", "thing"},
		{"empty password", "543213|asdf", ""},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			ctx, collector := newRegistryAuditContext()
			v := registryValidator(t, 200, registryServiceAccountBody)

			if _, err := v.Validate(ctx, registryCredential(tc.username, tc.password)); !errors.Is(err, trust.ErrInvalidToken) {
				t.Fatalf("err=%v, want ErrInvalidToken", err)
			}
			if signals := collector.Signals(); len(signals) != 0 {
				t.Fatalf("expected no audit signal for chain fall-through, got %+v", signals)
			}
		})
	}
}

// A registry_service_account principal must behave exactly as the previous
// /v1/authorization endpoint's "access.pull == granted" did.
func TestRegistryAuth_RegistryServiceAccount(t *testing.T) {
	v := registryValidator(t, 200, registryServiceAccountBody)

	result, err := v.Validate(context.Background(), registryCredential("543213|asdf", "thing"))
	if err != nil {
		t.Fatalf("Validate: %v", err)
	}
	if result == nil {
		t.Fatal("Validate returned nil result, want success")
	}

	if result.Subject != "asdf" {
		t.Errorf("Subject=%q, want asdf", result.Subject)
	}
	if result.Issuer != registryAuthURL {
		t.Errorf("Issuer=%q, want %q", result.Issuer, registryAuthURL)
	}
	if result.TrustDomain != "registry.example.com" {
		t.Errorf("TrustDomain=%q, want registry.example.com", result.TrustDomain)
	}
	if got := result.Claims["org_id"]; got != "543213" {
		t.Errorf("org_id=%v, want 543213", got)
	}
	if got := result.Claims["principal_type"]; got != "registry_service_account" {
		t.Errorf("principal_type=%v, want registry_service_account", got)
	}
	// sub and client_id belong to service access tokens only.
	if got, ok := result.Claims["sub"]; ok {
		t.Errorf("sub=%v, want absent", got)
	}
	if got, ok := result.Claims["client_id"]; ok {
		t.Errorf("client_id=%v, want absent", got)
	}
}

// org_id now comes from the response, so a login without an org prefix yields
// no org_id claim even though the credential is accepted.
func TestRegistryAuth_RegistryServiceAccountWithoutOrgID(t *testing.T) {
	v := registryValidator(t, 200,
		`{"principal":{"type":"registry_service_account","username":"|alice","attributes":{"org_id":""}}}`)

	result, err := v.Validate(context.Background(), registryCredential("|alice", "thing"))
	if err != nil {
		t.Fatalf("Validate: %v", err)
	}
	if result == nil {
		t.Fatal("Validate returned nil result, want success")
	}

	if result.Subject != "alice" {
		t.Errorf("Subject=%q, want alice", result.Subject)
	}
	if got, ok := result.Claims["org_id"]; ok {
		t.Errorf("org_id=%v, want absent", got)
	}
}

func TestRegistryAuth_ServiceAccessToken(t *testing.T) {
	v := registryValidator(t, 200, serviceAccessTokenBody)

	const clientID = "83c9c629-3d7c-468f-83ee-2117c51b0207"

	result, err := v.Validate(context.Background(),
		registryCredential("|service-account-"+clientID, "thing"))
	if err != nil {
		t.Fatalf("Validate: %v", err)
	}
	if result == nil {
		t.Fatal("Validate returned nil result, want success")
	}

	// The subject is preferred_username, not sub.
	if result.Subject != "service-account-"+clientID {
		t.Errorf("Subject=%q, want service-account-%s", result.Subject, clientID)
	}
	if got := result.Claims["principal_type"]; got != "service_access_token" {
		t.Errorf("principal_type=%v, want service_access_token", got)
	}
	if got := result.Claims["org_id"]; got != "12510751" {
		t.Errorf("org_id=%v, want 12510751", got)
	}
	if got := result.Claims["client_id"]; got != clientID {
		t.Errorf("client_id=%v, want %s", got, clientID)
	}
	if got := result.Claims["sub"]; got != "bf7a56ae-907f-4b96-85fc-4b7c3cee8eee" {
		t.Errorf("sub=%v, want bf7a56ae-907f-4b96-85fc-4b7c3cee8eee", got)
	}
}

// A service access token is identified by the response, not by the username
// shape, so username_pattern must not gate it.
func TestRegistryAuth_ServiceAccessTokenIgnoresUsernamePattern(t *testing.T) {
	v := registryValidator(t, 200, serviceAccessTokenBody)

	result, err := v.Validate(context.Background(), registryCredential("no-pipe-here", "thing"))
	if err != nil {
		t.Fatalf("Validate: %v", err)
	}
	if result == nil {
		t.Fatal("Validate returned nil result, want success")
	}
	if result.Subject != "service-account-83c9c629-3d7c-468f-83ee-2117c51b0207" {
		t.Errorf("Subject=%q, want the response's preferred_username", result.Subject)
	}
}

func TestRegistryAuth_Rejections(t *testing.T) {
	tests := []struct {
		name     string
		username string
		password string
		status   int
		body     string
	}{
		{
			name:     "invalid credentials",
			username: "543213|asdf",
			password: "wrong",
			status:   403,
			body:     invalidCredentialsBody,
		},
		{
			// Classified as a dependency failure, but still a rejection:
			// an unreachable CRA must never authenticate anyone.
			name:     "service unavailable",
			username: "543213|asdf",
			password: "thing",
			status:   503,
			body:     `upstream unavailable`,
		},
		{
			name:     "errors alongside a 200",
			username: "543213|asdf",
			password: "thing",
			status:   200,
			body:     invalidCredentialsBody,
		},
		{
			name:     "unsupported principal type",
			username: "543213|asdf",
			password: "thing",
			status:   200,
			body:     `{"principal":{"type":"something_new","attributes":{"org_id":"543213"}}}`,
		},
		{
			name:     "no principal and no errors",
			username: "543213|asdf",
			password: "thing",
			status:   200,
			body:     `{}`,
		},
		{
			name:     "principal without attributes",
			username: "543213|asdf",
			password: "thing",
			status:   200,
			body:     `{"principal":{"type":"registry_service_account","username":"543213|asdf"}}`,
		},
		{
			name:     "undecodable body",
			username: "543213|asdf",
			password: "thing",
			status:   200,
			body:     `not json`,
		},
		{
			name:     "service access token without preferred_username",
			username: "|service-account-abc",
			password: "thing",
			status:   200,
			body:     `{"principal":{"type":"service_access_token","sub":"s","attributes":{"org_id":"1"}}}`,
		},
		{
			name:     "registry service account username missing the pipe",
			username: "asdf",
			password: "thing",
			status:   200,
			body:     `{"principal":{"type":"registry_service_account","username":"asdf","attributes":{"org_id":""}}}`,
		},
		{
			name:     "registry service account username empty after the pipe",
			username: "543213|",
			password: "thing",
			status:   200,
			body:     registryServiceAccountBody,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			v := registryValidator(t, tc.status, tc.body)

			if _, err := v.Validate(context.Background(), registryCredential(tc.username, tc.password)); !errors.Is(err, trust.ErrInvalidToken) {
				t.Fatalf("err=%v, want ErrInvalidToken", err)
			}
		})
	}
}

// Empty username or password is rejected without spending a call on the
// registry.
func TestRegistryAuth_EmptyCredentialsSkipTheCall(t *testing.T) {
	tests := []struct {
		name     string
		username string
		password string
	}{
		{"empty username", "", "thing"},
		{"empty password", "543213|asdf", ""},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			calls := 0
			provider := httpfixture.NewFuncProvider(func(req *http.Request) *httpfixture.Fixture {
				calls++
				return &httpfixture.Fixture{
					StatusCode: 200,
					Headers:    map[string]string{"Content-Type": "application/json"},
					Body:       registryServiceAccountBody,
				}
			})

			client := &http.Client{
				Timeout: 5 * time.Second,
				Transport: httpfixture.NewTransport(httpfixture.TransportConfig{
					Provider: provider,
					Strict:   true,
				}),
			}

			v, err := trust.NewCacheableLuaValidator(
				"registry-auth",
				loadScript(t, "registry_auth.lua"),
				[]trust.CredentialType{trust.CredentialTypeBasicAuth},
				trust.WithLuaConfigSource(luaservices.NewMapConfigSource(map[string]any{
					"registry_url": registryAuthURL,
					"trust_domain": "registry.example.com",
				})),
				trust.WithLuaHTTP(httpclient.LuaClient{Client: client}),
			)
			if err != nil {
				t.Fatalf("NewCacheableLuaValidator: %v", err)
			}

			if _, err := v.Validate(context.Background(), registryCredential(tc.username, tc.password)); !errors.Is(err, trust.ErrInvalidToken) {
				t.Fatalf("err=%v, want ErrInvalidToken", err)
			}
			if calls != 0 {
				t.Errorf("registry was called %d times, want 0", calls)
			}
		})
	}
}

// Without username_pattern the pipe is still required for a registry service
// account, because the subject has to be parsed out of the username until
// CIAM-12956 adds preferred_username to the response.
func TestRegistryAuth_RegistryServiceAccountWithoutUsernamePattern(t *testing.T) {
	cfg := map[string]any{
		"registry_url": registryAuthURL,
		"trust_domain": "registry.example.com",
	}

	v := registryValidatorWithConfig(t, cfg, 200, registryServiceAccountBody)
	result, err := v.Validate(context.Background(), registryCredential("543213|asdf", "thing"))
	if err != nil {
		t.Fatalf("Validate: %v", err)
	}
	if result == nil || result.Subject != "asdf" {
		t.Fatalf("Validate returned %+v, want subject asdf", result)
	}

	v = registryValidatorWithConfig(t, cfg, 200,
		`{"principal":{"type":"registry_service_account","username":"asdf","attributes":{"org_id":""}}}`)
	if _, err := v.Validate(context.Background(), registryCredential("asdf", "thing")); !errors.Is(err, trust.ErrInvalidToken) {
		t.Fatalf("err=%v, want ErrInvalidToken", err)
	}
}
