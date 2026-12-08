package scripts_test

import (
	"context"
	"errors"
	"net/http"
	"testing"
	"time"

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
