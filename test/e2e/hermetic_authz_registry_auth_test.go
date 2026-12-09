package e2e_test

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net/http"
	"os"
	"strings"
	"testing"
	"time"

	corev3 "github.com/envoyproxy/go-control-plane/envoy/config/core/v3"
	authv3 "github.com/envoyproxy/go-control-plane/envoy/service/auth/v3"

	"github.com/project-kessel/parsec/internal/clock"
	"github.com/project-kessel/parsec/internal/httpfixture"
	"github.com/project-kessel/parsec/internal/issuer"
	luaservices "github.com/project-kessel/parsec/internal/lua"
	"github.com/project-kessel/parsec/internal/mapper"
	"github.com/project-kessel/parsec/internal/server"
	"github.com/project-kessel/parsec/internal/service"
	"github.com/project-kessel/parsec/internal/trust"
)

// TestHermeticAuthzCheck demonstrates end-to-end testing of Parsec's ext_authz
// Authorization.Check RPC using hermetic fixtures.
//
// This test:
// - Uses ONLY the external gRPC API (Authorization.Check)
// - Treats all internals as a black box
// - Tests the API contract: credentials → Check response with issued tokens
// - Uses fixtures for all I/O (HTTP endpoints, time)
//
// Note: This test manually constructs fixtures via the Go API. For config-driven
// hermetic testing using top-level fixtures, see
// configs/examples/parsec-registry-auth-hermetic.yaml.
func TestHermeticAuthzCheck(t *testing.T) {
	// ============================================================
	// 1. Setup Fixtures
	// ============================================================

	fixedTime := time.Date(2024, 6, 15, 10, 0, 0, 0, time.UTC)
	clk := clock.NewFixtureClock(fixedTime)

	registryURL := "https://example.container-registry-authorizer.stage.api.redhat.com/v1/authentication"

	registryFixture := fakeRegistryAuthenticator(t, registryURL)

	httpClient := &http.Client{
		Transport: httpfixture.NewTransport(httpfixture.TransportConfig{
			Provider: registryFixture,
			Strict:   true,
			Clock:    clk,
		}),
	}

	// ============================================================
	// 2. Load Production Scripts and Build Components
	// ============================================================

	luaScript, err := os.ReadFile("../../configs/scripts/registry_auth.lua")
	if err != nil {
		t.Fatalf("failed to read registry_auth.lua: %v", err)
	}

	celScript, err := os.ReadFile("../../configs/scripts/redhat_identity.cel")
	if err != nil {
		t.Fatalf("failed to read redhat_identity.cel: %v", err)
	}

	luaValidator, err := trust.NewLuaValidator(
		"registry-auth",
		string(luaScript),
		[]trust.CredentialType{trust.CredentialTypeBasicAuth},
		trust.WithLuaHTTPClient(httpClient),
		trust.WithLuaConfigSource(luaservices.NewMapConfigSource(map[string]any{
			"registry_url":     registryURL,
			"trust_domain":     "registry.example.com",
			"username_pattern": "^%d*|.+",
		})),
	)
	if err != nil {
		t.Fatalf("failed to create Lua validator: %v", err)
	}

	trustStore := trust.NewStubStore()
	trustStore.AddValidator(luaValidator)

	celMapper, err := mapper.NewCELMapper(string(celScript), mapper.WithClock(clk))
	if err != nil {
		t.Fatalf("failed to create CEL mapper: %v", err)
	}

	txnIssuer := issuer.NewUnsignedIssuer(issuer.UnsignedIssuerConfig{
		TokenType:    string(service.TokenTypeTransactionToken),
		ClaimMappers: []service.ClaimMapper{celMapper},
		Clock:        clk,
	})

	issuerRegistry := service.NewSimpleRegistry()
	issuerRegistry.Register(service.TokenTypeTransactionToken, txnIssuer)

	dsRegistry := service.NewDataSourceRegistry()
	tokenService := service.NewTokenService("registry.example.com", dsRegistry, issuerRegistry, nil)

	basicAuthSrc, err := server.NewBasicAuthCredentialSource("registry-basic-auth")
	if err != nil {
		t.Fatalf("failed to create basic auth credential source: %v", err)
	}
	credSources := server.NewCredentialSources(basicAuthSrc)

	// ============================================================
	// 3. Create the Authz Server
	// ============================================================

	authzServer := server.NewAuthzServer(trustStore, tokenService, nil, credSources, nil, nil, nil)

	// ============================================================
	// 4. Test Cases
	// ============================================================

	registryAuthTests(t, authzServer)
}

// IMPORTANT: registry auth flow is specific to Red Hat HCC deployment of parsec.
// These tests could be ripped out at any time should we refactor e2e tests to keep things generic.
//
// registryAuthTests runs the registry auth test cases against the given
// AuthzServer. Registry auth validates Basic Auth credentials of the form
// "org_id|username:password" against an external registry authentication
// service. The org_id prefix is optional — credentials like "|username:password"
// are valid and should produce a successful response with an empty org_id.
//
// The authentication service reports which principal it recognised, so the
// same credential shape yields either a User identity (registry service
// account) or a ServiceAccount identity (service access token).
func registryAuthTests(t *testing.T, authzServer *server.AuthzServer) {
	t.Run("registry auth with org_id", func(t *testing.T) {
		resp, err := authzServer.Check(context.Background(), checkRequestWithBasicAuth("123|alice", "secret"))
		if err != nil {
			t.Fatalf("Check RPC failed: %v", err)
		}

		assertOKResponse(t, resp)

		identity := decodeTokenIdentity(t, resp)

		if identity["auth_type"] != "registry-auth" {
			t.Errorf("expected auth_type 'registry-auth', got %v", identity["auth_type"])
		}
		if identity["org_id"] != "123" {
			t.Errorf("expected org_id '123', got %v", identity["org_id"])
		}

		user := assertNestedMap(t, identity, "user")
		if user["username"] != "alice" {
			t.Errorf("expected username 'alice', got %v", user["username"])
		}
	})

	t.Run("registry auth without org_id", func(t *testing.T) {
		resp, err := authzServer.Check(context.Background(), checkRequestWithBasicAuth("|alice", "secret"))
		if err != nil {
			t.Fatalf("Check RPC failed: %v", err)
		}

		assertOKResponse(t, resp)

		identity := decodeTokenIdentity(t, resp)

		if identity["auth_type"] != "registry-auth" {
			t.Errorf("expected auth_type 'registry-auth', got %v", identity["auth_type"])
		}
		if identity["org_id"] != nil {
			t.Errorf("expected org_id nil, got %v", identity["org_id"])
		}

		user := assertNestedMap(t, identity, "user")
		if user["username"] != "alice" {
			t.Errorf("expected username 'alice', got %v", user["username"])
		}
	})

	t.Run("service access token maps to a ServiceAccount identity", func(t *testing.T) {
		username := "|service-account-" + serviceAccountClientID

		resp, err := authzServer.Check(context.Background(), checkRequestWithBasicAuth(username, "secret"))
		if err != nil {
			t.Fatalf("Check RPC failed: %v", err)
		}

		assertOKResponse(t, resp)

		identity := decodeTokenIdentity(t, resp)

		if identity["auth_type"] != "registry-auth" {
			t.Errorf("expected auth_type 'registry-auth', got %v", identity["auth_type"])
		}
		if identity["type"] != "ServiceAccount" {
			t.Errorf("expected type 'ServiceAccount', got %v", identity["type"])
		}
		if identity["org_id"] != "12510751" {
			t.Errorf("expected org_id '12510751', got %v", identity["org_id"])
		}
		if _, ok := identity["user"]; ok {
			t.Errorf("expected no user block, got %v", identity["user"])
		}

		sa := assertNestedMap(t, identity, "service_account")
		if sa["username"] != "service-account-"+serviceAccountClientID {
			t.Errorf("expected username 'service-account-%s', got %v", serviceAccountClientID, sa["username"])
		}
		if sa["client_id"] != serviceAccountClientID {
			t.Errorf("expected client_id %q, got %v", serviceAccountClientID, sa["client_id"])
		}
		if sa["user_id"] != "bf7a56ae-907f-4b96-85fc-4b7c3cee8eee" {
			t.Errorf("expected user_id 'bf7a56ae-907f-4b96-85fc-4b7c3cee8eee', got %v", sa["user_id"])
		}
	})

	t.Run("registry service account keeps the User identity", func(t *testing.T) {
		resp, err := authzServer.Check(context.Background(), checkRequestWithBasicAuth("123|alice", "secret"))
		if err != nil {
			t.Fatalf("Check RPC failed: %v", err)
		}

		assertOKResponse(t, resp)

		if identity := decodeTokenIdentity(t, resp); identity["type"] != "User" {
			t.Errorf("expected type 'User', got %v", identity["type"])
		}
	})

	t.Run("rejects missing pipe separator", func(t *testing.T) {
		resp, err := authzServer.Check(context.Background(), checkRequestWithBasicAuth("alice", "secret"))
		if err != nil {
			t.Fatalf("Check RPC failed: %v", err)
		}

		assertDeniedResponse(t, resp)
	})

	t.Run("rejects empty password", func(t *testing.T) {
		resp, err := authzServer.Check(context.Background(), checkRequestWithBasicAuth("|alice", ""))
		if err != nil {
			t.Fatalf("Check RPC failed: %v", err)
		}

		assertDeniedResponse(t, resp)
	})
}

// serviceAccountClientID is the client id the fake authenticator reports for
// the service_access_token principal, and the uuid its username embeds.
const serviceAccountClientID = "83c9c629-3d7c-468f-83ee-2117c51b0207"

// fakeRegistryAuthenticator stands in for the container registry authorizer's
// /v1/authentication endpoint. It answers from the posted credentials rather
// than a canned body, because the principal — and with it org_id — now comes
// from the response instead of being parsed out of the username.
//
// Usernames of the form "|service-account-<uuid>" authenticate as a
// service_access_token; anything else authenticates as a registry service
// account whose org_id is the part before the pipe. Credentials the endpoint
// itself rejects are modelled by an empty password.
func fakeRegistryAuthenticator(t *testing.T, registryURL string) httpfixture.FixtureProvider {
	t.Helper()
	return httpfixture.NewFuncProvider(func(req *http.Request) *httpfixture.Fixture {
		if req.Method != http.MethodPost || req.URL.String() != registryURL {
			return nil
		}

		var body struct {
			Credentials struct {
				Username string `json:"username"`
				Password string `json:"password"`
			} `json:"credentials"`
		}
		if req.Body == nil {
			return nil
		}
		if err := json.NewDecoder(req.Body).Decode(&body); err != nil {
			t.Errorf("registry authenticator got undecodable body: %v", err)
			return nil
		}

		username := body.Credentials.Username
		if body.Credentials.Password == "" {
			return &httpfixture.Fixture{
				StatusCode: 403,
				Headers:    map[string]string{"Content-Type": "application/json"},
				Body:       `{"errors":[{"error":"invalid_credentials"}]}`,
			}
		}

		var principal string
		if username == "|service-account-"+serviceAccountClientID {
			principal = fmt.Sprintf(
				`{"principal":{"type":"service_access_token","sub":"bf7a56ae-907f-4b96-85fc-4b7c3cee8eee","username":%q,"attributes":{"org_id":"12510751","client_id":%q,"preferred_username":"service-account-%s"}}}`,
				username, serviceAccountClientID, serviceAccountClientID)
		} else {
			orgID, _, _ := strings.Cut(username, "|")
			principal = fmt.Sprintf(
				`{"principal":{"type":"registry_service_account","username":%q,"attributes":{"org_id":%q}}}`,
				username, orgID)
		}

		return &httpfixture.Fixture{
			StatusCode: 200,
			Headers:    map[string]string{"Content-Type": "application/json"},
			Body:       principal,
		}
	})
}

func checkRequestWithBasicAuth(username, password string) *authv3.CheckRequest {
	cred := base64.StdEncoding.EncodeToString([]byte(username + ":" + password))
	return &authv3.CheckRequest{
		Attributes: &authv3.AttributeContext{
			Request: &authv3.AttributeContext_Request{
				Http: &authv3.AttributeContext_HttpRequest{
					Method: "GET",
					Path:   "/api/test",
					Headers: map[string]string{
						"authorization": "Basic " + cred,
					},
				},
			},
			Source: &authv3.AttributeContext_Peer{
				Address: &corev3.Address{
					Address: &corev3.Address_SocketAddress{
						SocketAddress: &corev3.SocketAddress{
							Address: "192.168.1.1",
						},
					},
				},
			},
		},
	}
}
