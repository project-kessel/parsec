# Registry Auth Design

## Overview

Registry auth extends parsec's credential system to authenticate users via HTTP Basic Auth against an external container registry authentication service. It adds a `BasicAuthCredentialSource` for credential extraction and a Lua validator script for validation, reusing the same `CredentialSource` / trust store / CEL mapper pipeline as bearer tokens.

The external registry service is a POST endpoint (`/v1/authentication`) that accepts `{"credentials":{"username":"...","password":"..."}}` and returns the authenticated principal on success.

### Principal Types

The response names *who* authenticated rather than returning an access decision. Two principal types are recognised:

**`registry_service_account`** — a registry login of the form `<org_id>|<name>`. This is the identity the predecessor endpoint (`/v1/authorization`) granted pull access to, and its handling is unchanged.

```json
{"principal":{"type":"registry_service_account","username":"543213|asdf",
              "attributes":{"org_id":"543213"}}}
```

**`service_access_token`** — a Red Hat service account.

```json
{"principal":{"type":"service_access_token","sub":"bf7a56ae-907f-4b96-85fc-4b7c3cee8eee",
              "username":"|service-account-83c9c629-3d7c-468f-83ee-2117c51b0207",
              "attributes":{"org_id":"12510751",
                            "client_id":"83c9c629-3d7c-468f-83ee-2117c51b0207",
                            "preferred_username":"service-account-83c9c629-3d7c-468f-83ee-2117c51b0207"}}}
```

Rejected credentials come back as `403` with an errors array, the same rejection the predecessor expressed as `access.pull != "granted"`:

```json
{"errors":[{"error":"invalid_credentials"}]}
```

An unrecognised `principal.type` is rejected: parsec cannot tell what identity it would be asserting.

## End-to-End Flow

```
Envoy CheckRequest (Authorization: Basic <base64>)
  |
  v
[BasicAuthCredentialSource.Extract]
  - Decodes base64 → username:password
  - Returns BasicAuthCredential + marks "authorization" in HeadersUsed
  |
  v
[TrustStore.Validate]
  - Routes by credential type (basic_auth → LuaValidator)
  |
  v
[CacheableLuaValidator.Validate]
  - Checks cache using key derived from validate_cache_key() → returns cached Result on hit
  - Runs validate() in Lua sandbox:
    - POSTs credentials to registry service via named HTTP client (mTLS)
    - Rejects non-200 responses, and 200s carrying an errors array
    - Switches on principal.type:
        registry_service_account → subject parsed from "org_id|username"
                                   (after the username_pattern check)
        service_access_token     → subject from attributes.preferred_username
  - Returns trust.Result with a principal_type claim, org_id when present,
    and client_id / sub for service access tokens
  |
  v
[CEL Claim Mapper]
  - Detects registry auth via:
      subject.issuer.contains(<configured registry service url>)
  - Branches on claims.principal_type to pick the identity type
  - Maps claims into x-rh-identity envelope
  |
  v
[Response]
  - Issued tokens set as response headers
  - Original Authorization header removed (security boundary)
```

## Components

### BasicAuthCredentialSource

Implements `CredentialSource`. Extracts HTTP Basic Auth credentials from the `Authorization` header.

```go
type BasicAuthCredentialSource struct {
    SourceName string  // default: "authorization_basic_auth"
}
```

**Extraction logic:**
1. Read `authorization` header (normalized to lowercase)
2. Split on first space: `scheme value`
3. Case-insensitive check: scheme must be `"basic"`
4. Trim whitespace from value, reject if empty
5. Base64-decode the value
6. Split on first colon: `username:password`
7. Return `CredentialExtraction` with `BasicAuthCredential` and `HeadersUsed: ["authorization"]`

Returns `nil, nil` when the header is absent or the scheme is not Basic, allowing coexistence with `BearerCredentialSource` in the same source chain.

### Lua Validator Script (`registry_auth.lua`)

Validates `BasicAuthCredential` by calling an external registry authentication service over HTTPS. The script runs inside parsec's Lua sandbox with access to `config`, `json`, and `http` modules.

**`validate(input)` steps:**
1. Read `registry_url` and `trust_domain` from `config.get()`
2. Reject empty username or password (return `nil`) — no call is made
3. POST `{"credentials":{"username":"...","password":"..."}}` to registry URL via `http.post()`
4. Error if response is nil (raises Lua `error()`, propagates as a Go error)
5. Reject non-200 status codes (return `nil`) — this covers the `403` + errors rejection
6. Parse the JSON response; reject an undecodable body, an `errors` array alongside a 200, and a missing `principal` / `principal.attributes`
7. Switch on `principal.type`:
   - `registry_service_account` — match the raw username against `username_pattern` if configured, then parse the subject out of `org_id|username` (reject if the pipe is missing or nothing follows it)
   - `service_access_token` — take the subject from `attributes.preferred_username` (reject if absent)
   - anything else — reject
8. Return result table with `subject`, `issuer`, `trust_domain`, and claims

**`validate_cache_key(input)` steps:**
1. Return a table containing only `credential.type`, `credential.username`, and `credential.password`
2. This defines which input fields affect the validation result — the Go caching layer uses this to derive cache keys

**Result claims:**

| Claim | Principal type | Value |
|-------|----------------|-------|
| `principal_type` | both | `registry_service_account` or `service_access_token` |
| `org_id` | both | `principal.attributes.org_id` (omitted when empty) |
| `client_id` | `service_access_token` | `principal.attributes.client_id` |
| `sub` | `service_access_token` | `principal.sub` |

`subject` is the parsed username for a registry service account and `attributes.preferred_username` for a service access token.

### Username Format

Registry service account usernames follow the pattern `org_id|username` or `|username` (without org ID):

```
123|alice       → subject="alice"
999|bob         → subject="bob"
123|alice|extra → subject="alice|extra"  (split on first |)
|alice          → subject="alice"
```

The `username_pattern` config validates the raw username before parsing. The default pattern for Red Hat is `^%d*|.+` (zero or more digits before pipe, non-empty username) using Lua pattern syntax. It applies only to `registry_service_account` principals; a `service_access_token` is identified by the response, not by the shape of the username.

`org_id` is no longer derived from the username prefix — it comes from `principal.attributes.org_id`. The authentication service reports the same value the prefix carries, so the observable result for a registry service account is unchanged.

Parsing the username at all is interim: the endpoint does not yet return `preferred_username` for `registry_service_account` principals ([CIAM-12956](https://redhat.atlassian.net/browse/CIAM-12956)). Once it does, `username_pattern` and the pipe-splitting can both go away.

### Audit Signals

The script emits one `audit.record()` signal per terminal outcome, with `source: "validator"` and `operation: "registry_authentication"`. Without these the only output is a bare `ErrInvalidToken`, which cannot distinguish rejected credentials from a misbehaving CRA.

| Outcome | `reason_code` | `classification` | When |
|---------|---------------|------------------|------|
| `failure` | `dependency_failure` | `http_error` | `http.post` returned no response (also raises a Lua `error()`) |
| `failure` | `credential_invalid` | `credential_rejected` | HTTP 401 or 403 from CRA — the ordinary rejection |
| `failure` | `dependency_failure` | `http_error` | any other non-200 (5xx outage, unexpected 4xx) |
| `failure` | `dependency_failure` | `decode_error` | response body is not JSON |
| `failure` | `dependency_failure` | `errors_in_success_response` | `errors` array on a 200 |
| `failure` | `dependency_failure` | `invalid_response` | no `principal`, or no `principal.attributes` |
| `failure` | `dependency_failure` | `unsupported_principal_type` | `principal.type` is neither known type |
| `failure` | `credential_malformed` | `username_unparseable` | registry service account username failed `username_pattern` or had no pipe |
| `failure` | `dependency_failure` | `missing_preferred_username` | service access token response omitted `preferred_username` |
| `success` | — | — | credential authenticated |
| `success` | — | `missing_client_id` | authenticated, but CRA omitted `client_id` for a service access token |

**Metadata:** `principal_type` once the principal is known; `dependency_status` and `response_body` (truncated to 256 bytes) on failures that have an HTTP response. `response_body` is what carries CRA's `errors` array, which is the only statement of *why* a credential was rejected.

Authentication is rejected on **any** non-200, but only an explicit 401/403 is the credential's fault. A CRA outage has to carry `reason_code: dependency_failure`, because that is what the dependency-event selector keys on (see the request-record mapping table in `configs/README.md`); classifying a 5xx as `credential_invalid` would hide the outage behind a flood of apparent authentication failures.

A missing `client_id` is classified on the **success** signal rather than emitted as a failure — the request does succeed, and booking it as a failure would distort failure metrics while still leaving the gap invisible.

Empty username or password is **not** audited: that is ordinary credential-chain fall-through, not an authentication failure, and recording it would add a signal to every unrelated request carrying an `Authorization` header.

**Metadata allowlist:** `principal_type` and `response_body` must appear in `observability.audit_metadata_keys` or the reporter silently strips them. They are declared in `configs/parsec.yaml`, both registry-auth examples, and `deploy/parsec-ephem.yaml`.

### Caching

Successful validations are cached to avoid repeated calls to the registry service. Caching is split into two layers:

1. **Key definition (Lua)**: `validate_cache_key(input)` returns a table with only the fields that affect the result. The Go caching layer serializes this to JSON and uses it as the cache key.

2. **Storage (Go)**: Configured via the `caching:` YAML block on the validator:
   - `in_memory` — `InMemoryCachingValidator` stores results in a local map
   - `distributed` — `DistributedCachingValidator` uses groupcache for cluster-wide caching
   - `none` — caching disabled

**TTL**: Configured via `caching.ttl` in YAML. The `CacheableLuaValidator` exposes this to the caching wrapper.

### HTTP Client

The Lua script makes HTTP calls via a named HTTP client resolved from the `http_clients` registry. This provides:

- **mTLS**: Client certificate authentication via `CertSource` (file-based or other providers)
- **Timeouts**: Configured on the named client
- **Reuse**: The same client can be shared across validators and data sources

The HTTP client is injected into the Lua sandbox's `http` module, so `http.post()` calls in the script use the configured client transparently.

### CEL Integration

Registry auth is detected in CEL mapper expressions by checking the issuer set by the Lua validator:

```cel
has(subject.issuer) && subject.issuer.contains(<configured registry service url>)
```

The `issuer` is set to the `registry_url` config value by the Lua script on successful validation. The CEL script should use the appropriate URL substring for the target environment.

Within that branch, `claims.principal_type` selects the identity shape. Both keep `auth_type: "registry-auth"`:

| `principal_type` | identity `type` | block |
|------------------|-----------------|-------|
| `registry_service_account` | `User` | `user.username` ← `subject` |
| `service_access_token` | `ServiceAccount` | `service_account.username` ← `subject`, `.client_id` ← `claims.client_id`, `.user_id` ← `claims.sub` |

When `org_id` is absent from claims, the identity envelope sets `org_id` to `null`.

## Configuration

```yaml
http_clients:
  - name: registry-mtls
    timeout: "30s"
    client_cert_source:
      type: file
      cert: "./local/client.crt"
      key: "./local/client.key"

credential_sources:
  - name: basic-auth
    type: authorization_basic_auth
  - name: authorization-bearer
    type: authorization_bearer_opaque

trust_store:
  type: stub_store
  validators:
    - name: registry-auth
      type: lua_validator
      script_file: ./configs/scripts/registry_auth.lua
      credential_types: ["basic_auth"]
      http_client: registry-mtls
      config:
        registry_url: "https://container-registry-authorizer.stage.api.redhat.com/v1/authentication"
        trust_domain: "registry.redhat.com"
        username_pattern: "^%d*|.+"
      caching:
        type: in_memory
        ttl: "5m"
```

### Validator Config Fields

| Field | Required | Description |
|-------|----------|-------------|
| `script_file` | Yes | Path to the Lua script |
| `credential_types` | Yes | Must include `"basic_auth"` |
| `http_client` | No | Name of a client from `http_clients` registry (provides mTLS) |
| `config.registry_url` | Yes | HTTPS URL of the registry authorization service |
| `config.trust_domain` | Yes | Trust domain assigned to validated results |
| `config.username_pattern` | No | Lua pattern usernames must match |
| `caching.type` | No | `in_memory`, `distributed`, or `none` |
| `caching.ttl` | No | Cache duration for successful validations |

### HTTP Client Config Fields

| Field | Required | Description |
|-------|----------|-------------|
| `name` | Yes | Identifier referenced by `http_client` on the validator |
| `timeout` | No | HTTP client timeout (default `30s`) |
| `client_cert_source.type` | No | Certificate source type (`file`) |
| `client_cert_source.cert` | Yes (if mTLS) | Path to client certificate |
| `client_cert_source.key` | Yes (if mTLS) | Path to client private key |

## Security Considerations

- **Credential removal**: The `Authorization` header is stripped from requests forwarded to backends.
- **Cache key derivation**: Cache keys are derived from the JSON serialization of `validate_cache_key()` output (credential type, username, password). The caching wrappers handle key hashing.
- **mTLS**: Client certificate authentication to the registry service is configured via the named HTTP client.
- **Lua sandbox**: The validation script runs in a restricted Lua environment with no filesystem, OS, or debug access. Only the parsec services (`config`, `json`, `http`, `base64`, `url`, `audit`) and the `base`, `table`, `string`, and `math` standard libraries are available. See the [Lua security model](../internal/datasource/LUA_DATASOURCE.md#security-model).
- **Response size limit**: HTTP responses from the registry service are capped at 1 MiB. A larger body returns an error to the script, which raises and fails validation.
- **URL schemes**: `registry_url` must use `http` or `https` (use `https` in production). Other schemes are rejected.

## Testing

Key test scenarios:
- Successful validation with claim extraction
- Username pattern rejection
- Cache hit / cache miss
- Registry returns non-200 / denies access / returns malformed JSON
- Username parsing edge cases (multiple pipes, empty parts)
- BasicAuth extraction (case-insensitive scheme, invalid base64, coexistence with bearer)
- Credential JSON roundtrip serialization for `BasicAuthCredential`
