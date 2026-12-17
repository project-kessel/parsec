# Cert Auth Design

## Overview

Cert auth extends parsec's credential system to authenticate systems via forwarded client certificate headers. A TLS-terminating proxy (e.g., Akamai CDN) validates the client certificate and forwards the subject and issuer as HTTP headers. Parsec extracts these headers via `ForwardedClientCertCredentialSource`, validates the certificate identity against **RHSM** (rhsm-api) using a Lua validator script, and maps the result into an `x-rh-identity` envelope via CEL.

Parsec resolves the certificate CN to an owning account by calling RHSM's `findOwner` service-to-service endpoint directly over mTLS, replacing the previous Back Office Proxy (BOP) hop.

## End-to-End Flow

```
Envoy CheckRequest (x-rh-certauth-cn, x-rh-certauth-issuer headers)
  |
  v
[ForwardedClientCertCredentialSource.Extract]
  - Reads subject from configured subject_header (e.g., "x-rh-certauth-cn")
  - Reads issuer from configured issuer_header (e.g., "x-rh-certauth-issuer")
  - Returns ForwardedClientCertCredential{Subject, Issuer}
  - Marks both headers in HeadersUsed
  |
  v
[TrustStore.Validate]
  - Routes by credential type (forwarded_client_cert → LuaValidator)
  |
  v
[CacheableLuaValidator.Validate]
  - Checks cache using key derived from validate_cache_key() → returns cached Result on hit
  - Runs validate() in Lua sandbox:
    - Parses CN value from subject string (/CN=<consumer UUID>)
    - Calls RHSM GET <http_client.base_url>/<rhsm_path>/<url-encoded CN>/findOwner
      with Accept: application/json over mTLS via the named http_client
    - Unwraps the APIResponse envelope ({"body":{...}}) and parses
      accountNumber, orgId, type
  - Returns trust.Result with cert-specific claims
  |
  v
[CEL Claim Mapper]
  - Detects cert auth via subject.issuer.startsWith("x509://")
  - Maps claims into x-rh-identity envelope with type "System"
  |
  v
[Response]
  - Issued tokens set as response headers
  - Original cert auth headers removed (security boundary)
```

## Components

### ForwardedClientCertCredentialSource

Implements `CredentialSource`. Extracts certificate subject and issuer from configurable HTTP headers.

```go
type ForwardedClientCertCredentialSource struct {
    SourceName    string
    SubjectHeader string  // e.g., "x-rh-certauth-cn"
    IssuerHeader  string  // e.g., "x-rh-certauth-issuer"
}
```

**Extraction logic:**
1. Read subject value from configured `subject_header`
2. Read issuer value from configured `issuer_header`
3. If both are absent, return `nil, nil` (no credential found)
4. If one is present but the other is missing, return an error
5. Return `CredentialExtraction` with `ForwardedClientCertCredential{Subject, Issuer}` and `HeadersUsed` containing both header names

Returns `nil, nil` when neither header is present, allowing coexistence with other credential sources (e.g., bearer) in the same source chain.

### Lua Validator Script (`forwarded_client_cert_auth.lua`)

Validates `ForwardedClientCertCredential` by calling RHSM's findOwner endpoint. The script runs inside parsec's Lua sandbox with access to `config`, `json`, `url`, and `http` modules.

**`validate(input)` steps:**
1. Read `rhsm_path`, `trust_domain`, `issuer_host` from `config.get()`
2. Read `input.credential.subject` and `input.credential.issuer`
3. Reject if either is nil or empty (return `nil`)
4. Parse CN value from subject string using pattern `/CN=([^/]+)`; fall back to the raw subject when no CN component is present
5. `GET rhsm_path .. "/" .. url.encode(cn_value) .. "/findOwner"` with `Accept: application/json`, using the named HTTP client from the `http_clients` registry (mTLS is configured on that client)
6. Error if response is nil (raises Lua `error()`)
7. Reject non-200 status codes (return `nil`)
8. Parse JSON response; reject if it is not a table or lacks a `body` table (rhsm-api wraps payloads in an `APIResponse` envelope)
9. Reject if both `accountNumber` and `orgId` are absent inside `body`
10. Return result table with `subject`, `issuer`, `trust_domain`, and claims

**`validate_cache_key(input)` steps:**
1. Return a table containing `credential.type`, `credential.subject`, and `credential.issuer`
2. This defines which input fields affect the validation result

**Result claims:**

| Claim | Value | Source |
|-------|-------|--------|
| `account_number` | Account number | RHSM response `body.accountNumber` |
| `org_id` | Organization ID | RHSM response `body.orgId` |
| `cert_type` | Certificate type (e.g., `system`, `satellite`) | RHSM response `body.type` |
| `cn` | Parsed CN value | Extracted from subject `/CN=<uuid>` |

The validator's returned `issuer` is `"x509://" .. issuer_host .. "/" .. url.encode(cert_issuer)`.

### RHSM Authentication

Authorization is delegated to RHSM. rhsm-api's Caddy auth sidecar authenticates the request via the mTLS client certificate and maps the certificate's client identity to roles. The findOwner endpoint requires two client-role grants:

- **`api_access`** — required by rhsm-api's `ClientMW` for all v1 endpoints
- **`candlepin_admin`** — required by the route-specific role middleware for findOwner

```
GET /v1/candlepin/consumers/{uuid}/findOwner
  → ClientMW (client role check: api_access)
  → hasCandlepinAdminRoleMW (client role check: candlepin_admin)
  → handleFindOwner (no user token required)
  → { "body": { accountNumber, orgId, activationKeys, type, username } }
```

Two things are therefore required for a working deployment:

1. A client certificate/key mounted for the named `http_client` (e.g., an RHCS service-account cert managed by app-sre's `openshift-rhcs-certs` integration).
2. The certificate's client identity (the `UID` on RHCS service account certs) must be included in both the `api_access` and `candlepin_admin` role client lists in rhsm-api's sidecar config. Without either grant, RHSM returns `403 {"error":{"code":403,"message":"Forbidden"}}`.

Parsec makes no use of BOP shared secrets, API tokens, proxy-proof headers, or environment-routing headers; the trusted-proxy guarantee is the mTLS client identity itself.

### Caching

Successful validations are cached to avoid repeated RHSM calls. Caching is split into two layers:

1. **Key definition (Lua)**: `validate_cache_key(input)` returns a table with only `credential.type`, `credential.subject`, and `credential.issuer`. The Go caching layer serializes this to JSON and uses it as the cache key.

2. **Storage (Go)**: Configured via the `caching:` YAML block on the validator:
   - `in_memory` — local map
   - `distributed` — groupcache for cluster-wide caching
   - `none` — caching disabled

### HTTP Client

The Lua script makes HTTP calls via a named HTTP client resolved from the `http_clients` registry. The RHSM connection requires mTLS: the client's `client_cert_source` supplies the service certificate/key, and `ca_cert` selects the CA bundle used to verify the RHSM API server.

### CEL Integration

Cert auth is detected in CEL mapper expressions by checking the issuer set by the Lua validator:

```cel
has(subject.issuer) && subject.issuer.startsWith("x509://")
```

The CEL script maps cert auth results into a `System` type identity envelope:

```json
{
  "identity": {
    "auth_type": "cert-auth",
    "account_number": "...",
    "org_id": "...",
    "type": "System",
    "system": {
      "cn": "...",
      "cert_type": "..."
    },
    "internal": {
      "org_id": "...",
      "cross_access": false,
      "auth_time": ...
    }
  },
  "entitlements": {}
}
```

## Configuration

```yaml
http_clients:
  - name: rhsm
    timeout: "5s"
    base_url: "https://api.rhsm.stage.redhat.com"  # or https://api.rhsm.redhat.com in prod
    ca_cert: "/etc/parsec/secrets/it-ca-bundle/it-ca-bundle.crt"
    client_cert_source:
      type: file
      cert: "/etc/parsec/secrets/rhcs-certs/tls.crt"
      key: "/etc/parsec/secrets/rhcs-certs/tls.key"

credential_sources:
  - name: cert-auth
    type: forwarded_client_cert_auth
    subject_header: "x-rh-certauth-cn"
    issuer_header: "x-rh-certauth-issuer"
  - name: authorization-bearer
    type: authorization_bearer_opaque

trust_store:
  type: stub_store
  validators:
    - name: cert-auth
      type: lua_validator
      script_file: ./configs/scripts/forwarded_client_cert_auth.lua
      credential_types: ["forwarded_client_cert"]
      http_client: rhsm
      config:
        rhsm_path: "/v1/candlepin/consumers"
        trust_domain: "cert.stage.redhat.com"
        issuer_host: "rhsm.stage.redhat.com"      # rhsm.redhat.com in prod
      caching:
        type: in_memory
        ttl: "5m"
```

### Credential Source Config Fields

| Field | Required | Description |
|-------|----------|-------------|
| `name` | Yes | Unique identifier |
| `type` | Yes | Must be `forwarded_client_cert_auth` |
| `subject_header` | Yes | Header containing the certificate subject |
| `issuer_header` | Yes | Header containing the certificate issuer |

### Validator Config Fields

| Field | Required | Description |
|-------|----------|-------------|
| `script_file` | Yes | Path to the Lua script |
| `credential_types` | Yes | Must include `"forwarded_client_cert"` |
| `http_client` | Yes | Name of an mTLS-capable client from the `http_clients` registry |
| `config.rhsm_path` | Yes | Path prefix for findOwner (`/v1/candlepin/consumers`) |
| `config.trust_domain` | Yes | Trust domain assigned to validated results |
| `config.issuer_host` | Yes | Host used when building the `x509://` issuer URI |
| `caching.type` | No | `in_memory`, `distributed`, or `none` |
| `caching.ttl` | No | Cache duration for successful validations |

### Deployment

| Requirement | Stage | Prod |
|-------------|-------|------|
| RHSM base URL | `https://api.rhsm.stage.redhat.com` | `https://api.rhsm.redhat.com` |
| `issuer_host` | `rhsm.stage.redhat.com` | `rhsm.redhat.com` |
| Client cert | parsec's RHCS service-account cert (`rhcs-certs` secret) | parsec's prod RHCS service-account cert (provisioned via app-interface) |
| RHSM role grants | cert identity granted `api_access` and `candlepin_admin` by rhsm-api | cert identity granted `api_access` and `candlepin_admin` by rhsm-api |
| CA bundle | `it-ca-bundle` secret | `it-ca-bundle` secret |

The Red Hat IT CA bundle is mounted from the `it-ca-bundle` secret. The client certificate/key are mounted from the RHCS service-account secret managed by the `openshift-rhcs-certs` app-interface integration.

## Security Considerations

- **Credential removal**: The `x-rh-certauth-cn` and `x-rh-certauth-issuer` headers are stripped from requests forwarded to backends.
- **mTLS client identity**: RHSM authorizes the request via the mTLS client certificate; the mapped client identity must be granted both the `api_access` and `candlepin_admin` roles by rhsm-api's Caddy auth sidecar. A cert that is trusted at the TLS layer but not granted either role gets `403`.
- **CN sanitization**: The CN is URL-encoded before being interpolated into the request path.
- **Cache key derivation**: Cache keys include credential type, subject, and issuer. The caching wrappers handle key hashing.
- **Lua sandbox**: The validation script runs in a restricted Lua environment — only `config`, `json`, `url`, and `http` modules are available.
- **Secret management**: No shared secrets are handled by parsec for this flow; the only credential material is the mounted client certificate/key.

## Testing

Two layers of tests exist for the direct-RHSM flow:

- **Hermetic** (`test/e2e/hermetic_authz_cert_auth_test.go` and `configs/examples/parsec-cert-auth-hermetic.yaml`): an HTTP fixture serves a canned findOwner response (`{"body":{"accountNumber":…,"orgId":…,"type":…}}`) from `https://rhsm.example.redhat.com/v1/candlepin/consumers/<cn>/findOwner`, letting the full Extract → Validate → CEL → Check pipeline run without network access.
- **Live stage**: run parsec with `./local/parsec-cert-auth-stage.yaml` (mTLS against `https://api.rhsm.stage.redhat.com`) and send a Check via grpcurl with `x-rh-certauth-cn: /CN=<consumer UUID>`; a 200 from findOwner must produce an allow decision with a System-type `x-rh-identity`. A registered client identity is required; without the `api_access` and `candlepin_admin` grants, RHSM returns 403 and validation is rejected.

Key test scenarios:
- Successful validation with claim extraction (simple CN, compound subject)
- Missing subject header (partial extraction → error)
- Missing issuer header (partial extraction → error)
- No cert headers present (nil extraction, falls through to next source)
- RHSM returns non-200 (validation rejected)
- CN parsing from various subject formats
- Cache key derivation (`CacheableLuaValidator.CacheKey`)
- Credential JSON roundtrip serialization for `ForwardedClientCertCredential`
- CEL mapper produces correct System type identity envelope
