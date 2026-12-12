# parsec Configuration

parsec uses a flexible configuration system based on [koanf](https://github.com/knadh/koanf) that supports multiple formats and sources.

## Quick Start

1. Copy an example configuration:
   ```bash
   cp configs/examples/parsec-minimal.yaml configs/parsec.yaml
   ```

2. Edit the configuration to match your environment

3. Run parsec (it will automatically load `./configs/parsec.yaml`):
   ```bash
   ./bin/parsec serve
   ```

## Configuration Sources

parsec loads configuration from multiple sources in order of precedence (highest to lowest):

1. **Command-Line Flags** - Override specific values via CLI
2. **Environment Variables** - Override any config value
3. **Configuration File** - YAML, JSON, or TOML format

### Command-Line Flags

Override specific configuration values via command-line flags (highest precedence):

```bash
# Use custom config file
./bin/parsec serve --config=/etc/parsec/config.yaml

# Override server ports
./bin/parsec serve --server-grpc-port=9091 --server-http-port=8081

# Override trust domain
./bin/parsec serve --trust-domain=prod.example.com

# Combine multiple overrides
./bin/parsec serve --config=./my-config.yaml --server-grpc-port=9091 --trust-domain=prod.example.com

# Override observability settings
./bin/parsec serve --observability-type=logging --observability-log-level=debug

# Use a deployment-specific audit event prefix instead of the default parsec_
./bin/parsec serve --observability-type=audit --observability-event-prefix=insights_

# Override trust store type
./bin/parsec serve --trust-store-type=filtered_store
```

**Flag Naming Convention:**

All configuration options have corresponding command-line flags. Flag names are derived from the config file structure:
- Config path: `server.grpc_port` → Flag: `--server-grpc-port`
- Config path: `trust_domain` → Flag: `--trust-domain`
- Config path: `observability.log_level` → Flag: `--observability-log-level`

The conversion rule: replace dots (`.`) and underscores (`_`) with hyphens (`-`).

**Common flags:**
- `--config, -c` - Config file path
- `--server-grpc-port` - gRPC server port (overrides `server.grpc_port`)
- `--server-http-port` - HTTP server port (overrides `server.http_port`)
- `--trust-domain` - Trust domain for issued tokens (overrides `trust_domain`)
- `--trust-store-type` - Trust store type (overrides `trust_store.type`)
- `--observability-type` - Observability type: audit, logging, noop, metrics, composite
- `--observability-log-level` - Log level: debug, info, warn, error
- `--observability-event-prefix` - Prefix for all audit event names (default: `parsec_`)

View all available flags:
```bash
./bin/parsec serve --help
```

### Audit logging

Audit correlation reads the standard `x-request-id` from the checked HTTP
request or incoming gRPC metadata. The HTTP token endpoint carries that header
through its internal gateway hop. Missing or invalid IDs receive a local UUID.
Parsec stores the ID in context for observability; it does not add or rewrite
request-ID headers on authorization responses, client responses, or dependency
requests. There is no `request_id_headers` configuration setting.

Token exchanges intentionally omit `request.source_ip`: the filtered
`request_context.ip_address` is client-supplied context, not the exchange
caller's network address. Context values do not replace the exchange endpoint
fields (`protocol: grpc`, `method: POST`, `path: /v1/token`), including when
the HTTP gateway handles the exchange. Authorization checks retain their
checked-request source IP.

Audit principal attributes (`observability.audit_principal_claims`) are off
unless configured. To retain script audit signals, include `type: audit` in the
observer list, for example:

```yaml
observability:
  type: composite
  # Allowlist for audit.record() metadata keys. Keys that are not listed are
  # stripped and the signal is kept. When omitted, all metadata keys are
  # stripped (fail-closed). An explicit list is required for production use.
  audit_metadata_keys:
    - "target_account_number"
    - "target_org_id"
    - "employee_user_id"
    - "employee_account_number"
    - "employee_org_id"
    - "dependency_status"
  # Validated claims copied into subject.attributes / actor.attributes.
  # The first claim holding a non-empty string wins; dots reach nested claims.
  audit_principal_claims:
    org_id: ["org_id", "rh-org-id", "organization.id", "account_id"]
    account_number: ["account_number", "organization.account_number"]
  observers:
    - type: audit
    - type: logging
```

Claim paths are tried in order. The Console nested account number and RHSM
string account ID are fallbacks; existing paths keep precedence. Missing,
blank and non-string values are skipped, without numeric conversion.

The Go `audit.New()` constructor also strips all signal metadata by default,
retaining the signal and counting stripped keys in
`resource.metadata_keys_stripped`. An explicit empty allowlist has the same
effect; a populated allowlist retains only its keys. Direct Go callers can
explicitly opt into unrestricted keys with `WithAllowedMetadataKeys(nil)`;
text and length validation still apply. The underlying `Collector` retains
its existing nil-allowlist semantics. YAML omission does not opt into allow-all.

The audit observer emits one `<prefix>request` record per request, plus the
`process_status` and `key_rotation` lifecycle events. It emits no
deployment-specific events. `subject.validation` and `actor.validation` carry
each principal's own credential validation result (`outcome` and, when not a
success, `reason_code`), independently of the request outcome; they are
absent when the credential was never validated. Scripts and CEL policies
describe what happened with signals, listed in `signals`.

Deployment-specific event names are derived from the request record by the
log pipeline. The events earlier builds emitted map to the record as follows:

| Earlier event | Request record where |
|---|---|
| `authorize` | `action == "authorize"` |
| `dependency_failure` | `reason_code == "dependency_failure"`, or a signal with that `reason_code`; `resource.failed_component` names the component |
| `validate_ssl_cert` | `subject.credential_type` is `mtls` or `forwarded_client_cert`; result in `subject.validation` |
| `verify_psk` | `actor.credential_type == "header"`; result in `actor.validation` |
| `supplemental_user_data_failure` | a signal with `operation == "user_enrichment"` and `outcome == "failure"` |
| `compliance_failure` | a signal with `operation == "export_compliance"` and `outcome == "failure"`; cause in `classification` |
| `auth_compliance_failure` | a signal with `source == "policy"` and `classification == "compliance_denied"` |

Signals recorded inside a data source's `fetch()` are not recorded again when
the data source result comes from cache. Decision evidence belongs where that
result is consumed; compliance denial records a policy signal on both cache
miss and hit.

`resource.failed_component` identifies the first observed component failure,
which may have recovered and need not cause the terminal request outcome.
Earlier dependency failures do not replace `internal_error` for an unrelated
policy or filter error. Principal validation results and extension signals
carry their own outcomes independently.

Audit `resource.requested_token_types` contains the effective issuance request,
including defaults. Token types are named when an issuer is configured for
them and their names are nonempty UTF-8 text of at most 256 bytes, with no
control characters or surrounding whitespace. Other types appear as
`unrecognized`, because on the token exchange path a type is a client-supplied
string. This audit validation does not change issuance behavior.
`resource.signals_rejected`
counts signals that were discarded, including a script's `audit.record()` call
with an unknown field or malformed metadata. `resource.token_types` contains successfully minted types.
A type minted before another type fails can appear there even though the
overall request is denied and no tokens are delivered.

### Configuration File

By default, parsec looks for `./configs/parsec.yaml`. You can specify a different path:

```bash
./bin/parsec serve --config=/etc/parsec/config.yaml
```

Or via environment variable:

```bash
export PARSEC_CONFIG=/etc/parsec/config.yaml
./bin/parsec serve
```

### Supported Formats

parsec auto-detects the format based on file extension:

- **YAML**: `.yaml` or `.yml` (recommended)
- **JSON**: `.json`
- **TOML**: `.toml`

See `examples/` directory for configuration examples in each format.

### Environment Variables

Environment variables override config file values. Use the `PARSEC_` prefix:

- Use **double underscore (`__`)** for nested fields
- Use **single underscore (`_`)** as part of field names

Examples:

```bash
# Override server ports
export PARSEC_SERVER__GRPC_PORT=9091
export PARSEC_SERVER__HTTP_PORT=8081

# Override trust domain
export PARSEC_TRUST_DOMAIN=prod.example.com

# Start parsec
./bin/parsec
```

Mapping rules:
- `PARSEC_SERVER__GRPC_PORT` → `server.grpc_port`
- `PARSEC_TRUST_DOMAIN` → `trust_domain`
- `PARSEC_TRUST_STORE__TYPE` → `trust_store.type`

## Configuration Reference

### Server

Network-level server configuration:

```yaml
server:
  grpc_port: 9090  # gRPC server port (ext_authz, token exchange)
  http_port: 8080  # HTTP server port (gRPC-gateway transcoding)
```

### Trust Domain

```yaml
trust_domain: "parsec.example.com"  # Audience for issued tokens
```

### Authorization Server (ext_authz)

Configure the Envoy ext_authz server behavior (optional). The `policy` section
controls how the authz check policy decides whether to issue tokens, pass
through, or deny each request. The `drop_headers` and `drop_cookies` sections
list headers and cookies that are unconditionally removed from upstream
requests:

```yaml
authz_server:
  drop_headers:
    - x-rh-certauth-cn
    - x-rh-certauth-issuer
    - x-rh-insights-certauth-secret
    - x-rh-insights-gateway-secret
    - x-rh-insights-env
    - x-rh-identity
    - cs_jwt
  drop_cookies:
    - cs_jwt
  policy:
    type: static_authenticated    # denies anonymous, issues configured token types
    token_types:
      - type: "urn:ietf:params:oauth:token-type:txn_token"
        header_name: "Transaction-Token"
      - type: "urn:ietf:params:oauth:token-type:access_token"
        header_name: "Authorization"
```

If not specified, defaults to `static_authenticated` issuing a transaction
token in the `Transaction-Token` header.

#### Header deny-list (`drop_headers`)

`drop_headers` lists header names that are unconditionally removed from
requests forwarded to upstream services. This prevents clients from injecting
security-sensitive headers (credential or gateway-trust headers) that upstream
services might trust.

These headers are removed on every allowed request, regardless of which
credential source matched. They complement the credential-source-driven
removal (`HeadersUsed`) which only strips headers consumed by the matched
source. When a header appears in both `drop_headers` and a credential source's
`HeadersUsed`, it is deduplicated in the Envoy response.

**Include any header that `policy.token_types` issues** (e.g. `x-rh-identity`)
if your policy also allows anonymous access on some paths
(`allow_anonymous_without_issue_paths`). On those paths no replacement token
is issued, so an unstripped client-supplied value would pass through to
upstream services unchanged — effectively letting an anonymous client spoof
an identity header. On the `Issue` path, parsec automatically excludes any
`drop_headers` entry that matches an issued token's `header_name` from the
removal list, so the token it just issued is never deleted; the removal only
applies when that header's value did not come from parsec's own issuance.

#### Cookie deny-list (`drop_cookies`)

`drop_cookies` lists cookie *names* (not header names) that are
unconditionally stripped from the `Cookie` header on upstream requests.

This is necessary because `drop_headers` can only remove whole HTTP headers
by name — it cannot reach into the `Cookie` header to remove an individual
cookie value. A credential like `cs_jwt` normally travels as a cookie, not a
standalone header. If a request presents credentials on multiple channels
(e.g. a `cs_jwt` cookie *and* an `Authorization: Bearer` header), and the
bearer source matches first, the matched source's `HeadersUsed` only covers
`authorization` — the `cs_jwt` cookie is left untouched unless it is also
listed in `drop_cookies`.

Cookie names are case-sensitive per [RFC 6265](https://www.rfc-editor.org/rfc/rfc6265) and are not normalized, unlike
`drop_headers` entries (which are lowercased).

**Policy types:**

- `static_authenticated` — denies anonymous subjects; issues configured token types for authenticated subjects. Optionally allows anonymous access on specific URL paths via `allow_anonymous_without_issue_paths`.

#### Optional authentication (`allow_anonymous_without_issue_paths`)

Add `allow_anonymous_without_issue_paths` to the `static_authenticated` policy to
allow unauthenticated access on specific URL paths (e.g. OpenAPI specs, public
static assets). On matching paths, anonymous requests are allowed without issuing
tokens; authenticated requests still receive configured token headers (e.g.
`x-rh-identity`). All other paths require authentication.

Requests with invalid or malformed credentials are rejected before the policy
runs. Optional-auth applies only when no subject credential is present.

Patterns use [RE2](https://github.com/google/re2/wiki/Syntax) regex syntax.
Each pattern is implicitly anchored to a full-path match (wrapped in
`^(?:...)$`), so you do not need explicit `^` or `$` anchors. In YAML, escape
backslashes for literal dots (`\\.`). Query strings are stripped from the
request path before matching.

```yaml
authz_server:
  policy:
    type: static_authenticated
    allow_anonymous_without_issue_paths:
      - "/api/[^/]+/v[0-9]+(\\.[0-9]+)?/openapi.json"
      - "/api/pulp/api/v3/status/"
      # See configs/examples/parsec-optional-auth.yaml for the full 3scale list
    token_types:
      - type: "urn:redhat:params:oauth:token-type:rh-identity"
        header_name: "x-rh-identity"
```

Without `allow_anonymous_without_issue_paths` or `allow_anonymous_without_issue_rules`, the policy denies all anonymous requests.

For paths whose anonymous behavior differs by hostname, add host-aware rules with `allow_anonymous_without_issue_rules`. Host and path patterns are both full-match RE2 expressions. These rules are additive; existing path-only rules remain global and continue to allow their paths on every host. If a path needs host-specific behavior, do not also include that path in the global list.

```yaml
authz_server:
  policy:
    allow_anonymous_without_issue_rules:
      - hosts:
          - "nsgw\\.apps\\.rosa\\.hccs01ue1\\.t2w6\\.p3\\.openshiftapps\\.com"
        paths:
          - "/api/example/openapi.json"
```

The request host is the cluster gateway hostname that Parsec receives, not the customer-facing hostname. Host matching is normalized case-insensitively and an optional port is ignored. Query strings are ignored for path matching. A future change may support matching a configurable header such as `x-rh-edge-host` for customer-facing hostnames.

### Exchange Server

Configure the token exchange server behavior:

```yaml
exchange_server:
  claims_filter:
    type: stub  # Allow all claims (passthrough)
```

The claims filter controls which request_context claims actors can provide. This is separate from the network-level `server` configuration.

### Trust Store

The trust store manages credential validators:

```yaml
trust_store:
  type: stub_store  # or "filtered_store"
  validators:
    - name: my-validator  # Required for filtered_store
      type: jwt_validator  # jwt_validator, json_validator, unsigned_json_validator, lua_validator, stub_validator
      issuer: "https://idp.example.com"
      jwks_url: "https://idp.example.com/.well-known/jwks.json"
      trust_domain: "example.com"
      refresh_interval: "15m"
```

**Validator Types:**

- `jwt_validator` - Validates JWT tokens with JWKS
- `json_validator` - Validates unsigned JSON credentials in `trust.Result` shape
- `unsigned_json_validator` - Validates IETF unsigned JSON subject tokens (`{"sub": "..."}`). Production MUST ForActor-filter this validator; without a filter any caller can assert any `sub`.
- `lua_validator` - Validates credentials with a Lua `validate(input)` script.
  Runs in the same Lua sandbox as Lua data sources, and its HTTP responses are
  capped at 1 MiB (see [Lua Script Sandbox](#lua-script-sandbox))
- `stub_validator` - Testing validator (accepts any non-empty token)

**Lua Validator Example:**

```yaml
trust_store:
  type: filtered_store
  validators:
    - name: introspection-validator
      type: lua_validator
      credential_types: ["bearer"]
      script: |
        function validate(input)
          local resp = http.post(
            config.get("introspection_url"),
            json.encode({token = input.credential.token}),
            {["Content-Type"] = "application/json"}
          )
          if resp.status ~= 200 then
            return nil
          end
          local body = json.decode(resp.body)
          if not body.active then
            return nil
          end
          return {
            subject = body.sub,
            issuer = config.get("issuer"),
            trust_domain = config.get("trust_domain"),
            claims = body,
            expires_at = body.exp,
            audience = body.aud,
            scope = body.scope
          }
        end

        function validate_cache_key(input)
          return {
            credential = {
              type = input.credential.type,
              token = input.credential.token
            }
          }
        end
      config:
        introspection_url: "https://idp.example.com/introspect"
        issuer: "https://idp.example.com"
        trust_domain: "example.com"
      http:
        timeout: 5s
      caching:
        type: in_memory
        ttl: 5m
```

Lua validators with caching must define `validate_cache_key(input)`. For
distributed caching, the returned table must include enough credential material
to rerun `validate(input)` on a peer cache miss.

**Filtered Store** (optional):

```yaml
trust_store:
  type: filtered_store
  validators:
    - name: prod-validator
      # ... validator config ...
  filter:
    type: cel
    script: |
      actor.trust_domain == "prod.example.com" && 
      validator_name == "prod-validator"
```

**Filter Types:**

- `cel` - CEL expression that evaluates to boolean
- `any` - Composite filter that allows if any sub-filter allows
- `passthrough` - Allows all validators (no filtering)

**Composite Filter Example:**

```yaml
trust_store:
  type: filtered_store
  validators:
    - name: prod-validator
    - name: dev-validator
    - name: admin-validator
  filter:
    type: any  # Allow if ANY condition matches
    filters:
      - type: cel
        script: actor.trust_domain == "prod.example.com"
      - type: cel
        script: actor.claims.admin == true
      - type: cel
        script: validator_name == "dev-validator"
```

### HTTP Clients

Named HTTP clients are defined once at the top level and referenced by consumers
(data sources, validators, etc.). A client named `"default"` is always available;
if not explicitly defined, one is auto-created with a 30s timeout.

```yaml
http_clients:
  # Override the stock default (all consumers get this unless they specify otherwise)
  - name: "default"
    timeout: "15s"

  # Named client with bearer token authentication
  - name: "user-api"
    timeout: "10s"
    http_auth:
      type: "bearer"
      token: "my-static-token"

  # Named client with static or env-resolved request headers (BOP)
  - name: "backoffice-proxy"
    timeout: "30s"
    ca_cert: "./local/it-ca-bundle.crt"
    http_auth:
      type: headers
      headers:
        x-rh-clientid:
          env: PARSEC_BOP_CLIENT_ID
        x-rh-apitoken:
          env: PARSEC_BOP_TOKEN

  # Named client with mutual TLS (client certificates)
  - name: "internal-service"
    timeout: "5s"
    client_cert_source:
      type: "file"
      cert: "/etc/parsec/certs/client.pem"
      key: "/etc/parsec/certs/client-key.pem"

  # Shared host for Lua relative URLs (RFC 3986 origin-form: scheme + host, no path)
  - name: "entitlements"
    timeout: "5s"
    base_url: "https://entitlements.internal.example.com"
```

**Fields:**

- `name` (required) - Unique name for this client
- `timeout` - Default request timeout (e.g. `"30s"`, `"1m"`). Default: 30s
- `base_url` - Optional origin (`http://` or `https://` host only, no path) that relative Lua `http.get`/`post`/`request` URLs resolve against as `{base}{path}` (for example `/v1/compliance` → `https://host.example/v1/compliance`). A trailing slash on the base is allowed. Values with a path prefix, query, fragment, embedded user info (`user:pass@`), or non-http(s) scheme are rejected at startup. When `http_auth` is configured on the same client, `base_url` must use `https://` (`http://` is rejected so credentials are not sent over plaintext). Clients without `http_auth` may still use `http://`. Absolute Lua URLs (scheme present) are used as-is. Empty/absent preserves previous absolute-URL-only behavior. Invalid values (missing scheme or host) also fail at startup. Overlay: `PARSEC_HTTP_CLIENTS__N__BASE_URL` (index `N` is the list slot; reorder → update the index).
- `ca_cert` - Optional PEM CA file appended to the system root pool for this client
- `http_auth` - HTTP-layer authentication (header-based)
  - `type` - Auth mechanism: `"bearer"`, `"headers"` (future: `"oauth2_client_credentials"`)
  - `token` - Static bearer token value (bearer type)
  - `headers` - Map of header name to string value, or `{env: VAR}` (headers type). Empty env vars fail at startup.
  - Clients with `http_auth` only follow redirects that keep the same scheme,
    host, and port. A redirect to another origin, or from `https` to `http`,
    fails the request so the credentials are never sent there. Clients
    without `http_auth` keep Go's default redirect behaviour.
- `client_cert_source` - Client certificate source for mTLS
  - `type` - Source type: `"file"` (future: `"vault"`, `"k8s_secret"`)
  - `cert` - Path to client certificate PEM (file type)
  - `key` - Path to client private key PEM (file type)

**Consumer reference:** Data sources and validators can reference a client by name
(`http_client: "user-api"`) or define one inline (`http: {timeout: "5s"}`).
When neither is set, the `"default"` client is used. JWT validators use the
`*http.Client` only; they ignore `base_url` (JWKS URLs are already absolute).

A Lua data source can pass a path to `http.get` when the named client has
`base_url` set:

```yaml
http_clients:
  - name: entitlements
    timeout: "5s"
    base_url: "https://entitlements.internal.example.com"

data_sources:
  - name: export_compliance
    type: lua
    http_client: entitlements
    config:
      compliance_api: "/v1/compliance"
```

### Data Sources

Data sources enrich tokens with external data:

```yaml
http_clients:
  - name: rbac
    timeout: "10s"
    base_url: "https://rbac.internal.example.com"
    # RBAC auth is via x-rh-identity on each request (3scale parity); no http_auth here.

data_sources:
  - name: identity-policy
    type: static
    data:
      internal_idp_target: "https://sso.redhat.com/auth/realms/internal"
      role_fallback_enabled: true
      cross_access_bypass_is_internal: false
  - name: cross_account
    type: lua
    script_file: ./configs/scripts/cross_account.lua
    http_client: rbac
    config:
      rbac_path: "/api/rbac/v1/cross-account-requests/"
  - name: user_roles
    type: lua
    script_file: ./scripts/user_roles.lua  # Or use inline script
    http_client: "user-api"  # Reference a named HTTP client
    config:  # Available to Lua script via config.get()
      api_url: "https://api.example.com"
      api_key: "secret-key"  # Inject via env: PARSEC_DATA_SOURCES__0__CONFIG__API_KEY
    caching:
      type: in_memory  # or "distributed", "none"
      ttl: 5m
  - name: partner_data
    type: lua
    script_file: ./scripts/partner.lua
    http:  # Inline client definition (same schema, no name)
      timeout: "5s"
      http_auth:
        type: "bearer"
        token: "partner-token"
    max_response_bytes: 65536  # Optional; default 1048576 (1 MiB)
```

**HTTP Client Configuration:**

- `http_client` - Name of a client from the `http_clients` registry
- `http` - Inline client definition (mutually exclusive with `http_client`)
- When neither is set, the `"default"` client is used

**Response Size Limit:**

- `max_response_bytes` - Maximum size of each HTTP response body a Lua data
  source script reads. Unset or `0` means 1 MiB. Negative values fail startup.
  A larger response returns `(nil, error)` to the script instead of a body.

**Caching Types:**

- `in_memory` - Local cache (single instance)
- `distributed` - Groupcache-based distributed cache
- `none` - No caching

Lua data sources with caching must define `fetch_cache_key(input)`. The returned
table is used as cache key material and must contain enough input to rerun
`fetch(input)` on a distributed cache miss.

### Export compliance (RHCLOUD-49359)

Fail-open Lua data source. CEL calls it on User jwt-auth unless Envoy sets
`context_extensions.export_compliance: "false"`. Absent key defaults to on
(same schema default as `auth_sso_jwt`). If the DS is not registered,
`datasource()` returns null and the check is skipped (fail-safe).

```yaml
http_clients:
  - name: entitlements
    timeout: "5s"
    base_url: "https://entitlements.internal.example.com"

data_sources:
  - name: export_compliance
    type: lua
    script_file: ./configs/scripts/export_compliance.lua
    http_client: entitlements
    config:
      compliance_api: "/v1/compliance"
    caching:
      type: in_memory
      ttl: 24h
      group_name: compliance-cache
```

`compliance_api` may be a path (resolved against the client's `base_url`) or a
full URL when it contains `://` (env overlay
`PARSEC_DATA_SOURCES__N__CONFIG__COMPLIANCE_API`). Host overlay:

```bash
PARSEC_HTTP_CLIENTS__N__BASE_URL=https://entitlements.internal.example.com
PARSEC_DATA_SOURCES__1__CONFIG__COMPLIANCE_API=http://127.0.0.1:9099/v1/compliance
```

(Index `1` matches `configs/parsec.yaml` where `export_compliance` is the
second `data_sources` entry. Reorder the list → update the index; there is
no runtime check that the name still sits at that slot.)

### Claim Mappers

Claim mappers build token claims from inputs:

```yaml
claim_mappers:
  transaction_context:  # Builds "tctx" claim
    - type: passthrough  # Pass through subject claims
    - type: cel
      script: |
        {
          "roles": datasource("user_roles").roles,
          "org": datasource("org_metadata").org_id
        }
  
  request_context:  # Builds "req_ctx" claim
    - type: request_attributes  # Include request path, method, etc.
```

**Mapper Types:**

- `passthrough` - Pass through subject claims
- `request_attributes` - Include request metadata (path, method, IP, etc.)
- `cel` - CEL expression returning a map of claims
- `stub` - Fixed claims (for testing)

### Issuers

Issuers create tokens:

```yaml
issuers:
  - token_type: "urn:ietf:params:oauth:token-type:txn_token"
    type: stub  # stub, unsigned, transaction_token
    issuer_url: "https://parsec.example.com"
    ttl: 5m
```

**Token Types:**

- `urn:ietf:params:oauth:token-type:txn_token` - Transaction token (RFC draft)
- `urn:ietf:params:oauth:token-type:access_token` - OAuth2 access token
- `urn:ietf:params:oauth:token-type:jwt` - Generic JWT token

**Issuer Types:**

- `stub` - Simple test tokens (includes subject and transaction ID)
- `unsigned` - Base64-encoded JSON tokens (never expires); use with CEL (for example `configs/scripts/redhat_identity.cel`) to emit the x-rh-identity envelope for `urn:redhat:params:oauth:token-type:rh-identity`
- `transaction_token` - Signed transaction tokens using a KeyManager (follows OAuth transaction token spec)

## Examples

The `examples/` directory contains complete configuration examples:

- **`parsec-minimal.yaml`** - Simplest working config (stubs only)
- **`parsec-full.yaml`** - Comprehensive example with all features
- **`parsec-production.yaml`** - Production-ready configuration
- **`parsec-minimal.json`** - Minimal config in JSON format
- **`parsec-minimal.toml`** - Minimal config in TOML format

## OpenShift Deployment - Clowder Envs

When deploying parsec to OpenShift, the platform requires specific ports that differ from the upstream defaults:

| Port | Upstream default | OpenShift |
|------|-----------------|-----------|
| gRPC | 9090 | 9800 |
| HTTP | 8080 | 8000 |
| Metrics | (served on HTTP port at `/metrics`) | 9000 (platform convention) |

**The upstream code and config files intentionally retain the original defaults (9090/8080).** Port overrides for OpenShift are applied at the deployment layer, not in application code.

### How ports are overridden

The deployment templates in `deploy/` handle this:

- **Ephemeral environments** (`deploy/parsec-ephem.yaml`): The ConfigMap is defined inline within the template with `grpc_port: 9800` and `http_port: 8000`. Health probes and `h2cTargetPort` match these ports.

- **Stage/Production environments** (`deploy/parsec.yaml`): The config is provided via an external Secret (or ConfigMap created downstream) that specifies the OpenShift ports. The deployment template's probes and `h2cTargetPort` are already set to the OpenShift ports.

This works because koanf loads config with this precedence: **file > defaults**. The mounted config file's port values override the built-in defaults at startup.

### Creating a downstream ConfigMap for non-ephemeral environments

```bash
# Create a Secret with the production config (ports set to OpenShift values)
oc create secret generic parsec-config \
  --from-file=parsec.yaml=path/to/production-parsec.yaml \
  --from-file=scripts/redhat_identity.cel=configs/scripts/redhat_identity.cel
```

The production `parsec.yaml` must also include the [audit observer and audit
settings](#audit-logging) shown above. This applies to the external
Secret selected by `PARSEC_CONFIG_SECRET` in `deploy/parsec.yaml`; changing the
template alone does not update that Secret. Keep any existing metrics observer
when adding audit to the observer list.

The production `parsec.yaml` should include:
```yaml
server:
  grpc_port: 9800
  http_port: 8000
```

### Local development

For local development, no port overrides are needed. The upstream defaults (9090/8080) work out of the box:
```bash
./bin/parsec serve
# gRPC on :9090, HTTP on :8080
```

## Hot Reloading

Configuration hot reloading is supported but not yet enabled by default. The infrastructure is in place in `internal/config/loader.go` with the `Watch()` method.

## Configuration Validation

parsec validates configuration at startup and will fail with descriptive errors if:

- Required fields are missing
- Invalid types are specified
- Files referenced (e.g., Lua scripts) don't exist
- URLs or durations are malformed

## Security Considerations

### Sensitive Data

Avoid hardcoding sensitive data in configuration files:

```yaml
# BAD - hardcoded secret
config:
  api_key: "secret123"

# GOOD - reference environment variable
config:
  api_key: "${API_KEY}"
```

### File Permissions

Restrict access to configuration files:

```bash
chmod 600 /etc/parsec/config.yaml
chown parsec:parsec /etc/parsec/config.yaml
```

### Lua Script Sandbox

Lua data source and validator scripts run in a sandbox:

- Only the `base`, `table`, `string`, and `math` standard libraries are loaded.
  `os`, `io`, `debug`, `require`, `dofile`, and `loadfile` are not available,
  including in a script's top-level code, which runs at startup.
- HTTP calls accept only `http` and `https` URLs.
- Lua HTTP clients refuse redirects to a different origin (including
  `https` to `http`).
- Each HTTP response body is capped by `max_response_bytes` (default 1 MiB).
  Lua validators always use the default.
- Use `base_url` on the HTTP client with relative paths, and wrap untrusted
  values placed in a URL path with `url.path_escape()`. It returns
  `nil, err` for values containing `/`, `\`, `%`, or dot segments.

See the [Lua security model](../internal/datasource/LUA_DATASOURCE.md#security-model)
for details.

### Environment Variables

For production deployments, prefer:
- Kubernetes Secrets mounted as environment variables
- HashiCorp Vault
- AWS Secrets Manager / GCP Secret Manager

## Configuration Precedence Examples

Understanding how configuration sources work together:

### Example 1: All defaults
```bash
# Uses ./configs/parsec.yaml with no overrides
./bin/parsec serve
```
Result: All values from config file

### Example 2: Environment variable override
```bash
# Config has grpc_port: 9090
# Env var overrides it to 9091
PARSEC_SERVER__GRPC_PORT=9091 ./bin/parsec serve
```
Result: gRPC on port 9091, everything else from config

### Example 3: Flag override (highest precedence)
```bash
# Config has grpc_port: 9090
# Env var sets it to 9091
# Flag overrides both to 9092
PARSEC_SERVER__GRPC_PORT=9091 ./bin/parsec serve --server-grpc-port=9092
```
Result: gRPC on port 9092 (flag wins)

### Example 4: Combining sources
```yaml
# configs/prod.yaml
server:
  grpc_port: 9090
  http_port: 8080
trust_domain: "prod.example.com"
```

```bash
# Override specific values while keeping the rest
PARSEC_TRUST_DOMAIN=prod-us.example.com \
  ./bin/parsec serve \
  --config=./configs/prod.yaml \
  --server-http-port=8081
```

Result:
- grpc_port: 9090 (from config)
- http_port: 8081 (from flag)
- trust_domain: prod-us.example.com (from env var)

## Troubleshooting

### Config file not found

```
Error: failed to load config: failed to load config file ./configs/parsec.yaml: ...
```

**Solution**: Create the config file or use `--config` flag to point to an existing file.

### Invalid format

```
Error: failed to parse config: ...
```

**Solution**: Validate your YAML/JSON/TOML syntax. Use a linter or validator.

### Environment variables not working

**Issue**: Env vars not overriding config values

**Solution**: Use double underscore (`__`) for nesting:
- `PARSEC_SERVER__GRPC_PORT` (correct)
- `PARSEC_SERVER_GRPC_PORT` (wrong - will look for field named `server_grpc_port`)

### Flags not working

**Issue**: Flag values not being applied

**Solution**: Ensure you're using the `serve` command and correct flag names:
- `./bin/parsec serve --server-grpc-port=9091` (correct)
- `./bin/parsec --server-grpc-port=9091` (wrong - flags are command-specific)
- `./bin/parsec serve --grpc-port=9091` (wrong - old flag name, use --server-grpc-port)

## Further Reading

- [Architecture Documentation](../ARCHITECTURE.md)
- [Lua Data Sources](../internal/datasource/LUA_DATASOURCE.md)
- [CEL Mappers](../internal/cel/README.md)
- [Validator Filtering](../internal/trust/VALIDATOR_FILTERING.md)
