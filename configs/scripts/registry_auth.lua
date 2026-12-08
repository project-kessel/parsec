-- Registry auth validator: authenticates Basic Auth credentials against the
-- container registry authorizer's /v1/authentication endpoint.
--
-- The request body is unchanged from the older /v1/authorization endpoint:
--   {"credentials":{"username":"...","password":"..."}}
--
-- The response names the authenticated principal rather than an access
-- decision. Two principal types exist:
--
--   registry_service_account -- a registry login of the form "<org_id>|<name>",
--   the only identity the previous endpoint granted pull access to:
--     {"principal":{"type":"registry_service_account","username":"543213|asdf",
--                   "attributes":{"org_id":"543213"}}}
--
--   service_access_token -- a Red Hat service account, new with this endpoint:
--     {"principal":{"type":"service_access_token","sub":"bf7a56ae-...",
--                   "username":"|service-account-83c9c629-...",
--                   "attributes":{"org_id":"12510751","client_id":"83c9c629-...",
--                                 "preferred_username":"service-account-83c9c629-..."}}}
--
-- Failed authentication is a 403 carrying {"errors":[{"error":"..."}]}, which
-- is the same rejection the previous endpoint expressed as access.pull != "granted".
--
-- Config values:
--   registry_url      (required) HTTPS endpoint that accepts POST {"credentials":{...}}
--   trust_domain      (required) trust domain for validated results
--   username_pattern  (optional) Lua pattern a registry_service_account username
--                     must match

local PRINCIPAL_REGISTRY_SERVICE_ACCOUNT = "registry_service_account"
local PRINCIPAL_SERVICE_ACCESS_TOKEN = "service_access_token"

-- Longest response body recorded in an audit signal. Matches the audit
-- package's MaxMetadataValueLength, which truncates to the same bound anyway;
-- cutting here keeps the oversized string out of the signal entirely.
local MAX_BODY_LENGTH = 256

local function string_claim(value)
  if type(value) ~= "string" or value == "" then
    return nil
  end
  return value
end

-- audit_registry emits the generic audit signal for a terminal registry
-- authentication outcome. reason_code is omitted for "success".
-- classification is the sub-reason distinguishing causes (e.g.
-- "credential_rejected", "unsupported_principal_type") without changing the
-- top-level reason_code used for alerting.
--
-- Only outcomes reached after the credential is recognised as ours are
-- recorded. An empty username or password is ordinary chain fall-through,
-- not a failure, and auditing it would be noise.
local function audit_registry(outcome, reason_code, classification, principal_type, dependency_status, response_body)
  local record = {
    source = "validator",
    operation = "registry_authentication",
    outcome = outcome,
  }
  if reason_code ~= nil and reason_code ~= "" then
    record.reason_code = reason_code
  end
  if classification ~= nil and classification ~= "" then
    record.classification = classification
  end

  local metadata = {}
  local has_metadata = false
  if principal_type ~= nil and principal_type ~= "" then
    metadata.principal_type = principal_type
    has_metadata = true
  end
  if dependency_status ~= nil then
    metadata.dependency_status = tostring(dependency_status)
    has_metadata = true
  end
  -- Carries CRA's errors array on a rejection, which is the only place the
  -- reason for a denial is stated.
  if response_body ~= nil and response_body ~= "" then
    metadata.response_body = string.sub(response_body, 1, MAX_BODY_LENGTH)
    has_metadata = true
  end
  if has_metadata then
    record.metadata = metadata
  end

  audit.record(record)
end

-- Derives the subject of a registry_service_account from the presented
-- username, which has the form "<org_id>|<name>" or "|<name>".
--
-- Interim: the endpoint does not yet return preferred_username for this
-- principal type, so the username still has to be parsed here.
-- https://redhat.atlassian.net/browse/CIAM-12956
local function registry_service_account_subject(username)
  local username_pattern = config.get("username_pattern")

  if username_pattern and not string.match(username, username_pattern) then
    return nil
  end

  local pipe_pos = string.find(username, "|", 1, true)
  if pipe_pos == nil then
    return nil
  end

  return string_claim(string.sub(username, pipe_pos + 1))
end

function validate(input)
  local registry_url = config.get("registry_url")
  local trust_domain = config.get("trust_domain")

  local username = input.credential.username
  local password = input.credential.password

  if username == nil or username == "" or password == nil or password == "" then
    return nil
  end

  local body = json.encode({
    credentials = {
      username = username,
      password = password
    }
  })

  local response, err = http.post(registry_url, body, {
    ["Content-Type"] = "application/json"
  })

  if response == nil then
    audit_registry("failure", "dependency_failure", "http_error")
    error("registry service call failed: " .. (err or "unknown error"))
  end

  -- Rejected credentials arrive as 403 {"errors":[...]}. Authentication is
  -- rejected on any non-200, but only an explicit auth rejection is the
  -- credential's fault: a 5xx is CRA failing, and has to carry
  -- dependency_failure so the dependency-event selector sees the outage
  -- (see configs/README.md) instead of booking it as a bad credential.
  -- The body travels on the signal so the errors array is recoverable.
  if response.status ~= 200 then
    if response.status == 401 or response.status == 403 then
      audit_registry("failure", "credential_invalid", "credential_rejected", nil, response.status, response.body)
    else
      audit_registry("failure", "dependency_failure", "http_error", nil, response.status, response.body)
    end
    return nil
  end

  local auth_resp = json.decode(response.body)
  if auth_resp == nil then
    audit_registry("failure", "dependency_failure", "decode_error", nil, response.status, response.body)
    return nil
  end

  -- Defensive: errors alongside a 200 is not a successful authentication.
  if auth_resp.errors ~= nil then
    audit_registry("failure", "dependency_failure", "errors_in_success_response", nil, response.status, response.body)
    return nil
  end

  local principal = auth_resp.principal
  if principal == nil or principal.attributes == nil then
    audit_registry("failure", "dependency_failure", "invalid_response", nil, response.status, response.body)
    return nil
  end

  local principal_type = string_claim(principal.type)
  local subject
  local success_classification
  local claims = {
    principal_type = principal_type
  }

  local org_id = string_claim(principal.attributes.org_id)
  if org_id ~= nil then
    claims.org_id = org_id
  end

  if principal_type == PRINCIPAL_REGISTRY_SERVICE_ACCOUNT then
    subject = registry_service_account_subject(username)
    if subject == nil then
      -- The username failed username_pattern or carried no "<org_id>|"
      -- prefix: a malformed credential, not a misbehaving dependency.
      audit_registry("failure", "credential_malformed", "username_unparseable", principal_type)
      return nil
    end
  elseif principal_type == PRINCIPAL_SERVICE_ACCESS_TOKEN then
    subject = string_claim(principal.attributes.preferred_username)
    if subject == nil then
      -- CRA authenticated the principal but did not say who it is.
      audit_registry("failure", "dependency_failure", "missing_preferred_username", principal_type)
      return nil
    end

    local client_id = string_claim(principal.attributes.client_id)
    if client_id ~= nil then
      claims.client_id = client_id
    else
      -- Deliberately not fatal: the envelope carries an empty client_id
      -- rather than failing the request. Classifying the success keeps the
      -- gap visible without booking it as a failure.
      success_classification = "missing_client_id"
    end

    local sub = string_claim(principal.sub)
    if sub ~= nil then
      claims.sub = sub
    end
  else
    audit_registry("failure", "dependency_failure", "unsupported_principal_type", principal_type)
    return nil
  end

  audit_registry("success", nil, success_classification, principal_type)

  return {
    subject = subject,
    issuer = registry_url,
    trust_domain = trust_domain,
    claims = claims
  }
end

function validate_cache_key(input)
  return {
    credential = {
      type = input.credential.type,
      username = input.credential.username,
      password = input.credential.password
    }
  }
end
