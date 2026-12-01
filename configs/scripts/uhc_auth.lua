-- UHC auth validator: authenticates OpenShift in-cluster operators that present
-- an OCM cluster token.
--
-- The credential is the pair (Authorization, User-Agent): the token cannot be
-- validated locally, and the cluster id travels in the User-Agent rather than
-- in the token, so both headers are part of the credential.
--
-- The cluster's own token is the only secret involved; there is no gateway-side
-- credential, so the HTTP client needs no http_auth.
--
-- Config values:
--   current_account_url  (required) OCM current_account endpoint (absolute
--                        URL). Doubles as the issuer of validated results:
--                        it is the endpoint that vouched for the token, and
--                        the identity mapper matches it exactly.
--   trust_domain         (required) trust domain for validated results

-- Operators allowed to authenticate this way. The credential source matches a
-- looser pattern as a cheap routing decision; this table is the authoritative
-- allowlist.
local ALLOWED_PREFIXES = {
  "insights-operator/",
  "cost-mgmt-operator/",
  "marketplace-operator/",
  "acm-operator/",
  "assisted-installer-operator/",
  "cryostat-operator/",
  "openshift-lightspeed-operator/",
  "jws-operator/",
  "runtimes-inventory-operator/",
}

-- Longest response body recorded in an audit signal. Matches the audit
-- package's MaxMetadataValueLength, which truncates to the same bound anyway;
-- cutting here keeps the oversized string out of the signal entirely.
local MAX_BODY_LENGTH = 256

-- audit_uhc_failure records a structured audit signal for a failed cluster
-- authentication. classification distinguishes the cause ("http_error",
-- "decode_error", "invalid_response", "missing_org_id"); dependency_status
-- carries the OCM HTTP status when there was a response, and response_body
-- the payload, truncated to MAX_BODY_LENGTH.
--
-- Only failures after the OCM call are recorded. A credential this validator
-- simply does not own (non-matching User-Agent, no Bearer prefix) is ordinary
-- chain fall-through, not a failure, and auditing it would be noise.
local function audit_uhc_failure(classification, reason_code, cluster_id, dependency_status, response_body)
  local record = {
    source = "validator",
    operation = "cluster_authentication",
    outcome = "failure",
  }
  if classification ~= nil and classification ~= "" then
    record.classification = classification
  end
  if reason_code ~= nil and reason_code ~= "" then
    record.reason_code = reason_code
  end
  local metadata = {}
  local has_metadata = false
  if cluster_id ~= nil and cluster_id ~= "" then
    metadata.cluster_id = cluster_id
    has_metadata = true
  end
  if dependency_status ~= nil then
    metadata.dependency_status = tostring(dependency_status)
    has_metadata = true
  end
  if response_body ~= nil and response_body ~= "" then
    metadata.response_body = string.sub(response_body, 1, MAX_BODY_LENGTH)
    has_metadata = true
  end
  if has_metadata then
    record.metadata = metadata
  end
  audit.record(record)
end

local function is_allowed_operator(agent)
  for i = 1, #ALLOWED_PREFIXES do
    local prefix = ALLOWED_PREFIXES[i]
    if string.sub(agent, 1, #prefix) == prefix then
      return true
    end
  end
  return false
end

-- Parses "<operator>/<version> cluster/<id>" and returns the cluster id, or nil
-- when the User-Agent does not identify an allowed operator's cluster.
local function parse_cluster_id(user_agent)
  if user_agent == nil or user_agent == "" then
    return nil
  end

  local space_pos = string.find(user_agent, " ", 1, true)
  if space_pos == nil then
    return nil
  end

  local agent = string.sub(user_agent, 1, space_pos - 1)
  local cluster = string.sub(user_agent, space_pos + 1)

  if not is_allowed_operator(agent) then
    return nil
  end

  return string.match(cluster, "^cluster/([%w%-]+)")
end

local function string_claim(value)
  if type(value) == "number" then
    value = string.format("%.0f", value)
  elseif type(value) ~= "string" then
    return nil
  end

  if value == "" or value == "null" then
    return nil
  end

  return value
end

function validate(input)
  local current_account_url = config.get("current_account_url")
  local trust_domain = config.get("trust_domain")

  local headers = input.credential.headers
  if headers == nil then
    return nil
  end

  -- A distributed cache fills from the cache key alone, so validate also has
  -- to accept the key's shape, which carries the cluster id directly. The
  -- header credential source only captures the headers named in its config,
  -- so a cluster_id sent by a client never reaches here -- but parse the
  -- User-Agent first regardless, so a real request can only ever take the
  -- allowlist-checked path.
  local cluster_id = parse_cluster_id(headers["user-agent"]) or headers["cluster_id"]
  if cluster_id == nil then
    return nil
  end

  local authorization = headers["authorization"]
  if authorization == nil then
    return nil
  end

  local token = string.match(authorization, "^Bearer%s+(.+)$")
  if token == nil or token == "" then
    return nil
  end

  -- OCM authenticates cluster tokens under a custom scheme; this is not a
  -- Bearer passthrough.
  local response, err = http.get(current_account_url, {
    ["Authorization"] = "AccessToken " .. cluster_id .. ":" .. token,
    ["Accept"] = "application/json",
    ["Content-Type"] = "application/json",
  })

  if response == nil then
    audit_uhc_failure("http_error", "dependency_failure", cluster_id)
    error("OCM current_account call failed: " .. (err or "unknown error"))
  end

  if response.status ~= 200 then
    audit_uhc_failure("http_error", "credential_invalid", cluster_id, response.status, response.body)
    return nil
  end

  local account = json.decode(response.body)
  if account == nil then
    audit_uhc_failure("decode_error", "dependency_failure", cluster_id, response.status, response.body)
    return nil
  end

  if account.organization == nil then
    audit_uhc_failure("invalid_response", "dependency_failure", cluster_id, response.status, response.body)
    return nil
  end

  local org_id = string_claim(account.organization.external_id)
  if org_id == nil then
    audit_uhc_failure("missing_org_id", "credential_invalid", cluster_id, response.status, response.body)
    return nil
  end

  local claims = {
    org_id = org_id,
    cluster_id = cluster_id,
  }

  -- Legitimately empty for organizations without an EBS account.
  local account_number = string_claim(account.organization.ebs_account_id)
  if account_number ~= nil then
    claims.account_number = account_number
  end

  return {
    subject = cluster_id,
    issuer = current_account_url,
    trust_domain = trust_domain,
    claims = claims
  }
end

function validate_cache_key(input)
  local headers = input.credential.headers or {}
  return {
    credential = {
      type = input.credential.type,
      headers = {
        ["authorization"] = headers["authorization"],
        ["cluster_id"] = parse_cluster_id(headers["user-agent"]),
      }
    }
  }
end
