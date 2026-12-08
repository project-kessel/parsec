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

local function string_claim(value)
  if type(value) ~= "string" or value == "" then
    return nil
  end
  return value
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
    error("registry service call failed: " .. (err or "unknown error"))
  end

  -- Rejected credentials arrive as 403 {"errors":[...]}. The body names the
  -- reason but does not change the outcome, so every non-200 is a rejection.
  -- TODO: audit: report the errors array from CRA on 403
  if response.status ~= 200 then
    return nil
  end

  local auth_resp = json.decode(response.body)
  if auth_resp == nil then
    -- TODO: audit: bad response from CRA, internal service error
    return nil
  end

  -- Defensive: errors alongside a 200 is not a successful authentication.
  if auth_resp.errors ~= nil then
    return nil
  end

  local principal = auth_resp.principal
  if principal == nil or principal.attributes == nil then
    -- TODO: audit: bad response from CRA, internal service error
    return nil
  end

  local principal_type = principal.type
  local subject
  local claims = {
    principal_type = principal_type
  }

  local org_id = string_claim(principal.attributes.org_id)
  if org_id ~= nil then
    claims.org_id = org_id
  end

  if principal_type == PRINCIPAL_REGISTRY_SERVICE_ACCOUNT then
    subject = registry_service_account_subject(username)
  elseif principal_type == PRINCIPAL_SERVICE_ACCESS_TOKEN then
    subject = string_claim(principal.attributes.preferred_username)
    local client_id = string_claim(principal.attributes.client_id)
    if client_id ~= nil then
      claims.client_id = client_id
    end

    local sub = string_claim(principal.sub)
    if sub ~= nil then
      claims.sub = sub
    end
  else
    -- TODO: audit error, bad response from CRA, unsupported principal type, internal service error
    return nil
  end

  -- registry_service_account: the username failed username_pattern or carried
  -- no "<org_id>|" prefix -- today's bad-config / malformed-username rejection.
  -- service_access_token: the response omitted preferred_username.
  if subject == nil then
    return nil
  end

  -- TODO: audit success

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
