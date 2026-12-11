-- Cert auth validator: authenticates certificate credentials against RHSM.
--
--
-- Config values:
--   rhsm_path               (required) RHSM findOwner path prefix
--   trust_domain            (required) trust domain for validated results
--   issuer_host             (required) RHSM host for the issuer URI (e.g., "rhsm.stage.redhat.com", "rhsm.redhat.com")
-- The HTTP client (including mTLS and base URL) is configured at the
-- http_clients level and selected by the validator's http_client field.

function validate(input)
  local rhsm_path = config.get("rhsm_path")
  local trust_domain = config.get("trust_domain")
  local issuer_host = config.get("issuer_host")

  local cn = input.credential.subject
  local cert_issuer = input.credential.issuer

  if cn == nil or cn == "" then
    return nil
  end

  if cert_issuer == nil or cert_issuer == "" then
    return nil
  end

  -- Extract the CN value from the subject string.
  -- Handles formats like "/CN=abc123" or "/O=foo/CN=abc123/I=bar".
  local cn_value = string.match(cn, "/CN=([^/]+)")
  if cn_value == nil then
    cn_value = cn
  end

  local response, err = http.get(rhsm_path .. "/" .. url.encode(cn_value) .. "/findOwner", {
    ["Accept"] = "application/json",
  })

  if response == nil then
    error("RHSM service call failed: " .. (err or "unknown error"))
  end

  if response.status ~= 200 then
    return nil
  end

  -- rhsm-api wraps findOwner payloads in an APIResponse envelope: {"body":{...}}
  local auth_resp = json.decode(response.body)
  if auth_resp == nil or type(auth_resp) ~= "table" or type(auth_resp.body) ~= "table" then
    return nil
  end

  local owner = auth_resp.body
  if owner.accountNumber == nil and owner.orgId == nil then
    return nil
  end

  local claims = {}
  if owner.accountNumber ~= nil then
    claims.account_number = owner.accountNumber
  end
  if owner.orgId ~= nil then
    claims.org_id = owner.orgId
  end
  if owner.type ~= nil then
    claims.cert_type = owner.type
  end
  claims.cn = cn_value

  return {
    subject = cn_value,
    issuer = "x509://" .. issuer_host .. "/" .. url.encode(cert_issuer),
    trust_domain = trust_domain,
    claims = claims
  }
end

function validate_cache_key(input)
  return {
    credential = {
      type = input.credential.type,
      subject = input.credential.subject,
      issuer = input.credential.issuer
    }
  }
end
