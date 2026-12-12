-- Example Lua script that fetches data from multiple sources
-- This demonstrates conditional logic, multiple HTTP calls, and data merging
--
-- Security notes (see ../LUA_DATASOURCE.md, "Security Model"):
--   * The host comes from the HTTP client's base_url. The script only builds
--     relative paths, so token claims can never change which host is called.
--   * Credentials are injected by the HTTP client (http_auth), not by the
--     script, which also forces base_url to use https.
--   * The subject is untrusted. url.path_escape returns (nil, err) for values
--     that could escape a single path segment, such as "../admin".
--
-- Example configuration:
--
--   data_sources:
--     - name: multi_source
--       type: lua
--       script_file: ./scripts/multi_source.lua
--       http:
--         timeout: 5s
--         base_url: "https://api.example.com"
--         http_auth:
--           type: bearer
--           token: "${USER_API_TOKEN}"

function fetch(input)
  local subject, err = url.path_escape(input.subject.subject)
  if subject == nil then
    print("Rejecting subject: " .. err)
    return nil
  end

  local user_type = input.subject.claims.user_type or "standard"

  -- Different data sources based on user type
  if user_type == "admin" then
    return fetch_admin_data(subject)
  elseif user_type == "service" then
    return fetch_service_data(subject)
  else
    return fetch_standard_user_data(subject)
  end
end

-- The helpers below receive a subject that is already escaped.

function fetch_admin_data(subject)
  -- Fetch both user profile and admin permissions
  local profile = fetch_json("/users/" .. subject)
  local permissions = fetch_json("/admin/permissions/" .. subject)

  if profile == nil or permissions == nil then
    return nil
  end

  -- Merge the data
  local result = {
    profile = profile,
    permissions = permissions,
    user_type = "admin"
  }

  return {
    data = json.encode(result),
    content_type = "application/json"
  }
end

function fetch_service_data(subject)
  -- Service accounts need different data
  local service_info = fetch_json("/services/" .. subject)

  if service_info == nil then
    return nil
  end

  service_info.user_type = "service"

  return {
    data = json.encode(service_info),
    content_type = "application/json"
  }
end

function fetch_standard_user_data(subject)
  local profile = fetch_json("/users/" .. subject)

  if profile == nil then
    return nil
  end

  profile.user_type = "standard"

  return {
    data = json.encode(profile),
    content_type = "application/json"
  }
end

-- Helper function to fetch and parse JSON from a path relative to base_url
function fetch_json(path)
  local headers = {
    ["Accept"] = "application/json"
  }

  local response, err = http.get(path, headers)

  if response == nil then
    print("HTTP error: " .. err)
    return nil
  end

  if response.status ~= 200 then
    print("Non-200 status: " .. response.status)
    return nil
  end

  local data, decode_err = json.decode(response.body)
  if data == nil then
    print("JSON decode error: " .. decode_err)
    return nil
  end

  return data
end

-- Cache based on subject and user type
function fetch_cache_key(input)
  return {
    subject = {
      subject = input.subject.subject,
      claims = {
        user_type = input.subject.claims.user_type
      }
    }
  }
end
