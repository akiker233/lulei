local ops = require "lulei_ops"
local site, uri, ip = ngx.var.lulei_site, ngx.var.uri, ngx.var.remote_addr
ops.budget(site, uri)
ops.traffic_access(site, uri)
local function allow_request()
    -- OpenResty clears the response rate on non-buffered proxied responses.
    if ngx.var.lulei_buffer_for_rate == "1" and (tonumber(ngx.var.lulei_effective_rate) or 0) > 0 then
        return ngx.exec("@lulei_rate_limited")
    end
end
local rule = ops.rule(site, ngx.var.lulei_path_rules, uri)
if rule and rule.allow then
    for _, address in ipairs(rule.allow) do
        if address == ip then
            return allow_request()
        end
    end
end

local counts = ngx.shared.lulei_requests
local bans = ngx.shared.lulei_bans
local key = site .. ":" .. (rule and (rule.id .. ":") or "") .. ip
local observation = rule and rule.mode == "observe"

local function reject(seconds)
    ngx.header["Retry-After"] = math.max(1, math.ceil(seconds))
    ngx.header["Cache-Control"] = "no-store"
    return ngx.exit(ngx.HTTP_TOO_MANY_REQUESTS)
end

local remaining = bans:ttl(key)
if not observation and remaining and remaining > 0 then
    return reject(remaining)
end

local window = rule and rule.window or tonumber(ngx.var.lulei_window)
local maximum = rule and rule.maximum or tonumber(ngx.var.lulei_max_requests)
local n, err = counts:incr(key, 1, 0, window)
if not n then
    ngx.log(ngx.ERR, "lulei request counter: ", err)
    return ngx.exit(ngx.HTTP_SERVICE_UNAVAILABLE)
end
if n <= maximum then
    return allow_request()
end
if observation then
    if n == maximum + 1 then
        ops.event("observe", key, rule.path)
    end
    return allow_request()
end

local duration = rule and rule.ban or tonumber(ngx.var.lulei_ban)
local added, ban_err = bans:safe_add(key, 1, duration)
if added then
    ops.event("block", key, rule and rule.path or "站点默认", duration)
    ngx.log(ngx.WARN, "lulei auto-ban site=", site, " client=", ip, " seconds=", duration)
    return reject(duration)
end
if ban_err == "exists" then
    return reject(bans:ttl(key) or window)
end
-- Keep rejecting this client for the current rate window if all ban slots are occupied.
if n == maximum + 1 then
    ops.event("block", key, rule and rule.path or "站点默认", counts:ttl(key) or window)
end
return reject(counts:ttl(key) or window)
