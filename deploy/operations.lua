local json = require "cjson.safe"
local stats = ngx.shared.lulei_ops
local budget = ngx.shared.lulei_budget
local counts = ngx.shared.lulei_requests
local bans = ngx.shared.lulei_bans
local traffic = ngx.shared.lulei_traffic_limits
local module = {}
local ring_size = 1024
local last_budgets, budget_map
local policy_cache = {}
local cached_sites = 0

function module.matches(uri, prefix)
    return prefix == "/" or uri == prefix or uri:sub(1, #prefix + 1) == prefix .. "/"
end

function module.rule(site, raw, uri)
    if not raw or raw == "[]" then
        return
    end
    local entry = policy_cache[site]
    if not entry or entry.raw ~= raw then
        if cached_sites >= 256 then
            policy_cache = {}
            cached_sites = 0
        end
        entry = { raw = raw, rules = json.decode(raw) or {} }
        policy_cache[site] = entry
        cached_sites = cached_sites + 1
    end
    for _, rule in ipairs(entry.rules) do
        if module.matches(uri, rule.path) then
            return rule
        end
    end
end

function module.budget(site, uri)
    local encoded = budget:get("active")
    if encoded ~= last_budgets then
        last_budgets = encoded
        budget_map = encoded and json.decode(encoded) or {}
    end
    local rule = budget_map and budget_map[site]
    if not rule or not module.matches(uri, rule.path) then
        return
    end
    if rule.mode == "block" then
        ngx.header["Cache-Control"] = "no-store"
        ngx.header["Retry-After"] = "60"
        return ngx.exit(ngx.HTTP_SERVICE_UNAVAILABLE)
    end
    if rule.mode == "throttle" then
        local current = tonumber(ngx.var.lulei_effective_rate) or 0
        local limit = rule.rate * 1024
        ngx.var.lulei_effective_rate = tostring(current > 0 and math.min(current, limit) or limit)
    end
end

function module.event(kind, key, rule, duration)
    local seq = stats:incr("seq", 1, 0)
    if not seq then
        return
    end
    local now = ngx.time()
    stats:set("event:" .. (seq % ring_size), json.encode({
        seq = seq, at = now, kind = kind, key = key, rule = rule,
        site = tonumber(ngx.var.lulei_site), client = ngx.var.remote_addr,
        host = ngx.var.host, path = ngx.var.uri:sub(1, 250),
        until_time = duration and now + duration or 0,
    }))
end

local function byte_rule(site, uri)
    local raw = ngx.var.lulei_traffic_limits
    if raw and raw ~= "" then
        return module.rule("bytes:" .. site, raw, uri)
    end
end

local function traffic_window(rule)
    local now = ngx.time()
    local start = now - now % rule.window
    local key = rule.id .. ":" .. rule.window .. ":" .. start
    return key, start + rule.window - now
end

function module.traffic_access(site, uri)
    local rule = byte_rule(site, uri)
    if not rule then
        return
    end
    local key, remaining = traffic_window(rule)
    if (rule.per_ip > 0 and (traffic:get(key .. ":" .. ngx.var.remote_addr) or 0) >= rule.per_ip)
        or (rule.shared > 0 and (traffic:get(key) or 0) >= rule.shared) then
        ngx.ctx.traffic_denied = true
        ngx.header["Retry-After"] = remaining
        ngx.header["Cache-Control"] = "no-store"
        return ngx.exit(ngx.HTTP_TOO_MANY_REQUESTS)
    end
end

function module.traffic_response()
    if ngx.ctx.traffic_denied or ngx.is_subrequest or ngx.status < 200 or ngx.status == 304 or ngx.req.get_method() == "HEAD" then
        return
    end
    local rule = byte_rule(ngx.var.lulei_site, ngx.var.uri)
    if rule then
        ngx.ctx.traffic_rule = rule
    end
end

local function charge(key, size, limit, remaining, rule)
    local bytes = traffic:incr(key, size)
    if not bytes then
        local added, err = traffic:safe_add(key, 0, remaining + 5)
        if not added and err ~= "exists" then
            return false
        end
        bytes = traffic:incr(key, size)
    end
    if bytes and bytes >= limit and bytes - size < limit then
        module.event("traffic", key, rule.path)
    end
    return bytes and bytes <= limit
end

function module.traffic_body()
    local rule = ngx.ctx.traffic_rule
    local chunk = rule and ngx.arg[1]
    if not chunk or #chunk == 0 then
        return
    end
    local key, remaining = traffic_window(rule)
    local ip_key = key .. ":" .. ngx.var.remote_addr
    if rule.per_ip > 0 and not charge(ip_key, #chunk, rule.per_ip, remaining, rule) then
        return ngx.ERROR
    end
    if rule.shared > 0 and not charge(key, #chunk, rule.shared, remaining, rule) then
        if rule.per_ip > 0 then
            traffic:incr(ip_key, -#chunk)
        end
        return ngx.ERROR
    end
end

function module.measure()
    local site = ngx.var.lulei_site
    if not site or site == "" then
        return
    end
    local bytes = (tonumber(ngx.var.bytes_sent) or 0) + (tonumber(ngx.var.request_length) or 0)
    stats:incr("bytes:" .. site, bytes, 0)
end

function module.serve()
    local secret = ngx.var.lulei_control_key
    if secret == "" or ngx.req.get_method() ~= "POST" or ngx.var.http_x_lulei_control ~= secret then
        return ngx.exit(ngx.HTTP_NOT_FOUND)
    end
    ngx.req.read_body()
    local req = json.decode(ngx.req.get_body_data() or "")
    if type(req) ~= "table" then
        return ngx.exit(ngx.HTTP_BAD_REQUEST)
    end
    if req.action == "budgets" then
        local ok = budget:safe_set("active", json.encode(req.rules))
        return ngx.exit(ok and ngx.HTTP_NO_CONTENT or ngx.HTTP_SERVICE_UNAVAILABLE)
    elseif req.action == "release" then
        bans:delete(req.key)
        counts:delete(req.key)
        return ngx.exit(ngx.HTTP_NO_CONTENT)
    elseif req.action ~= "read" then
        return ngx.exit(ngx.HTTP_BAD_REQUEST)
    end
    local seq = stats:get("seq") or 0
    local events, totals = {}, {}
    for i = math.max((req.after or 0) + 1, seq - ring_size + 1), seq do
        local event = stats:get("event:" .. (i % ring_size))
        if event then
            local record = json.decode(event)
            if record and record.seq == i then
                events[#events + 1] = record
            end
        end
    end
    for _, site in ipairs(req.sites or {}) do
        totals[tostring(site)] = stats:get("bytes:" .. site) or 0
    end
    ngx.header.content_type = "application/json"
    ngx.say(json.encode({seq = seq, totals = totals, events = #events == 0 and json.empty_array or events}))
end

return module
