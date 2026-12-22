--!nocheck
--[[
    KeySystem Crack Toolkit (KSCT) v3 — single-file, auto-crack + sink capture
    Language : Luau (Roblox executor)
    Runtime  : any executor exposing Synapse-style globals: getgenv, hookfunction
               (or hookfunc / replaceclosure) or hookmetamethod, request /
               http_request / syn.request / http.request, writefile / readfile /
               appendfile. No external dependencies.

    Run this BEFORE the key-gated loader in the same executor session.

    Two break points, one script:

      KEY-SYSTEM CRACK     hooks every HTTP entry point (game:HttpGet,
                           game:HttpGetAsync, HttpService:GetAsync, PostAsync,
                           RequestAsync, request, http_request, syn.request,
                           http.request). AUTO-CRACK is on by default: every
                           real HTTP response is checked against the spoof
                           deriver (plain false/invalid/expired/denied/... up to
                           64 chars -> "true"; JSON with valid/success/access/
                           premium... false -> true; expired/banned/locked...
                           true -> false; status "invalid" -> "valid"). A
                           flipped body is returned IN PLACE of the real one on
                           that same call, so the loader passes on the first
                           run, and a replay rule for the endpoint is installed
                           automatically. Manual override: KSCT.crack(match,
                           body, method?). Turn auto off: KSCT.setAuto(false).
                           Lazy true without a real call: KSCT.setAutoTrue(true).

      UNIVERSAL BREAKPOINT hooks every execution sink (loadstring via
                           hookfunction or env reassignment, loadfile, dofile)
                           and writes every captured payload to
                           ksct_payload_N.lua. Obfuscation (Luraph, Ironbrew,
                           MoonSec, Luarmor VM) does not matter here: the VM
                           must still hand source to a sink. KSCT.dumpGC() is
                           the fallback for loaders that interpret embedded
                           bytecode without touching any sink.
]]

local CONFIG = {
    logFile           = "ksct_log.txt",
    capturePrefix     = "ksct_payload",
    captureLoadstring = true,
    captureLoadfile   = true,
    spoof             = false,       -- master switch for rule-based response rewriting
    autoCrack         = true,        -- auto-derive + flip invalid key responses in place
    autoTrue          = false,       -- lazy rule: key-ish URLs -> "true" without a real call
    suggest           = true,        -- log candidate spoof bodies
    snippetLen        = 220,
    autoPatterns      = { "verify", "validate", "checkkey", "check_key", "/key/",
                          "auth/", "whitelist", "license", "activate" },
    rules             = {
        -- { match = "keyapi.example.com/verify", body = "true" },
        -- { match = "/v3/verify", method = "POST", body = '{"valid":true}' },
    },
}

local env = (type(getgenv) == "function" and getgenv()) or _G
local HttpService = game:GetService("HttpService")

-- io / logging --------------------------------------------------------------

local function appendFile(path, text)
    if type(appendfile) == "function" then
        if pcall(appendfile, path, text) then return end
    end
    if type(writefile) == "function" and type(readfile) == "function" then
        local old = ""
        if type(isfile) == "function" then
            local ok, exists = pcall(isfile, path)
            if ok and exists then
                local ok2, data = pcall(readfile, path)
                if ok2 and type(data) == "string" then old = data end
            end
        end
        pcall(writefile, path, old .. text)
    end
end

local function log(line)
    line = tostring(line)
    print("[KSCT] " .. line)
    appendFile(CONFIG.logFile, line .. "\n")
end

local function snippet(value, maxLen)
    local s = tostring(value == nil and "" or value)
    s = s:gsub("[\r\n\t]+", " ")
    maxLen = maxLen or CONFIG.snippetLen
    if #s > maxLen then s = s:sub(1, maxLen) .. "..." end
    return s
end

-- payload capture (universal breakpoint) ------------------------------------

local captured = {}
local payloadCount = 0
local captureSuppressed = false

local function capturePayload(code, chunkname, source)
    if type(code) ~= "string" then return end
    payloadCount = payloadCount + 1
    local path = CONFIG.capturePrefix .. "_" .. payloadCount .. ".lua"
    local wrote = false
    if type(writefile) == "function" then
        local ok = pcall(writefile, path, code)
        wrote = ok
    end
    captured[payloadCount] = { code = code, chunk = chunkname, source = source, path = path }
    log(string.format("CAPTURE #%d | %d bytes | chunk=%s | via=%s%s", payloadCount, #code,
        tostring(chunkname or "?"), tostring(source or "loadstring"),
        wrote and (" -> " .. path) or " (writefile unavailable)"))
end

-- spoof derivation (auto-crack) -----------------------------------------------

local NEG_KEY_PATTERNS = { "expire", "ban", "block", "disable", "lock", "invalid", "error", "denied", "fail" }
local POS_KEY_PATTERNS = { "valid", "success", "allow", "authoriz", "pass", "verif", "active", "enable",
                           "premium", "member", "whitelist", "paid", "licens", "authentic", "access" }
local BAD_WORDS = { "false", "0", "invalid", "expired", "denied", "failed", "fail", "error",
                    "wrong", "unauthorized", "banned", "disabled", "blocked" }

local function classifyKey(key)
    if type(key) ~= "string" then return nil end
    key = key:lower()
    if key == "ok" or key == "pass" then return "pos" end
    for _, p in ipairs(NEG_KEY_PATTERNS) do
        if key:find(p, 1, true) then return "neg" end
    end
    for _, p in ipairs(POS_KEY_PATTERNS) do
        if key:find(p, 1, true) then return "pos" end
    end
    return nil
end

local function isBadWord(value)
    local l = tostring(value):lower()
    for _, w in ipairs(BAD_WORDS) do
        if l == w then return true end
    end
    return l:find("invalid", 1, true) ~= nil or l:find("expired", 1, true) ~= nil
        or l:find("denied", 1, true) ~= nil or l:find("unauthorized", 1, true) ~= nil
        or l:find("wrong", 1, true) ~= nil
end

local function deriveJsonSpoof(decoded)
    local changed = false
    local function walk(t)
        for k, v in pairs(t) do
            if type(v) == "table" then
                walk(v)
            else
                local cls = classifyKey(k)
                if type(v) == "boolean" then
                    if cls == "pos" and v == false then
                        t[k] = true
                        changed = true
                    elseif cls == "neg" and v == true then
                        t[k] = false
                        changed = true
                    end
                elseif type(v) == "string" then
                    local lv = v:lower()
                    if cls == "pos" and isBadWord(lv) then
                        t[k] = "valid"
                        changed = true
                    elseif cls == "neg" and isBadWord(lv) then
                        t[k] = ""
                        changed = true
                    elseif (tostring(k):lower() == "status" or tostring(k):lower() == "state") and isBadWord(lv) then
                        t[k] = "valid"
                        changed = true
                    end
                end
            end
        end
    end
    walk(decoded)
    if not changed then return nil end
    local ok, encoded = pcall(function() return HttpService:JSONEncode(decoded) end)
    if ok and type(encoded) == "string" then return encoded end
    return nil
end

local function deriveSpoof(body)
    if type(body) ~= "string" then return nil end
    local trimmed = body:match("^%s*(.-)%s*$")
    if trimmed == "" then return nil end

    local ok, decoded = pcall(function() return HttpService:JSONDecode(trimmed) end)
    if ok and type(decoded) == "table" then
        return deriveJsonSpoof(decoded)
    end

    local lower = trimmed:lower()
    -- plain-word responses only: a short status token, never a script body
    if #trimmed <= 64 and isBadWord(lower) then return "true" end
    return nil
end

local function suggestSpoof(body)
    if not CONFIG.suggest or type(body) ~= "string" or body == "" then return end
    local candidate = deriveSpoof(body)
    if not candidate or candidate == body then return end
    if candidate == "true" then
        log('  SUGGEST plain spoof -> "true"')
    else
        log("  SUGGEST json spoof -> " .. snippet(candidate, 300))
    end
end

-- http dispatch --------------------------------------------------------------

local function findSpoof(url, method)
    local lowerUrl = tostring(url):lower()
    local wantMethod = tostring(method or "GET"):upper()
    for i = #CONFIG.rules, 1, -1 do
        local rule = CONFIG.rules[i]
        if rule.match and lowerUrl:find(tostring(rule.match):lower(), 1, true) then
            if (not rule.method) or (tostring(rule.method):upper() == wantMethod) then
                return rule.body
            end
        end
    end
    if CONFIG.autoTrue then
        for _, pat in ipairs(CONFIG.autoPatterns) do
            if lowerUrl:find(pat, 1, true) then return "true" end
        end
    end
    return nil
end

local function handleHttp(kind, url, method)
    method = tostring(method or "GET"):upper()
    local spoofed = CONFIG.spoof and findSpoof(url, method) or nil
    if spoofed ~= nil then
        log(string.format("SPOOF [%s %s] %s -> %s", method, kind, tostring(url), snippet(spoofed, 140)))
        return spoofed
    end
    log(string.format("HTTP [%s %s] %s", method, kind, tostring(url)))
    return nil
end

local function noteBody(kind, res)
    if type(res) == "string" then
        log(string.format("  <- %s | %d bytes | %s", kind or "body", #res, snippet(res)))
        suggestSpoof(res)
    elseif type(res) == "table" then
        local body = res.Body or res.body
        local status = res.StatusCode or res.status
        if type(body) == "string" then
            log(string.format("  <- status=%s | %d bytes | %s", tostring(status or "?"), #body, snippet(body)))
            suggestSpoof(body)
        else
            log(string.format("  <- table response (status=%s)", tostring(status or "?")))
        end
    elseif res ~= nil then
        log("  <- " .. snippet(res))
    end
end

local function matchesAuto(url)
    local lower = tostring(url):lower()
    for _, pat in ipairs(CONFIG.autoPatterns) do
        if lower:find(pat, 1, true) then return true end
    end
    return false
end

-- called after every REAL http response. logs it, then (autoCrack) derives the
-- flipped "valid" body, installs a replay rule for the endpoint and returns the
-- spoofed body in place of the real one so the loader passes on the first run.
-- Applies to every URL: the deriver itself is conservative, so non-gate
-- responses pass through untouched.
local function processResponse(kind, url, method, res)
    method = tostring(method or "GET"):upper()
    noteBody(kind, res)
    if not CONFIG.autoCrack then return res end

    local body
    if type(res) == "string" then
        body = res
    elseif type(res) == "table" then
        body = res.Body or res.body
    end
    if type(body) ~= "string" then return res end

    local spoofed = deriveSpoof(body)
    if not spoofed or spoofed == body then
        if matchesAuto(url) then
            log("  AUTO-CRACK: response not a recognizable deny (manual rule: KSCT.crack)")
        end
        return res
    end

    local endpoint = tostring(url):gsub("%?.*$", "")
    table.insert(CONFIG.rules, { match = endpoint, body = spoofed, method = method, auto = true })
    CONFIG.spoof = true
    log(string.format("AUTO-CRACK [%s %s] %s | %s -> %s", method, kind, endpoint,
        snippet(body, 80), snippet(spoofed, 140)))

    if type(res) == "string" then return spoofed end
    local copy = {}
    for k, v in pairs(res) do copy[k] = v end
    copy.Body = spoofed
    copy.StatusCode = 200
    copy.Success = true
    return copy
end

-- hook backend detection -----------------------------------------------------

local hookFn, hookMeta
for _, name in ipairs({ "hookfunction", "hookfunc", "replaceclosure" }) do
    local f = rawget(env, name)
    if type(f) ~= "function" then f = rawget(_G, name) end
    if type(f) == "function" then hookFn = f; break end
end
hookMeta = rawget(env, "hookmetamethod") or rawget(_G, "hookmetamethod")

-- game:HttpGet / game:HttpGetAsync ------------------------------------------

local hookedGameHttp = 0
if hookFn then
    for _, methodName in ipairs({ "HttpGet", "HttpGetAsync" }) do
        local fn = game[methodName]
        if type(fn) == "function" then
            local old
            local ok
            ok, old = pcall(hookFn, fn, function(self, url, ...)
                local spoofed = handleHttp(methodName, url, "GET")
                if spoofed ~= nil then return spoofed end
                local res = old(self, url, ...)
                return processResponse(methodName, url, "GET", res)
            end)
            if ok and type(old) == "function" then
                hookedGameHttp = hookedGameHttp + 1
            else
                log("hookfunction failed on " .. methodName .. ": " .. tostring(old))
            end
        end
    end
end

-- fallback: hook the __index metamethod on game -----------------------------
if hookedGameHttp == 0 and type(hookMeta) == "function" then
    local oldIndex
    local ok
    ok, oldIndex = pcall(hookMeta, game, "__index", function(self, key)
        local value = oldIndex(self, key)
        if (key == "HttpGet" or key == "HttpGetAsync") and type(value) == "function" then
            return function(inst, url, ...)
                local spoofed = handleHttp(key, url, "GET")
                if spoofed ~= nil then return spoofed end
                local res = value(inst, url, ...)
                return processResponse(key, url, "GET", res)
            end
        end
        return value
    end)
    if ok then
        hookedGameHttp = 1
    else
        log("hookmetamethod failed: " .. tostring(oldIndex))
    end
end

-- HttpService:GetAsync / PostAsync / RequestAsync ---------------------------

if hookFn then
    local getFn = HttpService.GetAsync
    if type(getFn) == "function" then
        local old
        local ok
        ok, old = pcall(hookFn, getFn, function(self, url, ...)
            local spoofed = handleHttp("HttpService.GetAsync", url, "GET")
            if spoofed ~= nil then return spoofed end
            local res = old(self, url, ...)
            return processResponse("HttpService.GetAsync", url, "GET", res)
        end)
        if not ok then log("hook GetAsync failed: " .. tostring(old)) end
    end

    local postFn = HttpService.PostAsync
    if type(postFn) == "function" then
        local old
        local ok
        ok, old = pcall(hookFn, postFn, function(self, url, data, ...)
            log("  > body: " .. snippet(data, 140))
            local spoofed = handleHttp("HttpService.PostAsync", url, "POST")
            if spoofed ~= nil then return spoofed end
            local res = old(self, url, data, ...)
            return processResponse("HttpService.PostAsync", url, "POST", res)
        end)
        if not ok then log("hook PostAsync failed: " .. tostring(old)) end
    end

    local reqFn = HttpService.RequestAsync
    if type(reqFn) == "function" then
        local old
        local ok
        ok, old = pcall(hookFn, reqFn, function(self, options, ...)
            local opts = type(options) == "table" and options or {}
            local url = opts.Url or opts.url or "?"
            local method = opts.Method or opts.method or "GET"
            if opts.Body ~= nil or opts.body ~= nil then
                log("  > body: " .. snippet(opts.Body or opts.body, 140))
            end
            local spoofed = handleHttp("HttpService.RequestAsync", url, method)
            if spoofed ~= nil then
                return { StatusCode = 200, Success = true, Body = spoofed, Headers = {} }
            end
            local res = old(self, options, ...)
            return processResponse("HttpService.RequestAsync", url, method, res)
        end)
        if not ok then log("hook RequestAsync failed: " .. tostring(old)) end
    end
end

-- executor HTTP globals: request / http_request / syn.request / http.request

local function wrapRequestFunction(container, key, label)
    local fn = container[key]
    if type(fn) ~= "function" then return false end
    container[key] = function(options)
        local opts = type(options) == "table" and options or {}
        local url = opts.Url or opts.url or opts.URL or "?"
        local method = opts.Method or opts.method or "GET"
        if opts.Body ~= nil or opts.body ~= nil then
            log("  > body: " .. snippet(opts.Body or opts.body, 140))
        end
        local spoofed = handleHttp(label, url, method)
        if spoofed ~= nil then
            return { StatusCode = 200, Success = true, Body = spoofed, Headers = {} }
        end
        local res = fn(options)
        return processResponse(label, url, method, res)
    end
    log("wrapped " .. label)
    return true
end

for _, name in ipairs({ "request", "http_request" }) do
    if type(env[name]) == "function" then
        wrapRequestFunction(env, name, name)
    end
end
for _, holder in ipairs({ "syn", "http" }) do
    if type(env[holder]) == "table" and type(env[holder].request) == "function" then
        wrapRequestFunction(env[holder], "request", holder .. ".request")
    end
end

-- execution sinks: loadstring / loadfile / dofile ---------------------------

local baselineLoadstring = env.loadstring
if type(baselineLoadstring) ~= "function" then baselineLoadstring = _G.loadstring end

if CONFIG.captureLoadstring then
    local fn = baselineLoadstring
    if type(fn) == "function" then
        local hooked = false
        if hookFn then
            local old
            local ok
            ok, old = pcall(hookFn, fn, function(code, chunkname, ...)
                if not captureSuppressed then
                    capturePayload(code, chunkname, "loadstring")
                end
                return old(code, chunkname, ...)
            end)
            hooked = ok and type(old) == "function"
        end
        if not hooked then
            local wrapper = function(code, chunkname, ...)
                if not captureSuppressed then
                    capturePayload(code, chunkname, "loadstring")
                end
                return fn(code, chunkname, ...)
            end
            env.loadstring = wrapper
            if _G ~= env then _G.loadstring = wrapper end
        end
        log("sink hooked: loadstring")
    else
        log("loadstring not present in this executor")
    end
end

local function wrapSinkFile(name)
    local fn = env[name]
    if type(fn) ~= "function" then return end
    env[name] = function(path, ...)
        if type(readfile) == "function" then
            local ok, data = pcall(readfile, path)
            if ok and type(data) == "string" and not captureSuppressed then
                capturePayload(data, tostring(path), name)
            end
        end
        return fn(path, ...)
    end
    log("sink hooked: " .. name)
end

if CONFIG.captureLoadfile then
    wrapSinkFile("loadfile")
    wrapSinkFile("dofile")
end

-- gc string dump fallback (embedded / interpreted payloads) -----------------

local function collectStrings()
    if type(getgc) ~= "function" then return {} end
    local ok, objects = pcall(getgc, true)
    if not ok or type(objects) ~= "table" then return {} end
    local strings, seen = {}, {}
    for _, v in ipairs(objects) do
        if type(v) == "string" and not seen[v] then
            seen[v] = true
            strings[#strings + 1] = v
        end
    end
    return strings
end

local function dumpGC(minLen, limit)
    minLen = minLen or 512
    limit = limit or 20
    local strings = collectStrings()
    table.sort(strings, function(a, b) return #a > #b end)
    local dumped = 0
    for _, s in ipairs(strings) do
        if #s >= minLen then
            dumped = dumped + 1
            local path = CONFIG.capturePrefix .. "_gc_" .. dumped .. ".lua"
            if type(writefile) == "function" then pcall(writefile, path, s) end
            log(string.format("GC #%d | %d bytes -> %s | %s", dumped, #s, path, snippet(s, 100)))
            if dumped >= limit then break end
        end
    end
    if dumped == 0 then log("dumpGC: no string >= " .. tostring(minLen) .. " bytes") end
    return dumped
end

-- static scan of a loader source --------------------------------------------

local function scanSource(source, label)
    source = tostring(source or "")
    label = label or "source"
    local seen, urls = {}, {}
    for u in source:gmatch("https?://[%w%._%-%?&=:/#~%%+]+") do
        if not seen[u] then seen[u] = true; urls[#urls + 1] = u end
    end
    log(string.format("SCAN %s | %d bytes | %d URLs", label, #source, #urls))
    for _, u in ipairs(urls) do log("  URL " .. u) end

    local hits, shown, lineNo = 0, 0, 0
    for line in source:gmatch("[^\r\n]+") do
        lineNo = lineNo + 1
        local low = line:lower()
        if low:find("key", 1, true) or low:find("valid", 1, true) or low:find("verify", 1, true)
            or low:find("check", 1, true) or low:find("httpget", 1, true) or low:find("loadstring", 1, true)
            or low:find("hwid", 1, true) or low:find("whitelist", 1, true) or low:find("request", 1, true)
            or low:find("getgenv", 1, true) then
            hits = hits + 1
            if shown < 60 then
                shown = shown + 1
                log(string.format("  %04d: %s", lineNo, snippet(line, 160)))
            end
        end
    end
    if hits > shown then log("  ... " .. (hits - shown) .. " more candidate lines not shown") end
    return hits
end

-- run a captured payload without the loader ---------------------------------

local function runCaptured(n)
    local idx = n or payloadCount
    local entry = captured[idx]
    if not entry then log("runCaptured: no capture #" .. tostring(idx)); return false end
    if type(baselineLoadstring) ~= "function" then
        log("runCaptured: loadstring unavailable in this executor")
        return false
    end
    log("runCaptured #" .. idx .. " | " .. #entry.code .. " bytes")
    local compiled
    captureSuppressed = true
    local ok, err = pcall(function()
        local fn, perr = baselineLoadstring(entry.code, entry.chunk or ("=captured_" .. idx))
        if not fn then error(perr) end
        compiled = fn
    end)
    captureSuppressed = false
    if not ok then log("runCaptured compile error: " .. tostring(err)); return false end
    local ran, runErr = pcall(compiled)
    if not ran then log("runCaptured runtime error: " .. tostring(runErr)); return false end
    return true
end

-- control surface ------------------------------------------------------------

env.KSCT = {
    config = CONFIG,
    captured = captured,
    log = log,
    snippet = snippet,

    status = function()
        local backend = hookFn and "hookfunction" or hookMeta and "hookmetamethod" or "none"
        log(string.format("status | spoof=%s autoCrack=%s autoTrue=%s rules=%d captures=%d backend=%s gameHttpHooks=%d",
            tostring(CONFIG.spoof), tostring(CONFIG.autoCrack), tostring(CONFIG.autoTrue), #CONFIG.rules, #captured,
            backend, hookedGameHttp))
    end,

    addRule = function(match, body, method)
        table.insert(CONFIG.rules, { match = match, body = body, method = method })
        log("rule + " .. tostring(match) .. " -> " .. snippet(body, 80))
        return #CONFIG.rules
    end,

    clearRules = function()
        for i = #CONFIG.rules, 1, -1 do table.remove(CONFIG.rules, i) end
        log("rules cleared")
    end,

    setSpoof = function(v)
        CONFIG.spoof = v and true or false
        log("spoof=" .. tostring(CONFIG.spoof))
    end,

    setAuto = function(v)
        CONFIG.autoCrack = v and true or false
        log("autoCrack=" .. tostring(CONFIG.autoCrack))
    end,

    setAutoTrue = function(v)
        CONFIG.autoTrue = v and true or false
        if CONFIG.autoTrue then CONFIG.spoof = true end
        log("autoTrue=" .. tostring(CONFIG.autoTrue) .. " spoof=" .. tostring(CONFIG.spoof))
    end,

    crack = function(match, body, method)
        env.KSCT.addRule(match, body, method)
        CONFIG.spoof = true
        log("crack armed for " .. tostring(match) .. " -> " .. snippet(body, 80))
    end,

    runCaptured = runCaptured,
    dumpGC = dumpGC,
    scan = scanSource,

    scanFile = function(path)
        if type(readfile) ~= "function" then log("scanFile: readfile unavailable"); return end
        local ok, data = pcall(readfile, path)
        if not ok or type(data) ~= "string" then log("scanFile: cannot read " .. tostring(path)); return end
        return scanSource(data, path)
    end,

    listCaptured = function()
        if #captured == 0 then log("no captures yet"); return end
        for i, e in ipairs(captured) do
            log(string.format("capture #%d | %d bytes | %s | %s", i, #e.code,
                tostring(e.chunk), tostring(e.source)))
        end
    end,
}

env.KSCT.status()
log("armed — run the key-gated script now. autoCrack=" .. tostring(CONFIG.autoCrack)
    .. "; manual override: KSCT.crack(match, body, method).")
