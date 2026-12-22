--!nocheck
--[[
    KeySystem Crack Toolkit (KSCT) v2 — single-file, observe + crack + capture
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
                           http.request). Observe by default: logs method, URL,
                           body, response size, a response snippet and a JSON
                           spoof candidate. Spoofing is rule-based:
                           KSCT.crack(match, body, method?) or KSCT.addRule(...).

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
    spoof             = false,       -- master switch for response rewriting
    autoTrue          = false,       -- lazy rule: key-ish URLs -> "true"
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

-- spoof suggestion -----------------------------------------------------------

local function flipFalseBooleans(node)
    local changed = false
    local function walk(t)
        for k, v in pairs(t) do
            if type(v) == "table" then
                walk(v)
            elseif v == false then
                t[k] = true
                changed = true
            end
        end
    end
    if type(node) == "table" then walk(node) end
    return changed
end

local function suggestSpoof(body)
    if not CONFIG.suggest or type(body) ~= "string" or body == "" then return end
    local trimmed = body:match("^%s*(.-)%s*$")
    if trimmed == "" then return end

    local ok, decoded = pcall(function() return HttpService:JSONDecode(trimmed) end)
    if ok and type(decoded) == "table" then
        if flipFalseBooleans(decoded) then
            local okEnc, encoded = pcall(function() return HttpService:JSONEncode(decoded) end)
            if okEnc then log("  SUGGEST json spoof -> " .. snippet(encoded, 300)) end
        end
        return
    end

    local lower = trimmed:lower()
    if lower == "false" or lower == "0" or lower == "invalid" or lower == "invalid key"
        or lower == "denied" or lower == "expired"
        or lower:find("invalid", 1, true) or lower:find("expired", 1, true) then
        log('  SUGGEST plain spoof -> "true"')
    end
end

-- http dispatch --------------------------------------------------------------

local function findSpoof(url, method)
    local lowerUrl = tostring(url):lower()
    local wantMethod = tostring(method or "GET"):upper()
    for _, rule in ipairs(CONFIG.rules) do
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
                noteBody(methodName, res)
                return res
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
                noteBody(key, res)
                return res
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
            noteBody("GetAsync", res)
            return res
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
            noteBody("PostAsync", res)
            return res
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
            noteBody("RequestAsync", res)
            return res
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
        noteBody(label, res)
        return res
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
        log(string.format("status | spoof=%s autoTrue=%s rules=%d captures=%d backend=%s gameHttpHooks=%d",
            tostring(CONFIG.spoof), tostring(CONFIG.autoTrue), #CONFIG.rules, #captured,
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
log("armed — run the key-gated script now. observe first, then KSCT.crack(match, body).")
