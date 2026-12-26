-- tests/mock_executor.lua — fake Synapse-style executor for offline KSCT tests.
-- tests/run_tests.py concatenates mock_executor.lua + ksct.lua + tests.lua and
-- runs the result on the luau CLI. Exposes MOCK (routes, files, calls) to tests.

local json = {}

local function escChar(c)
    if c == '"' then return '\\"'
    elseif c == "\\" then return "\\\\"
    elseif c == "\n" then return "\\n"
    elseif c == "\r" then return "\\r"
    elseif c == "\t" then return "\\t"
    else return string.format("\\u%04x", c:byte()) end
end

function json.encode(v)
    local tv = type(v)
    if tv == "nil" then return "null"
    elseif tv == "boolean" then return tostring(v)
    elseif tv == "number" then return tostring(v)
    elseif tv == "string" then
        return '"' .. v:gsub('[%c"\\]', escChar) .. '"'
    elseif tv == "table" then
        local n = 0
        local isArray = true
        for k in pairs(v) do
            if type(k) ~= "number" then isArray = false break end
            n = n + 1
        end
        isArray = isArray and n == #v and n > 0
        if isArray then
            local parts = {}
            for i = 1, #v do parts[i] = json.encode(v[i]) end
            return "[" .. table.concat(parts, ",") .. "]"
        end
        local parts = {}
        for k, val in pairs(v) do
            if type(k) == "string" then
                parts[#parts + 1] = json.encode(k) .. ":" .. json.encode(val)
            end
        end
        return "{" .. table.concat(parts, ",") .. "}"
    end
    return "null"
end

function json.decode(str)
    local pos = 1
    local function peek() return str:sub(pos, pos) end
    local function skipWs()
        while pos <= #str do
            local c = peek()
            if c == " " or c == "\n" or c == "\r" or c == "\t" then pos = pos + 1 else break end
        end
    end
    local parseValue

    local function parseString()
        pos = pos + 1
        local out = {}
        while pos <= #str do
            local c = peek()
            if c == '"' then
                pos = pos + 1
                return table.concat(out)
            elseif c == "\\" then
                local n = str:sub(pos + 1, pos + 1)
                if n == "n" then table.insert(out, "\n"); pos = pos + 2
                elseif n == "t" then table.insert(out, "\t"); pos = pos + 2
                elseif n == "r" then table.insert(out, "\r"); pos = pos + 2
                elseif n == "u" then
                    local hex = str:sub(pos + 2, pos + 5)
                    table.insert(out, utf8.char(tonumber(hex, 16) or 63))
                    pos = pos + 6
                else
                    table.insert(out, n); pos = pos + 2
                end
            else
                table.insert(out, c); pos = pos + 1
            end
        end
        error("json: unterminated string")
    end

    local function parseNumber()
        local s = pos
        while pos <= #str and str:sub(pos, pos):match("[%d%.%-%+eE]") do pos = pos + 1 end
        local num = tonumber(str:sub(s, pos - 1))
        if num == nil then error("json: bad number") end
        return num
    end

    local function parseObject()
        pos = pos + 1
        local obj = {}
        skipWs()
        if peek() == "}" then pos = pos + 1; return obj end
        while true do
            skipWs()
            local k = parseString()
            skipWs()
            if peek() ~= ":" then error("json: expected :") end
            pos = pos + 1
            obj[k] = parseValue()
            skipWs()
            local c = peek()
            if c == "," then pos = pos + 1
            elseif c == "}" then pos = pos + 1; break
            else error("json: expected , or }") end
        end
        return obj
    end

    local function parseArray()
        pos = pos + 1
        local arr = {}
        skipWs()
        if peek() == "]" then pos = pos + 1; return arr end
        while true do
            arr[#arr + 1] = parseValue()
            skipWs()
            local c = peek()
            if c == "," then pos = pos + 1
            elseif c == "]" then pos = pos + 1; break
            else error("json: expected , or ]") end
        end
        return arr
    end

    parseValue = function()
        skipWs()
        local c = peek()
        if c == "{" then return parseObject()
        elseif c == "[" then return parseArray()
        elseif c == '"' then return parseString()
        elseif c == "t" then pos = pos + 4; return true
        elseif c == "f" then pos = pos + 5; return false
        elseif c == "n" then pos = pos + 4; return nil
        else return parseNumber() end
    end

    local value = parseValue()
    skipWs()
    if pos <= #str then error("json: trailing garbage") end
    return value
end

-- mock state -------------------------------------------------------------------

MOCK = { routes = {}, files = {}, calls = {}, bodies = {} }

local function routeFor(url)
    MOCK.calls[#MOCK.calls + 1] = url
    local r = MOCK.routes[url]
    if not r then error("mock: no route for " .. tostring(url)) end
    if r.err then error(r.err) end
    return r.body
end

-- hookfunction with Synapse semantics over stub functions made by hookable():

local impls = setmetatable({}, { __mode = "k" })
local hooks = {}

function hookable(impl)
    local stub
    stub = function(...)
        local h = hooks[stub]
        if h then return h(...) end
        return impl(...)
    end
    impls[stub] = impl
    return stub
end

function hookfunction(orig, hook)
    hooks[orig] = hook
    local impl = impls[orig]
    if impl then
        return function(...) return impl(...) end
    end
    return orig
end

function newcclosure(fn) return fn end

local genv = {}
function getgenv() return genv end

-- services ---------------------------------------------------------------------

local HttpService = {
    GetAsync = hookable(function(self, url) return routeFor(url) end),
    PostAsync = hookable(function(self, url, data) return routeFor(url) end),
    RequestAsync = hookable(function(self, opts)
        local url = opts.Url or opts.url
        return { Success = true, StatusCode = 200, StatusMessage = "OK", Headers = {}, Body = routeFor(url) }
    end),
    JSONEncode = function(self, t) return json.encode(t) end,
    JSONDecode = function(self, s) return json.decode(s) end,
}

local MarketplaceService = {
    UserOwnsGamePassAsync = hookable(function(self, userId, passId) return false end),
    PlayerOwnsAsset = hookable(function(self, userId, assetId) return false end),
    PlayerOwnsBundle = hookable(function(self, userId, bundleId) return false end),
}

local BadgeService = {
    UserHasBadgeAsync = hookable(function(self, userId, badgeId) return false end),
    UserHasBadge = hookable(function(self, userId, badgeId) return false end),
}

game = {
    GetService = function(self, name)
        if name == "HttpService" then return HttpService end
        if name == "MarketplaceService" then return MarketplaceService end
        if name == "BadgeService" then return BadgeService end
        error("mock: unknown service " .. tostring(name))
    end,
    HttpGet = hookable(function(self, url) return routeFor(url) end),
    HttpGetAsync = hookable(function(self, url) return routeFor(url) end),
    HttpPost = hookable(function(self, url, data) return routeFor(url) end),
    HttpPostAsync = hookable(function(self, url, data) return routeFor(url) end),
}

MOCK.HttpService = HttpService
MOCK.MarketplaceService = MarketplaceService
MOCK.BadgeService = BadgeService

-- filesystem -------------------------------------------------------------------

function writefile(path, data) MOCK.files[path] = data end
function appendfile(path, data) MOCK.files[path] = (MOCK.files[path] or "") .. data end
function readfile(path)
    local d = MOCK.files[path]
    if d == nil then error("mock: file not found: " .. tostring(path), 2) end
    return d
end
function isfile(path) return MOCK.files[path] ~= nil end

-- loadstring -------------------------------------------------------------------

local realLoadstring = loadstring
local loadstringStub = hookable(function(code, chunkname, ...)
    return realLoadstring(code, chunkname, ...)
end)

-- executor globals into getgenv() ----------------------------------------------

genv.getgenv = getgenv
genv.hookfunction = hookfunction
genv.newcclosure = newcclosure
genv.loadstring = loadstringStub
genv.writefile = writefile
genv.appendfile = appendfile
genv.readfile = readfile
genv.isfile = isfile
local function tableResponse(url)
    local r = MOCK.routes[url]
    local body = routeFor(url)
    return { Success = true, StatusCode = (r and r.status) or 200, StatusMessage = "OK", Headers = {}, Body = body }
end
genv.request = function(options)
    local url = options.Url or options.url
    MOCK.bodies[#MOCK.bodies + 1] = { url = url, body = options.Body or options.body }
    return tableResponse(url)
end
genv.http_request = genv.request
genv.syn = { request = genv.request }
genv.mysterylib = {
    request = function(options)
        local url = options.Url or options.url
        return tableResponse(url)
    end,
}
