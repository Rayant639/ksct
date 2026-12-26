-- tests/tests.lua — assertions run after ksct.lua (combined by run_tests.py)

local G = getgenv()
local KSCT = G.KSCT
local failures = 0

local function check(name, cond, detail)
    if cond then
        print("PASS " .. name)
    else
        failures = failures + 1
        print("FAIL " .. name .. " | " .. tostring(detail))
    end
end

-- T1: plain "false" flipped in place on the first call (game:HttpGet)
MOCK.routes["https://gate.test/verify.txt"] = { body = "false" }
local r1 = game:HttpGet("https://gate.test/verify.txt")
check("T1 plain false -> true via game:HttpGet", r1 == "true", r1)

-- T1b: the auto-installed replay rule answers without a live route
MOCK.routes["https://gate.test/verify.txt"] = { err = "mock: should not be reached" }
local r1b = game:HttpGet("https://gate.test/verify.txt")
check("T1b replay rule serves spoof without network", r1b == "true", r1b)

-- T2: JSON key response through getgenv().request (table-shaped response)
MOCK.routes["https://api.keg.gg/v1/key/check"] = {
    body = '{"valid":false,"success":false,"message":"invalid key","expires_at":1600000000,"banned":false}',
}
local res2 = G.request({ Url = "https://api.keg.gg/v1/key/check", Method = "POST", Body = "key=abc" })
local ok2, t2 = pcall(function() return MOCK.HttpService:JSONDecode(res2.Body) end)
check("T2 JSON valid/success flipped", ok2 and t2.valid == true and t2.success == true, res2.Body)
check("T2 deny message -> valid", ok2 and t2.message == "valid", res2.Body)
check("T2 past expires_at bumped future", ok2 and type(t2.expires_at) == "number" and t2.expires_at > os.time(), res2.Body)
check("T2 StatusCode/Success forced", res2.StatusCode == 200 and res2.Success == true, tostring(res2.StatusCode))

-- T3: long non-JSON script body must pass through untouched
local scriptBody = "local a = 1\nprint('hub script') -- " .. string.rep("padding ", 12) .. "invalid key expired false"
MOCK.routes["https://hub.test/script.lua"] = { body = scriptBody }
local r3 = game:HttpGet("https://hub.test/script.lua")
check("T3 long non-JSON script body passes untouched", r3 == scriptBody, tostring(r3))

-- T4: a key-ish URL that raises (403) is answered "true"
MOCK.routes["https://gate.test/key/check"] = { err = "HttpError: 403 Forbidden" }
local r4 = game:HttpGet("https://gate.test/key/check")
check("T4 403 on key-ish URL -> true", r4 == "true", tostring(r4))

-- T5: ownership gates
local gp = MOCK.MarketplaceService:UserOwnsGamePassAsync(123, 456)
check("T5 UserOwnsGamePassAsync -> true", gp == true, tostring(gp))
local pa = MOCK.MarketplaceService:PlayerOwnsAsset(123, 456)
check("T5 PlayerOwnsAsset -> true", pa == true, tostring(pa))
local hb = MOCK.BadgeService:UserHasBadgeAsync(123, 456)
check("T5 UserHasBadgeAsync -> true", hb == true, tostring(hb))

-- T6: key cache files
check("T6 isfile(key.txt) -> true", G.isfile("key.txt") == true, tostring(G.isfile("key.txt")))
check("T6 readfile(key.txt) -> fake key", G.readfile("key.txt") == KSCT.config.fakeKey, tostring(G.readfile("key.txt")))
local otherOk = pcall(G.readfile, "other.txt")
check("T6 readfile(other.txt) still errors", otherOk == false, tostring(otherOk))
local logOk = pcall(G.readfile, "ksct_log.txt")
check("T6 readfile(ksct_log.txt) reaches real file", logOk == true, tostring(logOk))

-- T7: loadstring capture
local before = #KSCT.captured
local chunk = G.loadstring("return 40 + 2", "=capture_test")
local cap = KSCT.captured[#KSCT.captured]
check("T7 loadstring still compiles and runs", chunk ~= nil and chunk() == 42, tostring(chunk))
check("T7 payload captured", #KSCT.captured == before + 1 and cap ~= nil and cap.code == "return 40 + 2",
    tostring(#KSCT.captured))
local cf = MOCK.files["ksct_payload_" .. #KSCT.captured .. ".lua"]
check("T7 capture written to ksct_payload_N.lua", cf == "return 40 + 2", tostring(cf))

-- T8: manual rule through the request table
KSCT.crack("manual.test/verify", '{"ok":true}', "POST")
MOCK.routes["https://manual.test/verify"] = { err = "mock: should not be reached" }
local res8 = G.request({ Url = "https://manual.test/verify", Method = "POST", Body = "x" })
local ok8, t8 = pcall(function() return MOCK.HttpService:JSONDecode(res8.Body) end)
check("T8 manual rule -> spoofed table response", ok8 and t8.ok == true and res8.StatusCode == 200, res8.Body)

-- T9: HttpService:RequestAsync path (hooked via hookfunction)
MOCK.routes["https://api.keg.gg/v2/license/check"] = { body = '{"licensed":false,"expired":true}' }
local res9 = MOCK.HttpService:RequestAsync({ Url = "https://api.keg.gg/v2/license/check", Method = "GET" })
local ok9, t9 = pcall(function() return MOCK.HttpService:JSONDecode(res9.Body) end)
check("T9 RequestAsync JSON flip", ok9 and t9.licensed == true and t9.expired == false, res9.Body)

-- T10: HttpService:GetAsync string path
MOCK.routes["https://api.keg.gg/v3/activate?x=1"] = { body = "expired" }
local r10 = MOCK.HttpService:GetAsync("https://api.keg.gg/v3/activate?x=1")
check("T10 GetAsync plain expired -> true", r10 == "true", tostring(r10))

-- T11: game:HttpPost path, JSON status + numeric code
MOCK.routes["https://api.keg.gg/v4/validate"] = { body = '{"status":"invalid","code":403}' }
local r11 = game:HttpPost("https://api.keg.gg/v4/validate", "key=xyz")
local ok11, t11 = pcall(function() return MOCK.HttpService:JSONDecode(r11) end)
check("T11 HttpPost status->valid, code 403->200", ok11 and t11.status == "valid" and t11.code == 200, tostring(r11))

-- T12: key-cache JSON file returns parseable {"key":...}
local keyJson = G.readfile("pistonwarekey.json")
local ok12, t12 = pcall(function() return MOCK.HttpService:JSONDecode(keyJson) end)
check("T12 key json cache returns {key:...}", ok12 and type(t12) == "table" and t12.key == KSCT.config.fakeKey, tostring(keyJson))

-- T13: LuaArmor check_key response flipped to KEY_VALID
MOCK.routes["https://eu1-roblox-auth.luarmor.net/check_key?key=X&script_id=Y"] = {
    body = '{"code":"KEY_INVALID","message":"The provided key is in an invalid format."}',
}
local res13 = G.request({ Url = "https://eu1-roblox-auth.luarmor.net/check_key?key=X&script_id=Y", Method = "GET" })
local ok13, t13 = pcall(function() return MOCK.HttpService:JSONDecode(res13.Body) end)
check("T13 LuaArmor KEY_INVALID -> KEY_VALID", ok13 and t13.code == "KEY_VALID", res13.Body)

-- T14: LuaArmor TIME_ERROR code also flipped
MOCK.routes["https://eu1-roblox-auth.luarmor.net/check_key?key=TIME&script_id=Y"] = {
    body = '{"code":"TIME_ERROR","message":"Client time is invalid."}',
}
local res14 = G.request({ Url = "https://eu1-roblox-auth.luarmor.net/check_key?key=TIME&script_id=Y", Method = "GET" })
local ok14, t14 = pcall(function() return MOCK.HttpService:JSONDecode(res14.Body) end)
check("T14 LuaArmor TIME_ERROR -> KEY_VALID", ok14 and t14.code == "KEY_VALID", res14.Body)

-- T15: success shape remembered, then merged into a later flipped deny
MOCK.routes["https://auth.xenith.test/v1/auth"] = {
    body = '{"ok":true,"session":"SESS-1","hash":"abc123","order":[2,1],"block":8192,"token":"tok.1","expires":null,"relaunch":0}',
}
local res15a = G.request({ Url = "https://auth.xenith.test/v1/auth", Method = "POST", Body = "{}" })
local ok15a, t15a = pcall(function() return MOCK.HttpService:JSONDecode(res15a.Body) end)
check("T15a success response passes unchanged + recorded", ok15a and t15a.ok == true and t15a.session == "SESS-1", res15a.Body)
MOCK.routes["https://auth.xenith.test/v1/auth"] = {
    body = '{"ok":false,"reason":"invalid_key","message":"That key does not exist. Check for typos."}',
}
local res15b = G.request({ Url = "https://auth.xenith.test/v1/auth", Method = "POST", Body = "{}" })
local ok15b, t15b = pcall(function() return MOCK.HttpService:JSONDecode(res15b.Body) end)
check("T15b flipped deny gets ok=true + session/hash/order/token from template",
    ok15b and t15b.ok == true and t15b.session == "SESS-1" and t15b.hash == "abc123"
    and type(t15b.order) == "table" and t15b.token == "tok.1", res15b.Body)
check("T15b reason/message -> valid, expires synthesized", ok15b and t15b.reason == "valid"
    and t15b.message == "valid" and type(t15b.expires) == "number", res15b.Body)

-- T16: unknown executor holder table discovered by dynamic scan
MOCK.routes["https://dyn.test/key/validate"] = { body = '{"valid":false}' }
local res16 = G.mysterylib.request({ Url = "https://dyn.test/key/validate", Method = "POST", Body = "x" })
local ok16, t16 = pcall(function() return MOCK.HttpService:JSONDecode(res16.Body) end)
check("T16 dynamic holder table wrapped + flipped", ok16 and t16.valid == true, res16.Body)

-- T17: refused payload download after spoofed auth -> SERVER-GATE detected
MOCK.routes["https://auth.xenith.test/v1/body/axon/abc/def?t=x"] = {
    status = 403,
    body = '{"ok":false,"reason":"forbidden","message":"You are not allowed to access this."}',
}
local res17 = G.request({ Url = "https://auth.xenith.test/v1/body/axon/abc/def?t=x", Method = "GET" })
check("T17 server gate flagged after refused body download", KSCT.state().serverGate == true, tostring(KSCT.state().serverGate))

-- T18: form-encoded response field flip
MOCK.routes["https://form.test/check"] = { body = "valid=false&key=abc&status=invalid&expired=true" }
local r18 = game:HttpGet("https://form.test/check")
check("T18 form-encoded flip", r18 == "valid=true&key=abc&status=valid&expired=false", tostring(r18))

-- T19: XML body flip (element text + attribute)
MOCK.routes["https://xml.test/verify"] = {
    body = '<reply><valid>false</valid><status>invalid</status><expired>true</expired><item foo="bar"/></reply>',
}
local r19 = game:HttpGet("https://xml.test/verify")
check("T19 XML element flip",
    r19 == '<reply><valid>true</valid><status>valid</status><expired>false</expired><item foo="bar"/></reply>',
    tostring(r19))
MOCK.routes["https://xmlflag.test/attr"] = { body = '<reply valid="false" status="invalid"></reply>' }
local r19b = game:HttpGet("https://xmlflag.test/attr")
check("T19b XML attribute flip", r19b == '<reply valid="true" status="valid"></reply>', tostring(r19b))

-- T20: base64-wrapped JSON and base64 plain word
MOCK.routes["https://b64.test/check"] = { body = "eyJ2YWxpZCI6ZmFsc2V9" }
local r20 = game:HttpGet("https://b64.test/check")
check("T20 base64 JSON flip", r20 == "eyJ2YWxpZCI6dHJ1ZX0=", tostring(r20))
MOCK.routes["https://b64.test/plain"] = { body = "ZmFsc2U=" }
local r20b = game:HttpGet("https://b64.test/plain")
check("T20b base64 plain word flip", r20b == "dHJ1ZQ==", tostring(r20b))

-- T21: tiny Lua-table body flip
MOCK.routes["https://lua.test/config"] = {
    body = 'return {valid=false, expired=true, code="KEY_INVALID", tries=0}',
}
local r21 = game:HttpGet("https://lua.test/config")
check("T21 Lua table flip",
    r21 == 'return {valid=true, expired=false, code="KEY_VALID", tries=0}', tostring(r21))

-- T22: key format learned from error message template
MOCK.routes["https://foo-auth.test/v1/checkkey"] = {
    body = '{"code":"KEY_INVALID","message":"The provided key is in an invalid format. Example: XENITH-XXXXX-XXXXX-XXXXX-XXXXX"}',
}
local res22 = G.request({ Url = "https://foo-auth.test/v1/checkkey", Method = "POST", Body = "{}" })
local ok22, t22 = pcall(function() return MOCK.HttpService:JSONDecode(res22.Body) end)
check("T22 format-message deny flips to KEY_VALID", ok22 and t22.code == "KEY_VALID", res22.Body)
check("T22 fakeKey learned XENITH template",
    tostring(KSCT.config.fakeKey):match("^XENITH%-[A-Z0-9]+%-[A-Z0-9]+%-[A-Z0-9]+%-[A-Z0-9]+$") ~= nil,
    tostring(KSCT.config.fakeKey))

-- T22b: key format derived from the host when the message only says "invalid format"
MOCK.routes["https://novagate-auth.test/v1/gate"] = {
    body = '{"ok":false,"message":"key format is invalid"}',
}
local res22b = G.request({ Url = "https://novagate-auth.test/v1/gate", Method = "POST", Body = "{}" })
local ok22b, t22b = pcall(function() return MOCK.HttpService:JSONDecode(res22b.Body) end)
check("T22b host-derived key format", ok22b and t22b.ok == true
    and tostring(KSCT.config.fakeKey):match("^NOVAGATE%-[A-Z0-9]+%-[A-Z0-9]+%-[A-Z0-9]+%-[A-Z0-9]+$") ~= nil,
    tostring(KSCT.config.fakeKey))

-- T23: keyless rotation window parsed + open flag
local nowS = os.time()
MOCK.routes["https://rot.test/v1/public/rotations/demo"] = {
    body = string.format('{"serverNow":%d,"featured":{"name":"Steal an Egg","gameId":107778070777162,"startsAt":%d,"endsAt":%d,"status":"active"},"next":null}',
        nowS * 1000, (nowS - 600) * 1000, (nowS + 3600) * 1000),
}
local st23 = KSCT.rotationCheck("https://rot.test", "demo")
check("T23 rotation window parsed + open flag", type(st23) == "table" and st23.featuredOpen == true
    and st23.featured ~= nil and st23.featured.name == "Steal an Egg", tostring(st23))

-- T24: captured loader source sniffs api+project and probes the rotation endpoint
MOCK.routes["https://rot.test/v1/public/rotations/sniffproj"] = { body = '{"serverNow":1,"featured":null,"next":null}' }
local ch24 = G.loadstring('local c={api="https://rot.test",project="sniffproj",script="abc123"} return c', "=loader")
local hit24 = false
for _, u in ipairs(MOCK.calls) do
    if u == "https://rot.test/v1/public/rotations/sniffproj" then hit24 = true end
end
check("T24 loader sniff + rotation probe", ch24 ~= nil and ch24().project == "sniffproj" and hit24,
    "hit=" .. tostring(hit24))

-- T25: added ownership gates
local pb = MOCK.MarketplaceService:PlayerOwnsBundle(1, 2)
check("T25 PlayerOwnsBundle -> true", pb == true, tostring(pb))
local hb2 = MOCK.BadgeService:UserHasBadge(1, 2)
check("T25 UserHasBadge -> true", hb2 == true, tostring(hb2))

-- T26: wider key-file vocabulary, xenith cache paths left alone
check("T26 isfile(my_session.json) -> true", G.isfile("my_session.json") == true, tostring(G.isfile("my_session.json")))
check("T26 readfile(whitelist.txt) -> fake key", G.readfile("whitelist.txt") == KSCT.config.fakeKey,
    tostring(G.readfile("whitelist.txt")))
check("T26 xenith body cache path untouched", G.isfile("xenith/abcdef.body.txt") == false,
    tostring(G.isfile("xenith/abcdef.body.txt")))

-- T27: dead localhost bridge is gone from the telemetry defaults
local tl = KSCT.config.telemetryUrls
check("T27 telemetry defaults = ntfy only", #tl == 1 and tl[1] == "https://ntfy.sh/ksct-de1a391041a7", tostring(tl[1]))

-- T28: telemetry batches: lines queue, then one synchronous flush posts the batch
local function ntfyCalls()
    local n = 0
    for _, u in ipairs(MOCK.calls) do
        if u == "https://ntfy.sh/ksct-de1a391041a7" then n = n + 1 end
    end
    return n
end
KSCT.config.telemetryFlushSec = 9999
local before28 = ntfyCalls()
KSCT.log("batch-a")
KSCT.log("batch-b")
check("T28 lines queue without a flush", ntfyCalls() == before28, tostring(ntfyCalls() - before28))
KSCT.config.telemetryFlushSec = 0
KSCT.log("batch-c")
check("T28 forced flush posts one synchronous batch", ntfyCalls() == before28 + 1,
    tostring(ntfyCalls() - before28))
KSCT.config.telemetryFlushSec = 0.75

-- T29: key memory: a real key seen in a request body is injected into later blank-key bodies
local kmURL = "https://keymem-auth.test/v1/auth"
MOCK.routes[kmURL] = { body = '{"ok":true}' }
local function lastBodyFor(url)
    for i = #MOCK.bodies, 1, -1 do
        if MOCK.bodies[i].url == url then return MOCK.bodies[i].body end
    end
    return nil
end
G.request({ Url = kmURL, Method = "POST", Body = '{"key":"XENITH-AAAAA-BBBBB-CCCCC-DDDDD","hwid":"h1"}' })
check("T29 real key remembered", KSCT.state().keys == 1, tostring(KSCT.state().keys))
G.request({ Url = kmURL, Method = "POST", Body = '{"key":"","hwid":"h1"}' })
local b29 = lastBodyFor(kmURL)
check("T29 blank JSON key gets the remembered key",
    type(b29) == "string" and b29:find("XENITH-AAAAA-BBBBB-CCCCC-DDDDD", 1, true) ~= nil, tostring(b29))

-- T30: form-encoded body: learn a new key, inject it into a blank form key
G.request({ Url = kmURL, Method = "POST", Body = "key=XENITH-EEEEE-FFFFF-GGGGG-HHHHH&hwid=h1" })
G.request({ Url = kmURL, Method = "POST", Body = "key=&hwid=h1" })
local b30 = lastBodyFor(kmURL)
check("T30 form key learned + injected into blank form key",
    type(b30) == "string" and b30:find("XENITH-EEEEE-FFFFF-GGGGG-HHHHH", 1, true) ~= nil, tostring(b30))

-- T31: memory file written; forget + reload restores rules, templates and keys
local memPath = KSCT.config.memoryFile
local memRaw = MOCK.files[memPath]
local ok31, mem31 = pcall(function() return MOCK.HttpService:JSONDecode(memRaw) end)
check("T31 memory file holds the remembered key", ok31 and type(mem31) == "table"
    and type(mem31.keys) == "table" and type(mem31.keys["keymem-auth.test"]) == "table"
    and mem31.keys["keymem-auth.test"].value == "XENITH-EEEEE-FFFFF-GGGGG-HHHHH",
    tostring(ok31 and mem31.keys and mem31.keys["keymem-auth.test"] and mem31.keys["keymem-auth.test"].value))
check("T31 memory file holds auto rules", ok31 and type(mem31.rules) == "table" and #mem31.rules >= 1,
    tostring(ok31 and mem31.rules and #mem31.rules))
local savedRules = ok31 and type(mem31.rules) == "table" and #mem31.rules or 0
KSCT.forget("all")
check("T31 forget(all) clears rules and keys", KSCT.state().rules == 0 and KSCT.state().keys == 0,
    KSCT.state().rules .. "/" .. KSCT.state().keys)
MOCK.files[memPath] = memRaw
local r31, t31 = KSCT.loadMemory()
check("T31 loadMemory restores rules and keys from file", r31 >= savedRules and KSCT.state().keys == 1,
    "rules+" .. tostring(r31) .. " keys=" .. tostring(KSCT.state().keys))
check("T31 restored key is injected again after reload",
    (function()
        G.request({ Url = kmURL, Method = "POST", Body = '{"key":"","hwid":"h1"}' })
        local b = lastBodyFor(kmURL)
        return type(b) == "string" and b:find("XENITH-EEEEE-FFFFF-GGGGG-HHHHH", 1, true) ~= nil
    end)(), tostring(lastBodyFor(kmURL)))

-- T32: logging survives an executor whose os.clock is missing (os without clock, or no os at all)
local savedOs = os
os = {}
local ok32 = pcall(KSCT.log, "no-clock-line")
os = nil
local ok32b = pcall(KSCT.log, "no-os-line")
os = savedOs
check("T32 log survives os without clock", ok32 == true, tostring(ok32))
check("T32 log survives missing os", ok32b == true, tostring(ok32b))
local ok33 = pcall(KSCT.log, "clock-good-line")
check("T32 log works again once os is back", ok33 == true, tostring(ok33))

-- summary
KSCT.status()
if failures == 0 then
    print("ALL PASS")
else
    print("FAILURES: " .. failures)
end
