-- fieldtest_loader.lua — synthetic key-gated loader to prove KSCT hooks on a real executor.
-- Run ksct.lua first, then run this file. It fetches verify.txt (contents: false);
-- with KSCT in observe mode it fails; arm KSCT.crack("verify.txt", "true") and rerun to unlock.
local REPO   = "Rayant639/ksct"
local BRANCH = "main"
local base = "https://raw.githubusercontent.com/" .. REPO .. "/" .. BRANCH

print("[fieldtest] asking verify...")
local ok = game:HttpGet(base .. "/fieldtest/verify.txt")
print("[fieldtest] verify response: " .. tostring(ok))

if ok == "true" then
    print("[fieldtest] gate passed — loading payload")
    loadstring(game:HttpGet(base .. "/fieldtest/payload.lua"))()
else
    warn("[fieldtest] invalid key")
end
