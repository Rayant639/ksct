-- ksct-loader.lua — hosted mirror-fallback loader for KSCT
-- ONE-LINER for the executor (see bootstrap.txt):
--   loadstring(game:HttpGet("https://raw.githubusercontent.com/<repo>/<branch>/loader.lua"))()
-- Rayant639/ksct and main are filled in by push.py before upload.

local REPO   = "Rayant639/ksct"
local BRANCH = "main"

local sources = {
    "https://raw.githubusercontent.com/" .. REPO .. "/" .. BRANCH .. "/ksct.lua",
    "https://cdn.jsdelivr.net/gh/" .. REPO .. "@" .. BRANCH .. "/ksct.lua",
    "https://raw.githack.com/" .. REPO .. "/" .. BRANCH .. "/ksct.lua",
}

local source, lastErr
for _, url in ipairs(sources) do
    local ok, body = pcall(game.HttpGet, game, url)
    if ok and type(body) == "string" and #body > 4096 then
        source = body
        break
    end
    if ok then
        lastErr = "short response (" .. #tostring(body) .. " bytes) from " .. url
    else
        lastErr = tostring(body)
    end
end

if not source then
    error("[KSCT loader] all mirrors failed: " .. tostring(lastErr))
end

local chunk, compileErr = loadstring(source, "=ksct.lua")
if not chunk then
    error("[KSCT loader] compile failed: " .. tostring(compileErr))
end

return chunk()
