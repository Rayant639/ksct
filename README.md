# KSCT v4 — universal key-system cracker (loadstring-hosted)

Hosted copy of `ksct.lua` — the Roblox executor key-gate cracker + payload capture,
a mirror-fallback loader, an executor-side fieldtest, and an offline test suite.

**v4 is "arm once, run anything"**: run KSCT, then run the key-gated script and type
**any** key. The gate is flipped in place, on the first run, no manual rules.

## one-liner in the executor

```lua
loadstring(game:HttpGet("https://raw.githubusercontent.com/Rayant639/ksct/main/ksct.lua"))()
```

Mirror-fallback variant (raw.githubusercontent -> jsDelivr -> raw.githack):

```lua
loadstring(game:HttpGet("https://raw.githubusercontent.com/Rayant639/ksct/main/loader.lua"))()
```

## what v4 covers (all on by default)

| gate | mechanism | log line |
|---|---|---|
| HTTP key check (text) | `false` / `invalid` / `expired` / `denied` ... -> `"true"` in place | `AUTO-CRACK ... -> true` |
| HTTP key check (JSON) | `valid/success/access/premium/license...` false -> true, `expired/banned/locked/error...` true -> false, deny strings -> `valid`, past expiry numbers -> +1 year, 4xx-ish codes -> 200, deny messages (EN/IT/ES/PT/DE/FR) -> `valid` | `AUTO-CRACK ... -> {...}` |
| HTTP 403 / raised error on a key-ish URL | answered `"true"` instead of dying | `AUTO-CRACK-ERR ... -> "true"` |
| gamepass / asset / badge | `UserOwnsGamePassAsync`, `PlayerOwnsAsset`, `UserHasBadgeAsync` -> true | `hooked ...` |
| group gate | `Player:IsInGroup` -> true, `GetRankInGroup` -> 255 (`__namecall`) | `status ... namecall=1` |
| key cache file | `isfile`/`readfile` on `key`/`licen`/`token`/`auth` paths -> true / placeholder key | `hooked isfile`, `hooked readfile` |
| execution sink | `loadstring`/`loadfile`/`dofile` payloads -> `ksct_payload_N.lua` | `CAPTURE #N ...` |

Hooked HTTP entry points: `game:HttpGet`, `game:HttpGetAsync`, `game:HttpPost`,
`game:HttpPostAsync`, `HttpService:GetAsync`, `HttpService:PostAsync`,
`HttpService:RequestAsync`, and the executor request functions (`request`,
`http_request`, callable-table `request`, and `.request` on `syn`, `http`, `krnl`,
`fluxus`, `evon`, `delta`, `wave`, `awp`, `solara`, `xeno`, `swift`, `sirius`,
`trigon`, `argon`, `potassium`). All hooks are wrapped with `newcclosure` when the
executor provides it.

After the first flipped response, a replay rule for that endpoint is installed
(`SPOOF ...` on later calls, no network needed).

## v4.3 — success templates, dynamic holders, server-gate detector

- success templates: every good JSON reply is remembered per endpoint path; when a deny is flipped, missing fields are merged from the remembered shape (`TEMPLATE-MERGE | +N fields`) so loaders that read `session` / `hash` / `order` / `token` after the flip keep going
- `SYNTH` fills session/token/expires on auth-style replies when no template exists
- dynamic holder scan: any `getgenv()` table exposing `.request` gets wrapped (unknown executors); `httprequest`, `Krnl`, `Synapse`, `scriptware` added
- deny vocabulary: "does not exist", "not found", "forbidden", "revoked", "suspended", ...
- `SERVER-GATE` line when the payload download is refused after a spoofed login: the body is server-keyed, client spoof cannot supply it
- `KSCT.state()`, `KSCT.diagnose()`, `KSCT.verbose(true)` (800-char log snippets)

## v4.2 — LuaArmor / Pistonware gate

- `code`/`status`/`result` values shaped `KEY_*` (KEY_INVALID, KEY_EXPIRED, KEY_HWID_LOCKED, ...) are flipped to `KEY_VALID`; other `*_ERROR` codes in `code` flip too, so LuaArmor `check_key` responses pass the gate.
- key-cache JSON files (e.g. `pistonwarekey.json`) get a valid `{"key":"...","saved":...}` body from the readfile hook, so the loader's saved-key path validates without prompting.

## live telemetry (v4.1)

KSCT v4.1 posts every `[KSCT]` log line to `CONFIG.telemetryUrls`:

- `http://127.0.0.1:8787/log` — local bridge: run `python bridge/live_server.py`, it appends to `bridge/live.log`
- `https://ntfy.sh/ksct-de1a391041a7` — public ntfy topic, poll with `GET https://ntfy.sh/ksct-de1a391041a7/json?poll=1`

turn it off: `KSCT.telemetryOff()`; redirect: `KSCT.telemetry("https://...")`.

## repo layout

```
ksct.lua                      the toolkit (KSCT v4), single file, loadstring-hosted
loader.lua                    mirror-fallback loader
fieldtest/                    real-executor proof: synthetic key-gated loader + fake verify
tests/mock_executor.lua       offline mock executor (luau CLI) — hookfunction, HttpService, fs
tests/tests.lua               22 assertions across all four gates
tests/run_tests.py            concatenates mock + ksct + tests, runs luau CLI, exit 0 = ALL PASS
README.md
```

## run order in the executor

1. Paste the one-liner. Expect `[KSCT] status | autoCrack=true ...` and `armed`.
2. Fieldtest (optional, proves hooks end to end): run `fieldtest/fieldtest_loader.lua`.
   First run flips `false` -> `true`, fetches the payload, prints `UNLOCKED`.
3. Real target: run the gated loader with any key. Watch `ksct_log.txt`:
   - `AUTO-CRACK ...` -> gate flipped in place, loader should pass on that same run.
   - `AUTO-CRACK-ERR ...` -> the endpoint answered 403/raised; answered `"true"`, loader continues.
   - `AUTO-CRACK: response not a recognizable deny` -> shape unknown; add a manual rule from the `SUGGEST` line: `KSCT.crack("<url match>", "<body>", "<METHOD>")`.
   - `CAPTURE #N -> ksct_payload_N.lua` -> you own the payload: `KSCT.runCaptured(N)` runs it without the loader.
   - local gate, nothing HTTP -> `KSCT.scanFile("loader.lua")` lists URLs + gate lines.
   - obfuscated inline interpreter, no sink call -> `KSCT.dumpGC(512, 20)`.

## control surface (getgenv().KSCT)

```lua
KSCT.status()                          -- config + hook counters + rule/capture counts
KSCT.crack(match, body, method?)       -- manual rule (match is a substring of the URL)
KSCT.addRule(match, body, method?)     -- same, no log flourish
KSCT.clearRules()
KSCT.setAuto(false)                    -- kill auto-crack
KSCT.setAutoTrue(true)                 -- key-ish URLs -> "true" with no network call
KSCT.setSpoof(true)                    -- enable rule-based spoofing
KSCT.setOwnership(false)               -- toggle gamepass/asset/badge/group spoof (next reload)
KSCT.setKeyFiles(false)                -- toggle isfile/readfile spoof
KSCT.runCaptured(n) / KSCT.listCaptured()
KSCT.dumpGC(minLen, limit)             -- dump big strings out of the gc (embedded payloads)
KSCT.scan(source, label) / KSCT.scanFile(path)
KSCT.config                            -- live CONFIG table (fakeKey, autoPatterns, ...)
```

## auto-crack rules (what gets flipped)

- plain short body (<= 64 chars) equal to / containing `false`, `0`, `no`, `off`, `invalid`,
  `expired`, `denied`, `failed`, `fail`, `error`, `wrong`, `unauthorized`, `banned`,
  `disabled`, `blocked` (plus IT/ES/PT/DE/FR deny words) -> `"true"`
- JSON booleans: keys meaning `valid`, `success`, `allow`, `authoriz`, `pass`, `verif`,
  `active`, `enable`, `premium`, `member`, `whitelist`, `paid`, `licens`, `authentic`,
  `access`, `granted`, `correct`, `approved`, `subscribed`, `unlocked` -> false becomes true;
  keys meaning `expire`, `ban`, `block`, `disable`, `lock`, `invalid`, `error`, `denied`,
  `fail` -> true becomes false; `unlock*/unban*/unexpire*` are treated as positive
- JSON strings: positive keys with deny values -> `"true"`(when booleanish) or `"valid"`;
  negative keys with deny values -> key dropped; outcome keys (`status`, `state`, `result`,
  `message`, `msg`, `reason`, `detail`, ...) with deny values -> `"valid"`
- JSON numbers: pos keys 0 -> 1, neg keys 1 -> 0, 4xx/5xx `code`/`status` -> 200,
  past `expir*`/`valid_until` unix timestamps -> +1 year
- anything else (script bodies, already-valid responses, unknown shapes) passes through untouched

## limits (what no hook can do)

- hardcoded local key comparison inside an obfuscated VM (no HTTP, no ownership call,
  no file read, no sink) — only `KSCT.dumpGC` / manual reversing reaches that
- responses where the script checks a signature it got from the server (server-signed
  payload) — the flipped body is still not signed with the right key
- real-money entitlements (Robux spent, purchase receipts) — `UserOwnsGamePassAsync` is
  spoofed, `PromptGamePassPurchaseFinished` / receipt flow is not

## offline tests

```
python tests/run_tests.py
```

Needs the Luau CLI (`LUAU_BIN` env var, `luau` on PATH, or the common local path).
It concatenates `tests/mock_executor.lua` + `ksct.lua` + `tests/tests.lua`, runs
them on luau, and exits 0 only when every check prints PASS.

## update workflow

```
edit ksct.lua
python tests/run_tests.py          # must end ALL PASS
git add -A && git commit -m "..." && git push
```

raw.githubusercontent CDN caches for a few minutes — the loadstring pins the branch,
so a fresh push can trail briefly; jsDelivr can be purged at
`https://purge.jsdelivr.net/gh/Rayant639/ksct@main/ksct.lua`.
