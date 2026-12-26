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
| key cache file | `isfile`/`readfile` on `key`/`licen`/`token`/`auth`/`session`/`hwid`/`whitelist`/`credential` paths -> true / placeholder key | `hooked isfile`, `hooked readfile` |
| non-JSON bodies | form-encoded, XML/HTML tags + attributes, tiny Lua tables, base64-wrapped JSON/word | `AUTO-CRACK ...` |
| key format | server says "invalid format" -> template from message or host -> `fakeKey` regenerated | `KEYFORMAT ...` |
| keyless window | loader config `api` + `project` -> `GET /v1/public/rotations/<project>` | `ROTATION ...`, `KEYLESS-WINDOW ...` |
| execution sink | `loadstring`/`loadfile`/`dofile` payloads -> `ksct_payload_N.lua` | `CAPTURE #N ...` |
| key memory | a real key seen in a request body (JSON or form) is stored per host and injected into later blank-key bodies | `KEY-MEMORY ...` |
| persistent memory | auto rules, templates, key format and remembered keys saved to `ksct_memory.json`, restored on next run | `MEMORY ...` |

Hooked HTTP entry points: `game:HttpGet`, `game:HttpGetAsync`, `game:HttpPost`,
`game:HttpPostAsync`, `HttpService:GetAsync`, `HttpService:PostAsync`,
`HttpService:RequestAsync`, and the executor request functions (`request`,
`http_request`, callable-table `request`, and `.request` on `syn`, `http`, `krnl`,
`fluxus`, `evon`, `delta`, `wave`, `awp`, `solara`, `xeno`, `swift`, `sirius`,
`trigon`, `argon`, `potassium`). All hooks are wrapped with `newcclosure` when the
executor provides it.

After the first flipped response, a replay rule for that endpoint is installed
(`SPOOF ...` on later calls, no network needed).

## v4.7 — crash-proof logging + guarded install stages (the v4.6 stop after "wrapped request")

- v4.6's `log()` called `os.clock()` unguarded for the telemetry batch window; in an executor whose `os` has no usable `clock` that threw right after the first `print`, so the run showed `wrapped request` and died. v4.7 wraps the clock in `safeClock()` (pcall; falls back to one POST per line, v4.3 behaviour, when there is no clock)
- `log()` can no longer throw: `print`, `appendFile` and the telemetry send each run inside pcall; a telemetry failure prints one `telemetry error (ignored): ...` line and KSCT keeps going
- the batch window now starts AFTER the POST returns (`telemetryLastFlush` set post-round-trip), so a ~1 s request no longer pushes every next line past the 0.75 s window
- every install stage runs inside pcall: a broken hook logs `INSTALL-FAIL | <stage> | <error>` and the rest of KSCT still installs and arms
- `loadMemory()` at startup is pcall-guarded too; `boot v4.7 — installing hooks` is the first console line

## v4.6 — persistent memory: no more repeating the same cracks

- **key memory**: whenever a request body carries a real key field (`key`, `license_key`, `cdkey`, `serial`, `authkey`, ...) — JSON body or form-encoded — KSCT remembers it per host (`KEY-MEMORY | learned real key for <host> ...`). Later bodies to that host with a blank / placeholder key get the remembered one injected (`KEY-MEMORY | injected remembered key ...`), so a key you typed once keeps working without re-entering it
- **persistent memory file**: `CONFIG.memoryFile` (`ksct_memory.json`) — the auto-crack rules, the success templates, the learned key format (`fakeKey`) and the remembered keys are written whenever they change (rules, templates, key format, remembered keys) and read back at startup (`MEMORY | restored N rules, M templates, K keys`). On the next run the previously cracked key system is already answered from cache (`SPOOF ...`) without a network round trip
- knobs: `CONFIG.rememberCracks` (default true, persist rules/templates/key format), `CONFIG.rememberKeys` (default true, key memory), `CONFIG.memoryFile`
- control surface: `KSCT.saveMemory()`, `KSCT.loadMemory()`, `KSCT.forget("keys")`, `KSCT.forget("all")`; `KSCT.state().keys`

## v4.5 — batched synchronous telemetry (v4.4 async send could drop lines)

- v4.4 sent each line from `task.spawn`; in the real executor that produced zero deliveries. v4.5 goes back to sending from the calling thread, but batches: log lines are queued and posted as ONE message every `telemetryFlushSec` (0.75 s) / 12 lines / 3000 bytes, first line right away
- `task.delay(1.0, flush)` debounce flushes trailing lines ("armed", "SERVER-GATE", ...) when the task library exists
- knobs: `CONFIG.telemetryBatchLines`, `telemetryBatchBytes`, `telemetryFlushSec`

## v4.4 — more body shapes, key-format inference, keyless-window watcher, faster logs

- body shapes beyond JSON/plain are now flipped too: form-encoded (`valid=false&status=invalid`), XML/HTML (element text + attributes), tiny Lua tables (`return {valid=false, code="KEY_INVALID"}`), base64-wrapped JSON or word (decoded, flipped, re-encoded)
- key-format inference: when the server replies "invalid format" (any language in the hint list), KSCT learns a template — from an example in the message (`XENITH-XXXXX-XXXXX-XXXXX-XXXXX`) or derived from the host (`novagate-auth.test` → `NOVAGATE-XXXXX-XXXXX-XXXXX-XXXXX`) — and regenerates `CONFIG.fakeKey` in that shape; `KEYFORMAT | template=... -> fakeKey=...`
- keyless-window watcher: a captured loader that names its `api` + `project` (xenith-style config) triggers `GET <api>/v1/public/rotations/<project>`; logs `ROTATION | ...` and `KEYLESS-WINDOW | <name> is OPEN NOW ...`; manual: `KSCT.rotationCheck(api, project)`
- ownership gates widened: `PlayerOwnsBundle`, `UserOwnsItem`, `UserOwnsAsset`, `UserHasBadge`, `GetRoleInGroup` → `"Owner"`
- key-file vocabulary widened: `session`, `hwid`, `whitelist`, `credential` (xenith's `xenith/<id>.body.txt` cache stays untouched)
- telemetry: dead localhost bridge removed from defaults (ntfy only); see v4.5 for the batched send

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

- `https://ntfy.sh/ksct-de1a391041a7` — public ntfy topic, poll with `GET https://ntfy.sh/ksct-de1a391041a7/json?poll=1`

v4.4: the localhost bridge is no longer a default (executor sandboxes cannot reach
loopback, so it only added a dead POST per line).
v4.5: lines are queued and sent as ONE batched POST from the calling thread when
the queue hits 12 lines / 3000 bytes / 0.75 s (first line goes out immediately).
A multi-line message is the log lines joined with newlines.

turn it off: `KSCT.telemetryOff()`; redirect: `KSCT.telemetry("https://...")`;
batch knobs: `KSCT.config.telemetryBatchLines`, `telemetryBatchBytes`, `telemetryFlushSec`.

## repo layout

```
ksct.lua                      the toolkit (KSCT v4), single file, loadstring-hosted
loader.lua                    mirror-fallback loader
fieldtest/                    real-executor proof: synthetic key-gated loader + fake verify
tests/mock_executor.lua       offline mock executor (luau CLI) — hookfunction, HttpService, fs
tests/tests.lua               60 assertions across all four gates + v4.3/v4.4/v4.5/v4.6/v4.7 extras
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
KSCT.rotationCheck(api, project)       -- probe /v1/public/rotations/<project> now
KSCT.setKeyFormat("PREFIX-XXXXX-XXXXX-XXXXX-XXXXX")  -- force a fake-key template
KSCT.saveMemory()                      -- write rules/templates/fakeKey/keys to ksct_memory.json now
KSCT.loadMemory()                      -- re-read ksct_memory.json into the live state
KSCT.forget("keys")                    -- drop remembered keys only (rules/templates stay)
KSCT.forget("all")                     -- drop rules, templates, remembered keys (fakeKey kept)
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
