# KSCT v4.11 — universal key-system cracker (loadstring-hosted)

Hosted protected build of `ksct.lua` — the Roblox executor key-gate cracker + payload
capture + automatic key doer + Rayfield GUI + external helper bridge for browser-only
gates, a mirror-fallback loader and an executor-side fieldtest.

> **Proprietary.** Copyright (c) 2026 Rayant639. All rights reserved. The published
> `ksct.lua` is an encrypted/protected build — the readable source is private and is
> not in this repository or its history. See [LICENSE](LICENSE). Unauthorized copying,
> redistribution, extraction or decompilation is prohibited.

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
| automatic key doer | key links (Linkvertise, Rekonise, sub2unlock/sub4unlock family, lockr, link-unlock, linkunlocker, linkzy, bstlar, boost.ink, shorteners, paste key lists, ...) solved for a real key -> banked + `script_key` injected + clipboard; browser-only gates (LuArmor ads, Work.ink, LootLabs, Panda) go to the external helper when `CONFIG.helperUrl` is set (POST /solve -> poll /job -> key or destination URL -> chain continues), otherwise handed off to the clipboard | `AUTOKEY ...`, `AUTOKEY-HANDOFF ...` |
| LuArmor guard | `x.luarmor.net` (payload host) is never spoofed and never gets a rule; poisoned legacy rules pruned on memory load | `LUARMOR-GATE ...`, `MEMORY \| pruned ...` |
| GUI (Rayfield) | one window, one tab `Auto Key`: paste a key link -> system detected -> `Start` -> live steps stream while the doer runs -> result panel (key / handoff) | `GUI \| ...` |

Hooked HTTP entry points: `game:HttpGet`, `game:HttpGetAsync`, `game:HttpPost`,
`game:HttpPostAsync`, `HttpService:GetAsync`, `HttpService:PostAsync`,
`HttpService:RequestAsync`, and the executor request functions (`request`,
`http_request`, callable-table `request`, and `.request` on `syn`, `http`, `krnl`,
`fluxus`, `evon`, `delta`, `wave`, `awp`, `solara`, `xeno`, `swift`, `sirius`,
`trigon`, `argon`, `potassium`). All hooks are wrapped with `newcclosure` when the
executor provides it.

After the first flipped response, a replay rule for that endpoint is installed
(`SPOOF ...` on later calls, no network needed).

## v4.11 — external helper bridge: browser-only gates solved for real

**Browser-only gates no longer stop at the handoff.** When `CONFIG.helperUrl` is set,
`KSCT.autokey(url)` sends a handoff gate (Work.ink, LootLabs, LuArmor ads get_key, Panda,
KeyAuth, any unknown captcha page) to **ksct-helper** — a small external service that
opens the link in a real browser, lets the gate script run, solves the captcha (CapSolver
key) or waits for one manual pass, and returns either the **key** or the **destination
URL**. KSCT then continues the chain exactly like any other solved hop.

```lua
KSCT.helper("http://192.168.1.20:8787", "KSH-XXXX-XXXX-XXXX-XXXX")  -- URL + licence key
KSCT.autokey("https://work.ink/ks/...")                              -- gate -> helper -> key
```

| CONFIG key | default | meaning |
|---|---|---|
| `helperUrl` | `""` (off) | ksct-helper base URL, e.g. `http://192.168.1.20:8787` (PC/VPS on your LAN or a public host) |
| `helperKey` | `""` | licence key (`KSH-...`); empty = helper free tier per IP |
| `helperWaitSec` | `180` | max seconds to wait for one helper job |
| `helperPollSec` | `2` | job poll interval |

What happens on a handoff gate with the helper configured:

1. `POST <helperUrl>/solve` `{ url, system }` with `Authorization: Bearer <helperKey>` ->
   `{ ok, job, plan, remaining }` (401 bad key, 402 expired / quota / free limit)
2. `GET <helperUrl>/job/<id>` every `helperPollSec` -> `{ status, step, result }`; every
   `step` line streams into the GUI `Live steps` panel as `Helper: ...`
3. `result.kind == "key"` -> the key is banked, injected into `script_key` and copied to
   the clipboard exactly like a solver result
4. `result.kind == "url"` -> the loop hops to that URL and keeps solving (paste key list,
   another gate, the final page) up to `autoKeyMaxHops`
5. helper not configured / unreachable / 401 / 402 / 429 / job failed / timeout -> the
   classic handoff: link copied to clipboard, reason includes the helper error
   (`helper: ...`), nothing else changes

`KSCT.helper()` with no arguments returns the current url / key / wait / poll settings.
`KSCT.helper(url, key)` updates them for the session. The GUI `Detected` panel shows
"browser-only gate — the external helper solves it automatically" when a helper is set.

**Monetization / licences.** The helper service is sold as licence keys with plans and
solve quotas (`day`, `week`, `month`, `life`); keys are minted and revoked by the operator
(`mint`, `revoke`, admin API). Free tier: a few solves per IP per day. Payment is either
manual key sales or Stripe Checkout (when the helper operator enables it). The helper
source is a separate private service — it does not live in this repository.

*Ceiling:* the bridge is verified end to end offline (15 new checks: url result continues
the chain, key result finalized, 402 / 401 / failed / timeout / poll-error fallbacks,
helper-off path, GUI detect + GUI run; 139 checks total). The helper itself is verified
against local fixture gates (Work.ink WebSocket protocol port, redirect gate, key-reveal
page, popup destination) and the full licence/admin API; live third-party captcha pages
were not exercised from the build machine and can change. CapSolver auto-solve needs a
solver key — without one the helper waits for one manual captcha pass (`--headed`).

## v4.10 — Rayfield GUI (one tab, live steps) + protected public build

**GUI.** `KSCT.gui()` opens a Rayfield window (`https://sirius.menu/rayfield`, fallback
`raw.githubusercontent.com/SiriusSoftwareLtd/Rayfield/main/source.lua`). One tab,
`Auto Key`:

| control | what it does |
|---|---|
| `Key link` input | paste the key-system link (or a raw key). The `Detected` panel updates live: registry label + id + kind (`solver ready`, `browser-only gate`, `paste / key list`, `auth backend`, ...) |
| `Start` button | runs `KSCT.autokey` in a `task.spawn` thread (synchronous when no task lib exists). Empty box falls back to the clipboard link/key |
| `Live steps` panel | every step as it happens: `Detected: ...`, `Hop N/6 — <system> — <url>`, per-system progress (Linkvertise rounds/tasks, Rekonise timer, Lockr wait, key-list fetch, page fetch, `Next hop -> ...`), ending in `KEY FOUND: ...` or `HANDOFF — ...` |
| `Result` panel | final key with system/via/banked/injected/clipboard flags, or the handoff reason + browser instruction (link already on the clipboard), or the error |

A Rayfield notification fires on key-found / handoff. Loading Rayfield is done with the
payload-capture guard on, so the UI library is never written to `ksct_payload_N.lua`.
The GUI opens automatically on load in real executors (`CONFIG.gui`, `CONFIG.guiAutoOpen`);
it is skipped in offline tests (no `task`). `KSCT.gui()` returns the existing handle on
second call — single window.

**Live step events (API).** `KSCT.autokey(url, { onStep = function(ev) ... end })` —
`ev = { kind = "detect|hop|step|next|key|handoff|error", text = ... }`. Callback errors
are swallowed; a broken UI callback can never break a solve. The GUI is built on this.

**Protected build.** The published `ksct.lua` is an encrypted bundle (per-build stream
cipher, shuffled base64 string table, length + checksum gate, decrypted in memory and
`loadstring`-ed). The source repository is private; public git history was rewritten
and contains no plaintext source.

*Honest ceiling:* client-side Lua runs inside the executor, so a determined user can
still dump the decrypted chunk at runtime — no client-side script is truly uncopyable.
This build keeps the source out of the public repo, out of history and out of casual
reading; it does not make runtime extraction impossible.

## v4.8 — speed: telemetry no longer blocks the script

- a log line only queues now. The flush happens off the caller's thread via `task.delay` (`telemetryDebounceSec`, 1.5 s) — the target script never waits on an ntfy round trip
- if the executor's task thread cannot send (`request` fails/4xx there), the lines go back in the queue and the async path is retired for the session; the sync fallback takes over:
  - hard cap: `telemetryBatchLines` 30 lines / `telemetryBatchBytes` 3600 bytes -> one sync POST
  - idle gap: on the next log line after 4 s (`telemetryIdleSec`) the pending batch is flushed sync
- startup batch: sent by the timer when it is live, otherwise synchronously right after `armed`
- new: `KSCT.flushTelemetry()` — force a flush by hand
- `telemetryFlushSec` removed (it was the os.clock knob that turned batching back into one POST per line)

## v4.9 — AUTOKEY: automatic key doer (solves the key link for you)

When a script sits behind a key system whose check cannot be cracked client-side
(server-side key gate — e.g. LuArmor V4 / Pistonware), stop fighting the gate and get
a real key instead. `KSCT.autokey` detects the key system behind a link, walks its
checkpoint hops over plain HTTP, extracts the key, banks it, injects it and copies it
to the clipboard.

```lua
KSCT.autokey("https://linkvertise.com/12345/project")  -- solve this link
-- mobile flow: copy the get-key link, then:
KSCT.autokey()                                         -- reads the clipboard (link or raw key)
KSCT.links()                                           -- key links found in KSCT.scan / captured payloads
KSCT.detect(url) / KSCT.systems()                      -- what registry entry a URL maps to / full list
KSCT.bank("KEY-...") / KSCT.key() / KSCT.keys()        -- bank a key by hand, read the bank back
```

what a solved key does: banked in `ksct_memory.json` (`autokeys`), injected into
`getgenv().script_key`, `_G.script_key` and `shared.script_key`, copied to the
clipboard, and returned as `{ ok=true, key, keys, system, via, source, hops, injected, clipboard, banked }`.

| system | hosts | how |
|---|---|---|
| Linkvertise | linkvertise.com/.net, link-to.net, up-to-down.net, direct-link.net, file-link.net, link-hub.net, link-target.net, link-center.net, linkpays.in | publisher GraphQL `getContent` -> `startTask`/`completeTask` per task (PremiumTask skipped) -> `DetailPageTargetData.url` |
| Rekonise | rekonise.com | `api.rekonise.com/social-unlocks/<path>` -> `unlock_token` -> timed `/unlock?token=` poll (403 = too early) |
| Sub2Unlock family | sub2unlock .com/.net/.io/.me/.id/.pro | `.com` API `unlocked_link`; `.id` textarea JSON -> `lnk*` param -> atob; layered page extraction for the rest |
| social unlock pages | sub4unlock.*, subs4unlock.*, subunlock.com, subforunlock.com, sub2get.com, socialwolvez.com, scwz.me, unlocklink.web.id, venuslockscript.com, ibin.site, bstshrt.com, gzenx.com, hadoscripts.com, boostylink.com, risub.com, ... | per-host API where one exists (ytsubme, subforunlock, subs4unlock) + page extract (window.open/location, meta refresh, anchor ids, const `targetUrl`/`DESTINATION`, `finalUrl`, atob/base64 attrs) |
| Lockr | lockr.net | `/api/v1/lockers/<slug>/view` -> token + wait -> `/unlock?token=` -> target |
| Link-Unlock / Link2Unlock | link-unlock.com, link2unlock.com | API steps -> `/complete` -> destinationUrl; Link2Unlock `data-page` props JSON |
| LinkUnlocker | linkunlocker.com | `POST /api/unlock/<slug>` -> token -> `?t=` (Location or JSON) |
| Linkzy | linkzy.space | Supabase `get-public-link` -> destination_url |
| Bstlar | bstlar.com | page `link_action_id` -> `/api/link` -> `/api/link-completed` -> destination_url |
| Boost.ink | boost.ink, bst.gg, bst.wtf, booo.st, boostink.gg | base64 page attr / `kekw` / `atob(...)` / `data-dest` |
| shorteners | bit.ly, tinyurl.com, is.gd, v.gd, t.co, rb.gy, cutt.ly, shorturl.at, rebrand.ly, cl.gy, tiny.cc, t.ly, rkns.link, shorter.me, ... | follow `Location` / meta refresh and hop |
| paste / key list | pastebin.com, rentry.co/.org, pastefy.app, paste.ee, pastes.dev, hastebin.com, hst.sh, dpaste, controlc.com, justpaste.it, privatebin.net, sourceb.in, paste.rs, 0x0.st, raw.githubusercontent.com, gist.githubusercontent.com, ... | raw fetch -> JSON key fields or labelled lines / key-shaped tokens |
| generic | any other http(s) link | page extract (destination) or key-shaped tokens |

browser-only gates — detected, handed off (link copied to clipboard + one
`AUTOKEY-HANDOFF` log line), because they need a WebSocket / captcha / real browser:

| system | hosts | why |
|---|---|---|
| LuArmor ads `get_key` | ads.luarmor.net | hCaptcha + IP/localStorage session |
| Work.ink | work.ink (+ mirrors) | destination delivered over WebSocket after captcha |
| LootLabs | lootlabs.gg, loot-links.com, lootlink.io, lootdest.*, ... | Turnstile + WebSocket result step |
| Panda Development | pandadevelopment.net, pandauth.com, ... | checkpoint portal, key HWID-bound |
| KeyAuth / LuArmor auth | keyauth.*, api.luarmor.net, x.luarmor.net | auth backends, not key sources (a `key=` query param is extracted if present) |

mobile-safe: plain `request`/`http_request` (captured before KSCT's hooks — no spoofing,
no recursion; falls back to `game:HttpPost`/`HttpGet`/`HttpService`), `task.wait`/`wait`
for timed unlocks, `setclipboard`/`getclipboard` when the executor exposes them. No
WebSocket, no desktop-only API. Tune with `KSCT.config.autoKey`, `autoKeyMaxHops` (6),
`autoKeyWaitSec` (45), `autoKeyPollSec` (5), `autoKeyClipboard` (true).

**LuArmor guard (fixes Pistonware / LuArmor V4):** `x.luarmor.net` is the payload
host — a refusal there is the server-side key gate. KSCT never spoofs that host, never
installs a rule for it, never answers an error on it with `"true"`, logs `LUARMOR-GATE`
once, and on `loadMemory()` prunes poisoned legacy rules matching the payload host
(`MEMORY | pruned N poisoned LuArmor payload rule(s)`), re-saving the memory file.

`KSCT.forget("rules")` clears only rules; `KSCT.forget("keys")` clears remembered keys
and the autokey bank; `KSCT.forget("all")` clears everything (fakeKey kept).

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
v4.8: lines queue and are sent as ONE batched POST (multi-line = lines joined with
newlines) from a `task.delay` thread, so the script never blocks on the network.
Fallback when the task thread cannot send: sync flush at 30 lines / 3600 bytes or
on the next line after a 4 s idle gap.

turn it off: `KSCT.telemetryOff()`; redirect: `KSCT.telemetry("https://...")`;
force a flush: `KSCT.flushTelemetry()`;
knobs: `KSCT.config.telemetryBatchLines`, `telemetryBatchBytes`, `telemetryDebounceSec`, `telemetryIdleSec`.

## repo layout

```
ksct.lua                      the toolkit (KSCT v4.11), single file, loadstring-hosted — protected build
loader.lua                    mirror-fallback loader
fieldtest/                    real-executor proof: synthetic key-gated loader + fake verify
LICENSE                       proprietary license — (c) Rayant639, all rights reserved
README.md
```

No source, tests or build scripts live in this repository. The readable master and the
test suite are kept private; only the protected build is published. The external
`ksct-helper` service (browser solver + licence server) is a separate private service
and is not part of this repository.

## run order in the executor

1. Paste the one-liner. Expect `[KSCT] status | autoCrack=true ...` and `armed`, and
   the KSCT window (Rayfield, one tab `Auto Key`) opening. Paste the key link there,
   check `Detected`, press `Start`, watch `Live steps` and `Result`. Console fallback:
   `KSCT.gui()` reopens the window; `KSCT.autokey(url)` runs headless.
2. Fieldtest (optional, proves hooks end to end): run `fieldtest/fieldtest_loader.lua`.
   First run flips `false` -> `true`, fetches the payload, prints `UNLOCKED`.
3. Real target: run the gated loader with any key. Watch `ksct_log.txt`:
   - `AUTO-CRACK ...` -> gate flipped in place, loader should pass on that same run.
   - `AUTO-CRACK-ERR ...` -> the endpoint answered 403/raised; answered `"true"`, loader continues.
   - `AUTO-CRACK: response not a recognizable deny` -> shape unknown; add a manual rule from the `SUGGEST` line: `KSCT.crack("<url match>", "<body>", "<METHOD>")`.
   - `CAPTURE #N -> ksct_payload_N.lua` -> you own the payload: `KSCT.runCaptured(N)` runs it without the loader.
   - local gate, nothing HTTP -> `KSCT.scanFile("loader.lua")` lists URLs + gate lines.
   - obfuscated inline interpreter, no sink call -> `KSCT.dumpGC(512, 20)`.
4. Server-side key gate (LuArmor V4 / Pistonware, "modules couldn't be loaded"):
   `watch for LUARMOR-GATE`. Then `KSCT.autokey("<ads.luarmor.net get_key link>")`
   (or copy the link and run `KSCT.autokey()`). With a helper configured
   (`KSCT.helper("http://<pc-ip>:8787", "KSH-...")`) the gate is solved by the helper
   and the key comes back automatically; without one you get the browser handoff ->
   finish the captcha, copy the key and run `KSCT.autokey()` again to bank + inject it.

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
KSCT.flushTelemetry()                  -- send the queued telemetry batch right now
KSCT.saveMemory()                      -- write rules/templates/fakeKey/keys to ksct_memory.json now
KSCT.loadMemory()                      -- re-read ksct_memory.json into the live state
KSCT.forget("keys")                    -- drop remembered keys + autokey bank (rules/templates stay)
KSCT.forget("rules")                   -- drop auto rules only (keys/templates stay)
KSCT.forget("all")                     -- drop rules, templates, remembered keys, autokey bank (fakeKey kept)
KSCT.autokey(url?)                     -- solve a key link (no arg: clipboard link/key, then last discovered link)
KSCT.links()                           -- key links discovered in scanned loaders / captured payloads
KSCT.detect(url)                       -- registry id for a URL (linkvertise, rekonise, keylist, luarmor-ads, ...)
KSCT.systems()                         -- full registry: id, kind, label, hosts
KSCT.bank(key) / KSCT.key() / KSCT.keys()  -- bank a key by hand / last banked key / whole bank
KSCT.gui()                             -- open (or return) the Rayfield window: one tab, paste link -> Start -> live steps
KSCT.helper(url?, key?)                -- external helper: no args = show url/key/wait/poll; (url, key) = set for this session
KSCT.config                            -- live CONFIG table (fakeKey, autoPatterns, autoKeyMaxHops, helperUrl, helperKey, ...)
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
- browser-only gates that need a real browser / captcha (Work.ink, LootLabs, LuArmor ads,
  Panda) need the external `ksct-helper` service (`CONFIG.helperUrl`); the in-executor
  Lua does plain HTTP only. Without a captcha solver key the helper waits for one manual
  captcha pass (`--headed`), and it still hands the link off to the clipboard if it fails

## source & protection

- readable master source, offline test suite and build script are kept private (not in
  this repo, not in its git history)
- every published `ksct.lua` is freshly encrypted (per-build key) — reading it on GitHub
  gives a base64-ish string table, not code
- **honest ceiling:** Lua that runs in a Roblox executor can be dumped from memory at
  runtime by a determined user. The protected build stops source reading, copy-paste
  forks and history mining; it is not a cryptographic guarantee against a live dumper.

raw.githubusercontent CDN caches for a few minutes — the loadstring pins the branch,
so a fresh push can trail briefly; jsDelivr can be purged at
`https://purge.jsdelivr.net/gh/Rayant639/ksct@main/ksct.lua`.
