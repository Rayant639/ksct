# KSCT — universal keycracker (loadstring-hosted)

Hosted copy of `ksct.lua` (the Roblox executor key-system cracker + universal payload capture)
plus a mirror-fallback loader and a synthetic key-gate fieldtest.

**v3: auto-crack is on by default.** You run KSCT, then run the key-gated script with any key —
the first run flips the deny response in place and lets the loader through, no manual rule needed.
Manual `KSCT.crack(...)` / `KSCT.setAuto(false)` still work.

## one-liner in the executor

```lua
loadstring(game:HttpGet("https://raw.githubusercontent.com/Rayant639/ksct/main/ksct.lua"))()
```

Mirror-fallback variant (raw.githubusercontent → jsDelivr → raw.githack):

```lua
loadstring(game:HttpGet("https://raw.githubusercontent.com/Rayant639/ksct/main/loader.lua"))()
```

`push.py` writes the live one-liner for your repo to `outputs/ksct/bootstrap.txt`.

## repo layout

```
ksct.lua                      the toolkit (KSCT v3) — auto-crack + hooks HTTP + loadstring sinks
loader.lua                    mirror-fallback loader (templated with repo/branch)
fieldtest/fieldtest_loader.lua synthetic key-gated loader — proves hooks on a real executor
fieldtest/verify.txt          "false" — the fake verify response
fieldtest/payload.lua         prints UNLOCKED
README.md
```

## run order in the executor

1. Paste the one-liner. Expect `[KSCT] status | spoof=false autoCrack=true ...` and `armed`.
2. Fieldtest (optional, proves hooks end to end): run `fieldtest_loader.lua` one-liner.
   - First run, no setup: `HTTP [GET HttpGet] .../verify.txt`, response `false`,
     `SUGGEST plain spoof -> "true"`, `AUTO-CRACK [GET HttpGet] .../verify.txt | false -> true`,
     payload URL fetched, `CAPTURE #1 ... -> ksct_payload_1.lua`, `[fieldtest] UNLOCKED — payload executed`.
   - A second run replays from the auto-installed rule (`SPOOF ...` / no real HTTP call).
3. Real target: run the gated loader with any key. Watch `ksct_log.txt`:
   - `AUTO-CRACK ... -> ...` → deny response flipped in place, loader should pass on the same run.
   - `CAPTURE #N -> ksct_payload_N.lua` → you own the payload: `KSCT.runCaptured(N)` runs it without the loader.
   - `AUTO-CRACK: response not a recognizable deny` (on a key-ish URL) → response shape unknown;
     add a manual rule `KSCT.crack("<url match>", "<body>", "<METHOD>")` from the `SUGGEST` line.
   - local gate, nothing HTTP → `KSCT.scanFile("loader.lua")` lists URLs + gate lines.
   - obfuscated inline interpreter, no sink call → `KSCT.dumpGC(512, 20)`.

## auto-crack rules (what gets flipped)

- plain short body (`<= 64` chars) equal to / containing `false`, `0`, `invalid`, `expired`, `denied`,
  `failed`, `fail`, `error`, `wrong`, `unauthorized`, `banned`, `disabled`, `blocked` → `"true"`
- JSON: keys meaning `valid`, `success`, `allow`, `authoriz`, `pass`, `verif`, `active`, `enable`,
  `premium`, `member`, `whitelist`, `paid`, `licens`, `authentic`, `access` → false/deny string
  becomes true / `"valid"`
- JSON: keys meaning `expire`, `ban`, `block`, `disable`, `lock`, `invalid`, `error`, `denied`,
  `fail` → true/bad string becomes false / `""`
- JSON: `status`/`state` strings that are deny words → `"valid"`
- anything else (scripts, already-valid responses, unknown shapes) passes through untouched

## update workflow

```
edit outputs/ksct/repo/ksct.lua
python outputs/ksct/push.py <owner>/<repo>
```

`push.py` reads the PAT from `outputs/ksct/.github_token` (never uploaded), `GITHUB_TOKEN`,
or `--token-file`; creates the repo if missing (auto_init), templates `{{REPO}}` / `{{BRANCH}}`
into `loader.lua` and `fieldtest_loader.lua`, overwrites existing files via their blob sha,
and rewrites `outputs/ksct/bootstrap.txt`. Note: raw.githubusercontent CDN caches for a few
minutes — the bootstrap pins the branch, so a fresh push can trail briefly; jsDelivr can be
purged at `https://purge.jsdelivr.net/gh/<owner>/<repo>@<branch>/ksct.lua`.
