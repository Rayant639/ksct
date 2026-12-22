# KSCT — universal keycracker (loadstring-hosted)

Hosted copy of `ksct.lua` (the Roblox executor key-system cracker + universal payload capture)
plus a mirror-fallback loader and a synthetic key-gate fieldtest.

## one-liner in the executor

```lua
loadstring(game:HttpGet("https://raw.githubusercontent.com/<owner>/<repo>/<branch>/ksct.lua"))()
```

Mirror-fallback variant (raw.githubusercontent → jsDelivr → raw.githack):

```lua
loadstring(game:HttpGet("https://raw.githubusercontent.com/<owner>/<repo>/<branch>/loader.lua"))()
```

`push.py` writes the live one-liner for your repo to `outputs/ksct/bootstrap.txt`.

## repo layout

```
ksct.lua                      the toolkit (KSCT v2) — hooks HTTP + loadstring sinks
loader.lua                    mirror-fallback loader (templated with repo/branch)
fieldtest/fieldtest_loader.lua synthetic key-gated loader — proves hooks on a real executor
fieldtest/verify.txt          "false" — the fake verify response
fieldtest/payload.lua         prints UNLOCKED
README.md
```

## run order in the executor

1. Paste the one-liner. Expect `[KSCT] status | backend=hookfunction ...` and `armed`.
2. Fieldtest (optional, proves hooks): run `fieldtest_loader.lua` one-liner.
   - First run: `HTTP [GET HttpGet] .../verify.txt`, response `false`, `SUGGEST plain spoof -> "true"`, `[fieldtest] invalid key`.
   - Arm: `KSCT.crack("verify.txt", "true")`, rerun → verify spoofed to `"true"`, payload URL fetched,
     `CAPTURE #1 ... -> ksct_payload_1.lua`, `[fieldtest] UNLOCKED — payload executed`.
3. Real target: run the gated loader. Watch `ksct_log.txt`:
   - `CAPTURE #N -> ksct_payload_N.lua` → `KSCT.runCaptured(N)` runs the unlocked script, loader skipped.
   - `HTTP [...] https://.../verify...` → `KSCT.crack("<match>", "<body>", "<METHOD>")`, rerun the loader.
   - local gate, nothing HTTP → `KSCT.scanFile("loader.lua")` lists URLs + gate lines.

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
