# Live SMB verification — 200.200.200.2

Target: `200.200.200.2` as user `cmk`. Goal: every CLI feature works against this real Windows SMB host.

## Environment
- Shares: `paylasim` (read/write), `Users` (read), `C$`/`ADMIN$` (access denied), `IPC$` (skip)
- Auth: password file (not argv)

## Checklist
- [x] `--list-shares` authenticates and lists disk shares
- [x] Full content scan of `paylasim` finds secrets, reports HTML/JSON/CSV, evidence + manifest
- [x] `Users` scan finds high-value artifacts (NTUSER.DAT, etc.) without crashing
- [x] Admin shares denied is handled cleanly (`--include-admin-shares`)
- [x] Filters: `--share`, `--include-ext`, `--exclude-ext`, `--filename-pattern`, `--min-size`/`--max-size`
- [x] `--no-download` / `--download-policy none|findings|all`
- [x] Budgets: `--max-hosts`, `--max-duration`, `--max-total-read-bytes`, `--max-total-download-bytes`
- [x] Checkpoint `--resume` continues a compatible interrupted scan
- [x] `--scan-archives` bounded ZIP/TAR analysis
- [x] `--encrypt-output` + `--decrypt-file`
- [x] `--validate-patterns` and `--patterns-file`
- [x] Logging `--log-file --log-json`
- [x] `--password-file` and NTLM `--hashes` if hash can be derived
- [x] Wrong password fails without traceback
- [x] Unit tests still pass after fixes

## Review
Live tests against `200.200.200.2` succeeded after these fixes:

1. Password-dump files (`acik_parolalar`, `wsa_sifreler.txt`) were scanned but not flagged. Filename tokens and content patterns now catch dump/device-note formats.
2. `NTUSER.DAT` and `.rdp` profile artifacts were missed or delayed behind `AppData`. Exact-name/path matching plus files-before-directories traversal fixed that.
3. SDK names such as `credentialprovider.h` were false-positive credential files.
4. Failed SMB auth and host timeouts were silent without `-v`.
5. `--scan-archives` could skip ZIP files labeled as octet-stream.
6. Verbose filename-pattern skips flooded the terminal on large trees.
7. `TypeError: Missing required argument 'digestmod'` on Python 3.13 during SMB auth — pysmb NTLMv2/HMAC path; Jesur now supplies digestmod and owns NTLMv2 response generation.
8. Host timeout discarded all live findings (no report). Soft deadline + partial snapshot recovery now keep findings and still write HTML/JSON/CSV; default host timeout raised to 900s.

126 unit tests pass.
