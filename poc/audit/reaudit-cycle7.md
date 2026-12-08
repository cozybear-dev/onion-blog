# Opus 5.5 (`xhigh`) Security & Architecture Re-Audit — Cycle 7

**Verdict: FAIL.** There are 0 Critical, 1 High (`C7-H1`), 1 Medium (`C7-M1`), 1 Low (`C7-L1`), and 4 Info (`C7-I1`–`C7-I4`) findings. All prior Cycle 6 security designs (`C6-M1`, `C6-L1`–`C6-L3`, `C6-I1`/`I3`/`I4`) were verified fixed structurally, with `C7-H1` being a broken import introduced by the `C6-M1` edit in `selfcheck.py:23` and `C7-M1` a leftover duplicate `try:` SyntaxError in `poc/runbooks/register_fronts.py:174-183`.

## Findings

- **C7-H1 (High):** `poc/front/selfcheck.py:23` has `from pocblog.safefs import read_onion_hostname_safe, unknown_points` -> `ImportError` on startup, disabling selfcheck & `own_read_ok` reporting. Fix: remove `, unknown_points` and add a `selfcheck.py --once` test (with stub `stem` modules) + a repo-wide `pocblog.*` import-resolution test.
- **C7-M1 (Medium):** `poc/runbooks/register_fronts.py:174-183` has a duplicate `try:` causing a `SyntaxError`. Fix: remove the leftover `try:` lines and add a repo-wide AST-parse test across `poc/`, `ops/`, and `poc-live/`.
- **C7-L1 (Low):** Missing test coverage importing/running `selfcheck.py`. Fixed alongside `C7-H1`.
- **C7-I1–I4 (Info):** Re-run live/PoC verification after fixes; align `install.sh` captcha-binary requirement (`C7-I2`); read hostnames via `safefs` in `install.sh` (`C7-I3`); `0o1775` in non-front/non-balancer PoC helper containers (`C7-I4`).
