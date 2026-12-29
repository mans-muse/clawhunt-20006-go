# Acceptance evidence — 20006
- Environment: go1.22.12 linux/amd64, Python 3.12.3 (re-checked 2026-12-29).
- `./verify.sh solution` -> RESULT PASS 74/74, exit 0.
- `./verify.sh workspace` -> RESULT FAIL 17/74, exit 1 (defective initial).
- Empty dir -> FAIL 1/74; missing Go toolchain -> FAIL 1/74 (fixed denominator, no crash).
- Mutants (sed-broken copies of solution): no tenant isolation 60/74 FAIL,
  no idempotency 69/74 FAIL, no auth 56/74 FAIL.
- Raw output: evidence.log (pre-hardening 35/35 and post-hardening 74/74 runs).
- Not verified: Docker/compose not run on this machine (no Docker); files provided only.
- Merged re-check (gap-closure gRPC/PG/coldstart + 74-check hardening): solution 74/74, workspace 17/74, empty dir 1/74; coldstart.sh real gRPC 6/6 PASS; fakepg persistence: create 201, GET after restart 200, idempotent replay 200 same id, same key in another tenant 201 new id. Docker/compose still not executed (no Docker); PG test is a wire fake, not real Postgres 16.
