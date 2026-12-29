# Acceptance evidence — 20006
- Environment: go1.22.12 linux/amd64, Python 3.12.3 (re-checked 2026-12-29).
- `./verify.sh solution` -> RESULT PASS 113/113, exit 0 (HTTP method-auth + signed cursors, 18 gRPC checks, 7 persistence/atomicity checks).
- `./verify.sh workspace` -> RESULT FAIL 20/113, exit 1 (defective initial); empty dir -> FAIL 1/113 (fixed denominator, no crash).
- Mutants (broken copies of solution, all FAIL): gRPC disabled 95/113 (all 18 grpc_* fail), non-atomic two-query PG create 111/113, 405-before-auth 108/113, unsigned cursor 111/113; earlier tenant/idempotency/auth mutants also FAIL (evidence.log).
- `./coldstart.sh` -> real gRPC 18/18 PASS + COLDSTART PASS.
- `python3 tests/blackbox_proof.py` -> BLACKBOX PROOF PASS: hardcode evasion FAIL 15/113, skip-persistence probe FAIL, reference persistence probe PASS, alt implementation (renamed internals, different cursor prefix) PASS 113/113.
- Real PostgreSQL 16.2 (pgserver-bundled binaries, TCP+SCRAM, fresh DB, v1.1 code base): PG-backed verifier 74/74, gRPC 6/6, create -> restart -> get/replay all PASS; that run caught and fixed an idempotency-key NUL-byte bug.
- Raw output: evidence.log (35/35 -> 74/74 -> 113/113 rounds).
- Not verified: Docker/compose not run here (no Docker); the 113-check hardening's atomic multi-statement PG writes are verified against a wire-protocol fake (SCRAM + transaction semantics + fault injection) and were not re-run against real PostgreSQL, stated plainly.
