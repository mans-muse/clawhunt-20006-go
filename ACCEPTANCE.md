# Acceptance — 20006
| # | Criterion | Where | Result |
|---|---|---|---|
| 1 | Instruction, initial workspace, reference solution, verifier present | instruction.md, workspace/, solution/, tests/verifier.py, verify.sh | PASS |
| 2 | Environment starts independently, reproduces stably | solution go build + $PORT; Dockerfile/docker-compose.yml; coldstart.sh; real PostgreSQL 16.2 run (v1.1 base) | PASS (local go1.22.12; Docker/compose not run here) |
| 3 | Verifier covers function + regression with correctness checks | tests/verifier.py 113 black-box checks (HTTP method-auth + signed cursor, 18 gRPC, 7 persistence/atomicity), fixed denominator | PASS 113/113 solution |
| 4 | Incomplete/evading implementations fail; correct ones pass | workspace 20/113 FAIL; empty 1/113; mutants: gRPC-disabled 95/113 (18 grpc_* FAIL), non-atomic PG 111/113, 405-auth-bypass 108/113, unsigned-cursor 111/113 FAIL; tests/blackbox_proof.py: hardcode 15/113 FAIL, skip-persistence probe FAIL, alt implementation PASS 113/113 | PASS |
| 5 | Source/authorization statement | LICENSE (MIT + training/evaluation grant), PROVENANCE.md, SOURCES.md | PASS |
Re-run: `./verify.sh solution` (PASS 113/113), `./verify.sh workspace` (FAIL 20/113). Requires Go 1.22+ and Python 3; build is offline (GOPROXY=off), stdlib only.
