# Acceptance — 20006
| # | Criterion | Where | Result |
|---|---|---|---|
| 1 | Instruction, initial workspace, reference solution, verifier present | instruction.md, workspace/, solution/, tests/verifier.py, verify.sh | PASS |
| 2 | Environment starts independently, reproduces stably | solution go build + $PORT; Dockerfile/docker-compose.yml | PASS (local go1.22.12; Docker not run here) |
| 3 | Verifier covers function + regression with correctness checks | tests/verifier.py 74 black-box checks, fixed denominator | PASS 74/74 solution |
| 4 | Incomplete/evading implementations fail; correct ones pass | workspace 17/74 FAIL; empty 1/74; mutants tenant 60/74, idempotency 69/74, auth 56/74 FAIL | PASS |
| 5 | Source/authorization statement | SOURCES.md | PASS |
Re-run: `./verify.sh solution` (PASS 74/74), `./verify.sh workspace` (FAIL 17/74). Requires Go 1.22+ and Python 3; build is offline (GOPROXY=off), stdlib only.
