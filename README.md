# 20006 - Go microservice refactor/migration (medium)

User-center migration from a legacy REST service to a versioned service
contract (`proto/user.proto`, real gRPC over HTTP/2 on :50051): cursor
pagination replaces offset paging,
auth/tenant metadata is propagated on every call, create becomes idempotent,
and a `X-Api-Version: v1` header rolls back to the legacy response shape.

## Layout (five-file delivery)
| Piece | Path |
|---|---|
| Task instruction | `instruction.md` (+ `task.yaml`) |
| Initial workspace (defective) | `workspace/` (`main.go`, `go.mod`, `proto/user.proto`) |
| Reference solution | `solution/` (same layout, contract-complete) |
| Verifier (black-box) | `tests/verifier.py`, entry `verify.sh` |
| Evidence | `evidence.log` (real commands + raw output) |
| Acceptance | `ACCEPTANCE.md`, `ACCEPTANCE-EVIDENCE.md` (+`.en.md`), `DELIVERABLE-PATH-MAP.md`, `TEST-REPORT.md`, `MANIFEST.sha256` |
| Source / authorization | `SOURCES.md` |
| Container | `Dockerfile`, `docker-compose.yml` (app + Postgres 16) |
| gRPC check | `tests/grpcclient/` (stdlib HTTP/2 gRPC client) |
| PG wire test | `tests/fakepg.py` (offline fake PG server, SCRAM) |
| No-Docker cold start | `coldstart.sh` (replicates Dockerfile steps) |

## Run
```sh
docker compose up -d   # app :8080 HTTP, :50051 gRPC, Postgres 16 (db)
cd solution && PORT=8080 go run .        # HTTP+gRPC, in-memory (no DATABASE_URL)
curl -s http://127.0.0.1:8080/healthz
curl -s -H 'Authorization: Bearer svc-token-2026' -H 'X-Tenant-Id: acme' \
  'http://127.0.0.1:8080/v1/users?limit=5'
./verify.sh            # reference solution: expect RESULT PASS
./verify.sh workspace  # initial defective workspace: expect RESULT FAIL
```
Requires Go 1.22+ and Python 3 for the verifier. No network access needed
to build: the service uses only the Go standard library, including the
gRPC layer (HTTP/2 + protobuf wire framing, `solution/grpc.go`, self-signed
TLS cert, metadata `authorization`/`x-tenant-id`) and the Postgres client
(wire protocol + SCRAM-SHA-256, `solution/pg.go`). With `DATABASE_URL` set
(compose does this) state is write-through persisted to Postgres 16 and
reloaded on restart; without it the service is in-memory.
NOTE: Docker was unavailable in the authoring environment, so
`docker compose up` itself was NOT executed there; `coldstart.sh`
replicates the Dockerfile build/run/health steps and the PG wire client
was tested against `tests/fakepg.py` (SCRAM + restart reload). See
evidence.log for exactly what was and was not run.

## Acceptance mapping
1. "任务说明、初始 workspace、参考解、verifier 齐全" - `instruction.md`,
   `workspace/`, `solution/`, `tests/verifier.py` all present (see Layout).
2. "环境能独立启动并稳定复现" - `go build` + `$PORT` with deterministic
   seed data; `Dockerfile` pins `golang:1.22-alpine`, compose adds
   `postgres:16-alpine` with health-gated startup. Cold start, gRPC and
   PG-persistence logic verified locally without Docker (evidence.log);
   compose itself not executed in the authoring environment (no Docker).
3. "verifier 独立覆盖功能与回归，含正确性检查" - verifier builds the
   candidate, starts it on a free port, and runs 74 black-box HTTP checks (fixed denominator, fail-closed):
   auth/tenant isolation, cursor walk completeness, limit/cursor validation,
   v1 rollback shape, idempotent create/replay/conflict, validation,
   deactivate semantics.
4. "不完整实现与规避测试不通过；不同正确实现均通过" - verifier checks
   only the HTTP contract (no source inspection), so any correct
   implementation passes. Empty dir, initial workspace, and a mutant with
   tenant isolation removed all FAIL; reference solution PASSes (evidence.log).
5. "附来源与授权说明" - `SOURCES.md`: original code, synthetic data,
   stdlib-only, training/evaluation use authorized.
