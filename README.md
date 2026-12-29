# 20006 - Go microservice refactor/migration (medium)

## One-click reproduction (5 commands)
```sh
./verify.sh solution    # reference: RESULT PASS 113/113
./verify.sh workspace   # defective initial workspace: RESULT FAIL 20/113
python3 tests/blackbox_proof.py   # hardcode/skip-persistence evasions FAIL, alt impl PASS 113/113
docker compose up -d && curl -s http://127.0.0.1:8080/healthz   # app+Postgres16 (needs Docker)
./coldstart.sh          # no-Docker equivalent: build+run+health+gRPC, COLDSTART PASS
```
Requires Go 1.22+ and Python 3. License/provenance: `LICENSE`, `PROVENANCE.md`.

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
| Source / authorization | `LICENSE`, `PROVENANCE.md`, `SOURCES.md` |
| Black-box proof | `tests/blackbox_proof.py` (evasion samples FAIL, alt impl PASS) |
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
`docker compose up` itself was NOT executed there (attempt recorded in
evidence.log); `coldstart.sh` replicates the Dockerfile build/run/health
steps. The PG wire client was tested against `tests/fakepg.py`
(SCRAM + restart reload + fault injection) AND real PostgreSQL 16.2
(TCP + SCRAM-SHA-256, fresh database): on the v1.1 code base the
PG-backed verifier passed 74/74, gRPC 6/6, and create -> restart ->
get/replay all PASS; that real-PG run caught and fixed an
idempotency-key NUL-byte bug. The later 113-check hardening (atomic
multi-statement PG create/seed, signed cursors, method-auth) is
verified against the wire fake with fault injection; it was not
re-run against real PostgreSQL. See evidence.log.

## Acceptance mapping
1. "任务说明、初始 workspace、参考解、verifier 齐全" - `instruction.md`,
   `workspace/`, `solution/`, `tests/verifier.py` all present (see Layout).
2. "环境能独立启动并稳定复现" - `go build` + `$PORT` with deterministic
   seed data; `Dockerfile` pins `golang:1.22-alpine`, compose adds
   `postgres:16-alpine` with health-gated startup. Cold start, gRPC and
   PG persistence verified locally, including real PostgreSQL 16.2
   PG-backed verifier 74/74 on the v1.1 base (evidence.log);
   compose itself not executed in the authoring environment (no Docker).
3. "verifier 独立覆盖功能与回归，含正确性检查" - verifier builds the
   candidate, starts it on free ports, and runs 113 black-box checks
   (fixed denominator, fail-closed): HTTP auth on every /v1/* path and
   method (401/400 before 404/405), tenant isolation, signed-cursor
   walk + tamper/craft rejection, limit validation, v1 rollback shape,
   idempotent create/replay/conflict, validation, deactivate,
   concurrency; real gRPC (18 checks: metadata/request-id propagation,
   unknown-method auth, cursor tamper - disabling gRPC FAILs);
   persistence across restarts + atomicity under fault injection
   (7 checks, embedded fake-Postgres wire server).
4. "不完整实现与规避测试不通过；不同正确实现均通过" - verifier checks
   only the wire contract (HTTP+gRPC+DATABASE_URL behaviour, no source
   inspection), so any correct implementation passes. Empty dir (1/113),
   initial workspace (20/113), gRPC-disabled mutant (95/113, all 18
   grpc_* FAIL), non-atomic-PG mutant (111/113), 405-auth-bypass mutant
   (108/113) and unsigned-cursor mutant (111/113) all FAIL; reference
   solution PASSes 113/113. `tests/blackbox_proof.py` additionally
   shows a hardcode-evasion candidate FAILs (15/113), a
   skip-persistence candidate FAILs the restart probe, and an
   alternative implementation (renamed internals, different cursor
   prefix) PASSes 113/113 (evidence.log).
5. "附来源与授权说明" - `LICENSE` (MIT + training/evaluation grant),
   `PROVENANCE.md`, `SOURCES.md`: original code, synthetic data,
   stdlib-only.
