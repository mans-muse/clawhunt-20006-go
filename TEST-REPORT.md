# Test report — 20006
Verifier: tests/verifier.py, 113 checks, fixed denominator (PLANNED list);
build/start/transport/parse failures and unrun checks count as FAIL.
Coverage: healthz/content-type; auth on every /v1/* path (incl. bad id,
unknown path, create, deactivate), wrong scheme, missing tenant;
request/tenant header echo + generated request-id; exact seed id sets per
tenant, unknown-tenant empty items ([] not null); exact user fields;
cursor walk page sizes 5/5/3 terminating in null, limit clamp/invalid
(0/negative/alpha/float), malformed/tampered/negative cursor; v1 shape
exact ids/total/page/page_size, defaults, past-end, clamp, invalid
page/page_size; idempotent create/replay/no-duplicate/diff-body 409,
per-tenant key scope, duplicate email incl. case-insensitive and seed;
validation empty name/bad email/@./missing/non-string/malformed/trailing
JSON; deactivate idempotent, excluded from v2+v1 lists, still gettable,
cross-tenant/missing 404, recreate email after deactivate, replay of
original key; concurrency: 10x same key -> one user, 10x duplicate
email -> one 201 + nine 409. Random suffix per run for created
email/key/request-id defeats canned-response stubs.
Added coverage (GPT-critical fix round): auth before method routing
(DELETE/PUT/PATCH/OPTIONS/HEAD on /v1/users, DELETE unknown /v1/*,
/v1 root, missing-tenant DELETE -> 401/400; authenticated wrong
method -> 405); signed-cursor tamper (flipped/appended/padded/empty/
hand-crafted u:13 -> 400); gRPC 18 checks via embedded real HTTP/2
client (list tenant isolation + default limit, get, cross-tenant 5,
no/wrong auth 16, missing tenant 3, unknown method 16/12,
x-request-id echoed/generated, x-tenant-id echoed, cursor tamper 3,
create/replay/conflict 6, deactivate+get inactive); persistence 7
checks via embedded fake-Postgres (SCRAM, transaction semantics,
fault injection): create+deactivate survive restart, replay after
restart same id, injected idempotency-insert failure -> 500, no
partial user after restart, same-key retry 201 exactly once.
Results (2026-12-29): solution PASS 113/113; workspace FAIL 20/113;
empty FAIL 1/113; mutants (all FAIL): gRPC disabled 95/113 (exactly
the 18 grpc_* checks fail), non-atomic two-query PG create 111/113
(atomicity+retry fail), 405-before-auth 108/113, unsigned-cursor
111/113 (crafted HTTP + gRPC cursor fail). Coldstart gRPC 18/18 PASS.
Black-box proof (tests/blackbox_proof.py, re-run 2026-12-29):
hardcode-evasion candidate FAIL 15/113; alt implementation (renamed
internals store->registry / tenantUsers->visibleUsers, cursor prefix
u: -> id-) PASS 113/113; reference persistence probe (create ->
restart -> get, vs tests/fakepg.py) PASS; skip-persistence candidate
(DATABASE_URL ignored) probe FAIL. BLACKBOX PROOF PASS.
Real PostgreSQL 16.2 (pgserver-bundled binaries, TCP+SCRAM-SHA-256,
fresh database, v1.1 code base): PG-backed verifier PASS 74/74,
gRPC 6/6, create -> restart -> get/replay PASS; caught/fixed an
idempotency-key NUL-byte bug (evidence.log).
Docker/compose still not executed here (no Docker). The 113-check
hardening's atomic PG writes are verified against the wire fake with
fault injection, not re-run on real PostgreSQL; stated plainly.
