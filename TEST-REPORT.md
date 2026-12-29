# Test report — 20006
Verifier: tests/verifier.py, 74 checks, fixed denominator (PLANNED list);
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
Results (2026-12-29): solution PASS 74/74; workspace FAIL 17/74;
empty FAIL 1/74; mutants tenant 60/74, idempotency 69/74, auth 56/74 (all FAIL).
