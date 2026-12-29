# Task: User-center migration REST -> service contract (Go microservice, medium)

The user-center service is being migrated behind a versioned service contract
(`proto/user.proto`). The initial `workspace/` is the pre-migration REST
service. It compiles and starts, but the migration is incomplete. Fix the
service so the contract below holds. Keep it Go, standard library only
(no network fetches at build time), listening on `$PORT` (default 8080).
The reference also serves the `proto/user.proto` contract as real gRPC
(HTTP/2, `$GRPC_PORT` default 50051) and, when `DATABASE_URL` is set,
persists to Postgres 16 (docker-compose provides it); both are
stdlib-only implementations in the reference.

## Seed data (already in workspace, keep it)
Users 1..25, `userNN@example.test`; odd ids belong to tenant `acme`,
even ids to tenant `globex`; all `active` at boot.

## Contract
Auth metadata must be propagated on every `/v1/*` call:
- `Authorization: Bearer svc-token-2026` required; missing/wrong -> 401.
- `X-Tenant-Id` required; missing -> 400. Responses echo `X-Tenant-Id`.
- `X-Request-Id` echoed back when sent (generated when absent).

Endpoints:
- `GET /healthz` -> 200 `{"status":"ok", ...}` (no auth).
- `GET /v1/users` (v2, default): cursor pagination over the caller's tenant,
  active users only, id ascending. `limit` default 10, clamped to 50;
  `limit<1` or non-numeric -> 400. Response `{"items":[...],"next_cursor":<string|null>}`;
  follow `next_cursor` until null; walking must visit each user exactly once.
  Malformed `cursor` -> 400.
- `GET /v1/users` with header `X-Api-Version: v1` (gray rollback): legacy
  offset format `{"items":[...],"total":N,"page":P,"page_size":S}` using
  `page`/`page_size` query params, still tenant-filtered, active only.
- `GET /v1/users/{id}` -> 200 user; other tenant's user or missing id -> 404
  (do not leak existence across tenants).
- `POST /v1/users` body `{"name","email"}`; header `Idempotency-Key` required
  (missing -> 400). Creates in caller's tenant, 201. Replaying the same key
  with the same body returns the original user (200 or 201, same id) and
  creates nothing new. Same key with a different body -> 409. Duplicate active
  email within the tenant -> 409 (same email in another tenant is fine).
  Empty name or email without `@`/`.` -> 400.
- `POST /v1/users/{id}/deactivate` -> 200 with `status:"inactive"`;
  idempotent (repeat calls keep returning 200/inactive). Inactive users are
  excluded from lists but still returned by `GET /v1/users/{id}`.
  Other tenant's user -> 404.

User object: `{"id","name","email","tenant","status"}`.

## Known defects in the initial workspace
1. Pagination: cursor/limit ignored, legacy offset format served to everyone.
2. Auth passthrough missing: no token check, tenants mixed in lists,
   cross-tenant reads succeed.
3. Idempotency-Key ignored: retries create duplicate users.
4. No validation / duplicate-email guard on create.
5. Deactivated users still appear in lists; v1 rollback header ignored
   (the v1 shape is currently the only shape, unfiltered).

## Out of scope
Production data, real credentials. Persistence across restarts is via
Postgres when `DATABASE_URL` is set (in-memory otherwise). gRPC uses a
self-signed dev certificate. The token above is a synthetic test fixture.

## Clarified edge semantics
- Auth applies to every `/v1/*` path, including unknown paths and
  non-numeric ids (401/400 before 404). A generated `X-Request-Id` is
  non-empty when the caller sends none.
- Cursor is opaque: any malformed/tampered value (including one decoding
  to a non-positive id) -> 400. Empty result sets return `"items":[]`,
  never null, in both v2 and v1 shapes.
- v1 `page`/`page_size` default to 1/10, `page_size` clamps to 50;
  non-numeric or `<1` values -> 400. A page past the end returns empty
  items with the true `total`.
- Create body must be exactly one JSON object; malformed/trailing data,
  missing fields, or non-string fields -> 400. Email needs one `@` with
  non-empty local part and a dotted domain. Duplicate-email comparison is
  case-insensitive and only against active users (re-creating an email
  after deactivation is allowed).
- `Idempotency-Key` is scoped per tenant: the same key in another tenant
  is an independent create, not a replay or conflict.
- Auth is checked before method routing on every `/v1/*` path (including
  `/v1` itself): a wrong-method call (DELETE/PUT/PATCH/OPTIONS/HEAD/...)
  without a token -> 401, without tenant -> 400, never a 405 that
  bypasses auth. An authenticated wrong-method call -> 405.
- Cursors are opaque and tamper-evident (server-signed): only a
  server-issued `next_cursor` is accepted. A flipped, truncated,
  appended, padded, empty (`cursor=`), or hand-crafted cursor (e.g.
  base64 of `u:13`) -> 400. Present-but-empty `limit=`/`page=`/
  `page_size=` are likewise 400, not defaults.
- gRPC (`$GRPC_PORT`, default 50051) is part of the contract, not
  optional: metadata `authorization` / `x-tenant-id` / `x-request-id`
  is propagated on every RPC; `x-request-id` is echoed when sent and
  generated when absent (initial or trailing metadata, success and
  error alike); unknown method without auth -> UNAUTHENTICATED (16),
  with auth -> UNIMPLEMENTED (12); `ListUsers` limit 0 = default 10;
  tampered/crafted cursor -> INVALID_ARGUMENT (3).
- Persistence (`DATABASE_URL` set): create persists the user and its
  idempotency record atomically (one transaction). If persistence
  fails -> 500 and nothing is stored: after a restart there is no
  partial user, and retrying the same key/body then succeeds exactly
  once. Created/deactivated state and idempotent replay survive
  restarts.
