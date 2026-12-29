#!/usr/bin/env python3
"""Black-box verifier for task 20006 (Go microservice refactor/migration).

Builds the candidate with `go build` (offline: GOPROXY=off), starts it on
free ports, and checks the full contract from instruction.md:
  * HTTP: auth on every /v1/* path AND method (401/400 before 404/405),
    tenant isolation, signed-cursor pagination (tamper/craft -> 400),
    v1 rollback, idempotency, validation, deactivate, concurrency;
  * gRPC (real HTTP/2 + protobuf, $GRPC_PORT): list/get/create/deactivate,
    auth/tenant metadata, x-request-id echo+generated, unknown-method
    auth, cursor tamper -- disabling the gRPC server FAILS these checks;
  * persistence ($DATABASE_URL, embedded fake-Postgres wire server with
    SCRAM + transaction semantics): create/deactivate survive restart,
    idempotent replay after restart, and atomicity under fault
    injection (idempotency-insert failure -> 500, no partial user after
    restart, same-key retry then succeeds exactly once).
No source inspection: any implementation satisfying the contract passes.
The gRPC client source and fake-PG server are embedded below so this
file is self-contained (Go toolchain is already required to build the
candidate). Fail-closed: the denominator is fixed (PLANNED);
build/start/transport/parse failures and unrun checks all count as
FAIL, never shrink the total.
Usage: verifier.py [candidate_dir]   (default: ../solution)
Exit 0 = all checks pass, 1 = any failure.
"""
import base64, concurrent.futures, hashlib, hmac, json, os, re, secrets, socket, struct, subprocess, sys, threading
import tempfile, time, urllib.request, urllib.error
from pathlib import Path

TOKEN = "svc-token-2026"  # synthetic fixture from instruction.md
PLANNED = [
 "candidate_dir_exists","go_build","healthz_200","healthz_status_ok",
 "content_type_json","no_token_401","wrong_token_401","wrong_scheme_401",
 "missing_tenant_400","auth_on_get_401","auth_on_create_401",
 "auth_on_deactivate_401","auth_before_bad_id_401","auth_unknown_v1_401",
 "auth_delete_users_401","auth_put_users_401","auth_patch_user_401",
 "auth_options_users_401","auth_head_users_401","auth_delete_unknown_v1_401",
 "auth_v1_root_401","missing_tenant_delete_users_400",
 "method_not_allowed_with_auth_405",
 "missing_tenant_on_create_400","request_id_echoed","request_id_generated",
 "tenant_header_echoed","tenant_header_echoed_globex",
 "list_default_limit_10_exact_ids","list_only_own_tenant_exact",
 "list_globex_exact","list_unknown_tenant_empty_items","get_own_exact_fields",
 "get_globex_own_200","cross_tenant_get_404","missing_user_404",
 "bad_id_404","zero_id_404","cursor_walk_complete_no_dup",
 "cursor_walk_sorted","limit_clamped_50_exact_all","invalid_limit_0_400",
 "invalid_limit_negative_400","invalid_limit_alpha_400",
 "invalid_limit_float_400","invalid_cursor_garbage_400",
 "invalid_cursor_tampered_400","invalid_cursor_negative_400",
 "invalid_cursor_flipped_400","invalid_cursor_crafted_400",
 "invalid_cursor_appended_400","invalid_cursor_empty_400",
 "invalid_cursor_padded_400",
 "v1_legacy_shape_exact","v1_tenant_filtered_globex","v1_defaults",
 "v1_page_past_end_empty","v1_page_size_clamped","v1_invalid_page_400",
 "v1_invalid_page_size_400","v1_unknown_tenant_empty_items",
 "create_without_idempotency_key_400","create_201_exact_fields",
 "idempotent_replay_same_user","replay_creates_nothing",
 "idempotency_key_reuse_diff_body_409","idempotency_same_key_other_tenant_201",
 "duplicate_email_409","duplicate_email_case_insensitive_409",
 "duplicate_seed_email_409","validation_empty_name_400",
 "validation_bad_email_400","validation_email_at_dot_400",
 "validation_missing_field_400","validation_non_string_field_400",
 "validation_malformed_json_400","validation_trailing_json_400",
 "deactivate_200_inactive","deactivate_idempotent",
 "inactive_excluded_from_list","inactive_excluded_from_v1_list",
 "inactive_still_gettable","cross_tenant_deactivate_404",
 "missing_deactivate_404","recreate_email_after_deactivate_201",
 "replay_original_key_after_deactivate_same_id",
 "concurrent_idempotent_create_single","concurrent_duplicate_email_single_success",
 "grpc_list_h2_status0",
 "grpc_list_tenant_isolated_exact",
 "grpc_list_default_limit_10",
 "grpc_get_user1",
 "grpc_cross_tenant_notfound5",
 "grpc_no_auth_16",
 "grpc_wrong_token_16",
 "grpc_missing_tenant_3",
 "grpc_unknown_method_no_auth_16",
 "grpc_unknown_method_auth_12",
 "grpc_request_id_echoed",
 "grpc_request_id_generated",
 "grpc_tenant_metadata_echoed",
 "grpc_cursor_tamper_3",
 "grpc_create",
 "grpc_create_replay_same",
 "grpc_create_conflict_6",
 "grpc_deactivate_and_get_inactive",
 "persistence_create_201",
 "persistence_deactivate_200",
 "persistence_survives_restart_inactive",
 "persistence_replay_after_restart_same_id",
 "persistence_failed_create_500",
 "persistence_atomic_no_partial_after_restart",
 "persistence_retry_same_key_201_single",
]
results = {}
def check(name, cond, detail=""):
    assert name in PLANNED and name not in results, f"verifier bug: {name}"
    results[name] = bool(cond)
    print(f"{'PASS' if cond else 'FAIL'} {name}" + (f" -- {detail}" if detail and not cond else ""))
def finish():
    for name in PLANNED:
        if name not in results:
            results[name] = False
            print(f"FAIL {name} -- not run (earlier failure)")
    passed = sum(results.values())
    print(f"RESULT {'PASS' if passed == len(PLANNED) else 'FAIL'} {passed}/{len(PLANNED)}")
    return 0 if passed == len(PLANNED) else 1

def free_port():
    s = socket.socket(); s.bind(("127.0.0.1", 0)); p = s.getsockname()[1]; s.close(); return p

class Client:
    def __init__(self, base): self.base = base
    def call(self, method, path, tenant="acme", token=TOKEN, body=None, headers=None, raw=None):
        h = {"Content-Type": "application/json"}
        if token is not None: h["Authorization"] = f"Bearer {token}"
        if tenant is not None: h["X-Tenant-Id"] = tenant
        if headers: h.update(headers)
        data = raw.encode() if raw is not None else (json.dumps(body).encode() if body is not None else None)
        req = urllib.request.Request(self.base + path, data=data, headers=h, method=method)
        try:
            with urllib.request.urlopen(req, timeout=5) as r:
                payload = json.loads(r.read() or b"{}")
                return r.status, {k.lower(): v for k, v in r.headers.items()}, payload if isinstance(payload, dict) else {"_nonobject": payload}
        except urllib.error.HTTPError as e:
            try: payload = json.loads(e.read() or b"{}")
            except Exception: payload = {}
            return e.code, {k.lower(): v for k, v in e.headers.items()}, payload if isinstance(payload, dict) else {}
        except Exception as e:  # transport/parse failure is a FAIL, not a crash
            return 0, {}, {"_error": str(e)}

def ids(body):
    items = body.get("items")
    return [u.get("id") for u in items] if isinstance(items, list) else None

def run(c):
    suffix = secrets.token_hex(4)
    email = f"nia-{suffix}@example.test"
    key = f"k-{suffix}"
    st, hd, body = c.call("GET", "/healthz", tenant=None, token=None)
    check("healthz_200", st == 200, f"got {st} {body}")
    check("healthz_status_ok", body.get("status") == "ok", str(body))
    check("content_type_json", "application/json" in hd.get("content-type", ""), str(hd.get("content-type")))

    # --- auth passthrough on every /v1/* path ---
    check("no_token_401", c.call("GET", "/v1/users", token=None)[0] == 401)
    check("wrong_token_401", c.call("GET", "/v1/users", token="wrong")[0] == 401)
    check("wrong_scheme_401", c.call("GET", "/v1/users", token=None,
          headers={"Authorization": f"Token {TOKEN}"})[0] == 401)
    check("missing_tenant_400", c.call("GET", "/v1/users", tenant=None)[0] == 400)
    check("auth_on_get_401", c.call("GET", "/v1/users/1", token=None)[0] == 401)
    check("auth_on_create_401", c.call("POST", "/v1/users", token=None,
          body={"name": "X", "email": "x@example.test"}, headers={"Idempotency-Key": "k-auth"})[0] == 401)
    check("auth_on_deactivate_401", c.call("POST", "/v1/users/1/deactivate", token=None)[0] == 401)
    check("auth_before_bad_id_401", c.call("GET", "/v1/users/abc", token=None)[0] == 401)
    check("auth_unknown_v1_401", c.call("GET", "/v1/nope", token=None)[0] == 401)
    # Auth before method routing: wrong-method calls without a token get
    # 401, never a 405 that bypasses auth.
    check("auth_delete_users_401", c.call("DELETE", "/v1/users", token=None)[0] == 401)
    check("auth_put_users_401", c.call("PUT", "/v1/users", token=None,
          body={"name": "X", "email": "x@example.test"})[0] == 401)
    check("auth_patch_user_401", c.call("PATCH", "/v1/users/1", token=None,
          body={"name": "X"})[0] == 401)
    check("auth_options_users_401", c.call("OPTIONS", "/v1/users", token=None)[0] == 401)
    check("auth_head_users_401", c.call("HEAD", "/v1/users", token=None)[0] == 401)
    check("auth_delete_unknown_v1_401", c.call("DELETE", "/v1/nope", token=None)[0] == 401)
    check("auth_v1_root_401", c.call("GET", "/v1", token=None)[0] == 401
          and c.call("DELETE", "/v1", token=None)[0] == 401)
    check("missing_tenant_delete_users_400",
          c.call("DELETE", "/v1/users", tenant=None)[0] == 400)
    check("method_not_allowed_with_auth_405",
          c.call("DELETE", "/v1/users")[0] == 405
          and c.call("PUT", "/v1/users/1", body={"name": "X"})[0] == 405
          and c.call("GET", "/v1/users/1/deactivate")[0] == 405
          and c.call("POST", "/v1/users/1")[0] == 405)
    check("missing_tenant_on_create_400", c.call("POST", "/v1/users", tenant=None,
          body={"name": "X", "email": "x@example.test"}, headers={"Idempotency-Key": "k-auth2"})[0] == 400)
    rid = f"req-{suffix}"
    st, hd, body = c.call("GET", "/v1/users?limit=5", headers={"X-Request-Id": rid})
    check("request_id_echoed", hd.get("x-request-id") == rid, str(hd.get("x-request-id")))
    st, hd, _ = c.call("GET", "/v1/users?limit=1")
    check("request_id_generated", bool(hd.get("x-request-id")), str(hd.get("x-request-id")))
    check("tenant_header_echoed", hd.get("x-tenant-id") == "acme", str(hd.get("x-tenant-id")))
    st, hd, _ = c.call("GET", "/v1/users?limit=1", tenant="globex")
    check("tenant_header_echoed_globex", hd.get("x-tenant-id") == "globex", str(hd.get("x-tenant-id")))

    # --- seed lists / tenant isolation (exact ids, not just tenant labels) ---
    acme_ids, globex_ids = list(range(1, 26, 2)), list(range(2, 26, 2))
    st, _, body = c.call("GET", "/v1/users")
    check("list_default_limit_10_exact_ids", st == 200 and ids(body) == acme_ids[:10]
          and isinstance(body.get("next_cursor"), str), str(body)[:200])
    st, _, body = c.call("GET", "/v1/users?limit=50")
    first = (body.get("items") or [{}])[0]
    check("list_only_own_tenant_exact", st == 200 and ids(body) == acme_ids
          and body.get("next_cursor") is None
          and first == {"id": 1, "name": "User01", "email": "user01@example.test",
                        "tenant": "acme", "status": "active"}, str(body)[:200])
    st, _, body = c.call("GET", "/v1/users?limit=50", tenant="globex")
    check("list_globex_exact", st == 200 and ids(body) == globex_ids
          and body.get("next_cursor") is None, str(body)[:200])
    st, _, body = c.call("GET", "/v1/users?limit=50", tenant="unknown-tenant")
    check("list_unknown_tenant_empty_items", st == 200 and body.get("items") == []
          and body.get("next_cursor") is None, str(body))
    st, _, body = c.call("GET", "/v1/users/1")
    check("get_own_exact_fields", st == 200 and body == {"id": 1, "name": "User01",
          "email": "user01@example.test", "tenant": "acme", "status": "active"}, str(body))
    st, _, body = c.call("GET", "/v1/users/2", tenant="globex")
    check("get_globex_own_200", st == 200 and body.get("id") == 2 and body.get("tenant") == "globex", str(body))
    check("cross_tenant_get_404", c.call("GET", "/v1/users/2")[0] == 404)
    check("missing_user_404", c.call("GET", "/v1/users/9999")[0] == 404)
    check("bad_id_404", c.call("GET", "/v1/users/abc")[0] == 404)
    check("zero_id_404", c.call("GET", "/v1/users/0")[0] == 404)

    # --- cursor pagination ---
    seen, cursor, sizes, terminated = [], None, [], False
    for _ in range(10):
        q = "/v1/users?limit=5" + (f"&cursor={cursor}" if cursor else "")
        st, _, body = c.call("GET", q)
        if st != 200 or not isinstance(body.get("items"), list): break
        seen += ids(body); sizes.append(len(body["items"]))
        cursor = body.get("next_cursor")
        if cursor is None: terminated = True; break
        if not isinstance(cursor, str) or not cursor: break
    check("cursor_walk_complete_no_dup", terminated and seen == acme_ids and sizes == [5, 5, 3],
          f"seen={seen} sizes={sizes} terminated={terminated}")
    check("cursor_walk_sorted", seen == sorted(seen) and len(seen) == len(set(seen)), str(seen))
    st, _, body = c.call("GET", "/v1/users?limit=100")
    check("limit_clamped_50_exact_all", st == 200 and ids(body) == acme_ids
          and body.get("next_cursor") is None, f"st={st} {body}"[:200])
    for name, q in [("invalid_limit_0_400", "limit=0"), ("invalid_limit_negative_400", "limit=-1"),
                    ("invalid_limit_alpha_400", "limit=abc"), ("invalid_limit_float_400", "limit=1.5")]:
        check(name, c.call("GET", f"/v1/users?{q}")[0] == 400)
    b64 = lambda s: base64.urlsafe_b64encode(s.encode()).decode().rstrip("=")
    check("invalid_cursor_garbage_400", c.call("GET", "/v1/users?cursor=!!!not-a-cursor!!!")[0] == 400)
    check("invalid_cursor_tampered_400", c.call("GET", f"/v1/users?cursor={b64('hello')}")[0] == 400)
    check("invalid_cursor_negative_400", c.call("GET", f"/v1/users?cursor={b64('u:-5')}")[0] == 400)
    # Tamper-evidence: only server-issued cursors verify. Flipping one
    # character, appending, padding, empty, or hand-crafting a plausible
    # unsigned cursor ("u:13") must all be 400, not a silent page jump.
    st, _, body = c.call("GET", "/v1/users?limit=5")
    valid_cursor = body.get("next_cursor") or ""
    flipped = ""
    if len(valid_cursor) > 4:
        i = len(valid_cursor) // 2
        flipped = valid_cursor[:i] + ("A" if valid_cursor[i] != "A" else "B") + valid_cursor[i+1:]
    check("invalid_cursor_flipped_400", bool(flipped) and flipped != valid_cursor
          and c.call("GET", f"/v1/users?limit=5&cursor={flipped}")[0] == 400)
    check("invalid_cursor_crafted_400",
          c.call("GET", f"/v1/users?limit=5&cursor={b64('u:13')}")[0] == 400
          and c.call("GET", f"/v1/users?limit=5&cursor={b64('u:1')}")[0] == 400)
    check("invalid_cursor_appended_400", bool(valid_cursor)
          and c.call("GET", f"/v1/users?limit=5&cursor={valid_cursor}A")[0] == 400)
    check("invalid_cursor_empty_400", c.call("GET", "/v1/users?limit=5&cursor=")[0] == 400)
    check("invalid_cursor_padded_400", bool(valid_cursor)
          and c.call("GET", f"/v1/users?limit=5&cursor={valid_cursor}=")[0] == 400)

    # --- gray rollback v1 ---
    v1 = {"X-Api-Version": "v1"}
    st, _, body = c.call("GET", "/v1/users?page=2&page_size=5", headers=v1)
    check("v1_legacy_shape_exact", st == 200 and ids(body) == [11, 13, 15, 17, 19]
          and body.get("total") == 13 and body.get("page") == 2 and body.get("page_size") == 5,
          str(body)[:200])
    st, _, body = c.call("GET", "/v1/users?page=1&page_size=5", tenant="globex", headers=v1)
    check("v1_tenant_filtered_globex", st == 200 and ids(body) == globex_ids[:5]
          and body.get("total") == 12, str(body)[:200])
    st, _, body = c.call("GET", "/v1/users", headers=v1)
    check("v1_defaults", st == 200 and ids(body) == acme_ids[:10] and body.get("total") == 13
          and body.get("page") == 1 and body.get("page_size") == 10, str(body)[:200])
    st, _, body = c.call("GET", "/v1/users?page=99&page_size=5", headers=v1)
    check("v1_page_past_end_empty", st == 200 and body.get("items") == [] and body.get("total") == 13, str(body))
    st, _, body = c.call("GET", "/v1/users?page=1&page_size=100", headers=v1)
    check("v1_page_size_clamped", st == 200 and ids(body) == acme_ids and body.get("page_size") == 50,
          str(body)[:200])
    check("v1_invalid_page_400", c.call("GET", "/v1/users?page=0", headers=v1)[0] == 400
          and c.call("GET", "/v1/users?page=abc", headers=v1)[0] == 400)
    check("v1_invalid_page_size_400", c.call("GET", "/v1/users?page_size=-1", headers=v1)[0] == 400)
    st, _, body = c.call("GET", "/v1/users", tenant="unknown-tenant", headers=v1)
    check("v1_unknown_tenant_empty_items", st == 200 and body.get("items") == []
          and body.get("total") == 0, str(body))

    # --- create + idempotency + validation ---
    payload = {"name": f"Nia {suffix}", "email": email}
    check("create_without_idempotency_key_400", c.call("POST", "/v1/users", body=payload)[0] == 400)
    st, _, created = c.call("POST", "/v1/users", body=payload, headers={"Idempotency-Key": key})
    uid = created.get("id")
    check("create_201_exact_fields", st == 201 and isinstance(uid, int) and uid > 25
          and created.get("name") == payload["name"] and created.get("email") == email
          and created.get("tenant") == "acme" and created.get("status") == "active", str(created))
    st2, _, replay = c.call("POST", "/v1/users", body=payload, headers={"Idempotency-Key": key})
    check("idempotent_replay_same_user", st2 in (200, 201) and replay.get("id") == uid, f"{st2} {replay}")
    st, _, body = c.call("GET", "/v1/users?limit=50")
    check("replay_creates_nothing", st == 200 and len(body.get("items") or []) == 14
          and sum(1 for u in body["items"] if u.get("email") == email) == 1, str(ids(body)))
    check("idempotency_key_reuse_diff_body_409", c.call("POST", "/v1/users",
          body={"name": "Other", "email": f"other-{suffix}@example.test"},
          headers={"Idempotency-Key": key})[0] == 409)
    st, _, other = c.call("POST", "/v1/users", tenant="globex", body=payload,
                          headers={"Idempotency-Key": key})
    check("idempotency_same_key_other_tenant_201", st == 201 and other.get("tenant") == "globex"
          and other.get("id") not in (None, uid), f"{st} {other}")
    check("duplicate_email_409", c.call("POST", "/v1/users",
          body={"name": "Dup", "email": email}, headers={"Idempotency-Key": key + "-2"})[0] == 409)
    check("duplicate_email_case_insensitive_409", c.call("POST", "/v1/users",
          body={"name": "Dup", "email": email.upper()}, headers={"Idempotency-Key": key + "-3"})[0] == 409)
    check("duplicate_seed_email_409", c.call("POST", "/v1/users",
          body={"name": "Dup", "email": "USER01@example.test"},
          headers={"Idempotency-Key": key + "-4"})[0] == 409)
    check("validation_empty_name_400", c.call("POST", "/v1/users",
          body={"name": " ", "email": f"x-{suffix}@example.test"},
          headers={"Idempotency-Key": key + "-5"})[0] == 400)
    check("validation_bad_email_400", c.call("POST", "/v1/users",
          body={"name": "X", "email": "not-an-email"}, headers={"Idempotency-Key": key + "-6"})[0] == 400)
    check("validation_email_at_dot_400", c.call("POST", "/v1/users",
          body={"name": "X", "email": "@."}, headers={"Idempotency-Key": key + "-7"})[0] == 400)
    check("validation_missing_field_400", c.call("POST", "/v1/users",
          body={"name": "X"}, headers={"Idempotency-Key": key + "-8"})[0] == 400)
    check("validation_non_string_field_400", c.call("POST", "/v1/users",
          body={"name": 123, "email": f"y-{suffix}@example.test"},
          headers={"Idempotency-Key": key + "-9"})[0] == 400)
    check("validation_malformed_json_400", c.call("POST", "/v1/users", raw="{not json",
          headers={"Idempotency-Key": key + "-10"})[0] == 400)
    check("validation_trailing_json_400", c.call("POST", "/v1/users",
          raw=json.dumps({"name": "X", "email": f"z-{suffix}@example.test"}) + "{}",
          headers={"Idempotency-Key": key + "-11"})[0] == 400)

    # --- deactivate ---
    st, _, body = c.call("POST", f"/v1/users/{uid}/deactivate")
    check("deactivate_200_inactive", st == 200 and body.get("id") == uid
          and body.get("status") == "inactive", str(body))
    st, _, body = c.call("POST", f"/v1/users/{uid}/deactivate")
    check("deactivate_idempotent", st == 200 and body.get("status") == "inactive", f"got {st}")
    st, _, body = c.call("GET", "/v1/users?limit=50")
    check("inactive_excluded_from_list", ids(body) == acme_ids, str(ids(body)))
    st, _, body = c.call("GET", "/v1/users?page=1&page_size=50", headers=v1)
    check("inactive_excluded_from_v1_list", uid not in (ids(body) or []) and body.get("total") == 13,
          str(body)[:200])
    st, _, body = c.call("GET", f"/v1/users/{uid}")
    check("inactive_still_gettable", st == 200 and body.get("status") == "inactive", str(body))
    check("cross_tenant_deactivate_404", c.call("POST", "/v1/users/2/deactivate")[0] == 404)
    check("missing_deactivate_404", c.call("POST", "/v1/users/9999/deactivate")[0] == 404)
    st, _, recreated = c.call("POST", "/v1/users", body=payload,
                              headers={"Idempotency-Key": key + "-recreate"})
    check("recreate_email_after_deactivate_201", st == 201 and recreated.get("id") not in (None, uid),
          f"{st} {recreated}")
    st, _, replay = c.call("POST", "/v1/users", body=payload, headers={"Idempotency-Key": key})
    check("replay_original_key_after_deactivate_same_id", st in (200, 201)
          and replay.get("id") == uid, f"{st} {replay}")

    # --- concurrency: retries / duplicate races create exactly one user ---
    cemail = f"race-{suffix}@example.test"
    with concurrent.futures.ThreadPoolExecutor(max_workers=10) as ex:
        outs = list(ex.map(lambda _: c.call("POST", "/v1/users",
            body={"name": "Race", "email": cemail}, headers={"Idempotency-Key": key + "-race"}), range(10)))
    race_ids = {o[2].get("id") for o in outs}
    st, _, body = c.call("GET", "/v1/users?limit=50")
    check("concurrent_idempotent_create_single",
          all(o[0] in (200, 201) for o in outs) and len(race_ids) == 1 and None not in race_ids
          and sum(1 for u in body.get("items") or [] if u.get("email") == cemail) == 1,
          str([(o[0], o[2].get("id")) for o in outs]))
    demail = f"duprace-{suffix}@example.test"
    with concurrent.futures.ThreadPoolExecutor(max_workers=10) as ex:
        outs = list(ex.map(lambda i: c.call("POST", "/v1/users",
            body={"name": "DupRace", "email": demail},
            headers={"Idempotency-Key": f"{key}-duprace-{i}"}), range(10)))
    check("concurrent_duplicate_email_single_success",
          sorted(o[0] for o in outs) == [201] + [409] * 9,
          str([o[0] for o in outs]))


GRPC_CHECKS = ['grpc_list_h2_status0', 'grpc_list_tenant_isolated_exact', 'grpc_list_default_limit_10', 'grpc_get_user1', 'grpc_cross_tenant_notfound5', 'grpc_no_auth_16', 'grpc_wrong_token_16', 'grpc_missing_tenant_3', 'grpc_unknown_method_no_auth_16', 'grpc_unknown_method_auth_12', 'grpc_request_id_echoed', 'grpc_request_id_generated', 'grpc_tenant_metadata_echoed', 'grpc_cursor_tamper_3', 'grpc_create', 'grpc_create_replay_same', 'grpc_create_conflict_6', 'grpc_deactivate_and_get_inactive']

# Embedded gRPC client (identical to tests/grpcclient/main.go): built
# with the same Go toolchain as the candidate, run against $GRPC_PORT.
# If the candidate does not serve gRPC, every grpc_* check FAILs.
GRPC_CLIENT_GO = 'package main\n\n// Real gRPC client check (stdlib only): HTTP/2 over TLS (ALPN h2),\n// application/grpc, length-prefixed protobuf frames, metadata headers,\n// grpc-status trailers. Usage: grpcclient [addr] [suffix]\n// Prints one "PASS|FAIL <name> <detail>" line per check; exit 1 on any FAIL.\n// The verifier embeds this same client source so gRPC coverage does not\n// depend on files outside tests/verifier.py.\n\nimport (\n\t"bytes"\n\t"crypto/tls"\n\t"encoding/base64"\n\t"encoding/binary"\n\t"fmt"\n\t"io"\n\t"net/http"\n\t"os"\n\t"strings"\n\t"time"\n)\n\nfunc varint(b []byte, field int, v uint64) []byte {\n\tb = append(b, byte(field<<3))\n\tfor v >= 0x80 {\n\t\tb = append(b, byte(v)|0x80)\n\t\tv >>= 7\n\t}\n\treturn append(b, byte(v))\n}\nfunc str(b []byte, field int, s string) []byte {\n\tb = append(b, byte(field<<3|2))\n\tl := uint64(len(s))\n\tfor l >= 0x80 {\n\t\tb = append(b, byte(l)|0x80)\n\t\tl >>= 7\n\t}\n\tb = append(b, byte(l))\n\treturn append(b, s...)\n}\n\n// pbFields decodes top-level protobuf fields: varints as 8-byte LE, bytes raw.\nfunc pbFields(p []byte) map[int][][]byte {\n\tout := map[int][][]byte{}\n\tfor len(p) > 0 {\n\t\ttag, n := binary.Uvarint(p)\n\t\tif n <= 0 {\n\t\t\tbreak\n\t\t}\n\t\tp = p[n:]\n\t\tfield, wire := int(tag>>3), int(tag&7)\n\t\tswitch wire {\n\t\tcase 0:\n\t\t\tv, m := binary.Uvarint(p)\n\t\t\tif m <= 0 {\n\t\t\t\treturn out\n\t\t\t}\n\t\t\tvar buf [8]byte\n\t\t\tbinary.LittleEndian.PutUint64(buf[:], v)\n\t\t\tout[field] = append(out[field], buf[:])\n\t\t\tp = p[m:]\n\t\tcase 2:\n\t\t\tl, m := binary.Uvarint(p)\n\t\t\tif m <= 0 || uint64(len(p)-m) < l {\n\t\t\t\treturn out\n\t\t\t}\n\t\t\tout[field] = append(out[field], p[m:m+int(l)])\n\t\t\tp = p[m+int(l):]\n\t\tdefault:\n\t\t\treturn out\n\t\t}\n\t}\n\treturn out\n}\n\nvar addr = "127.0.0.1:50051"\nvar client = &http.Client{\n\tTimeout: 3 * time.Second,\n\tTransport: &http.Transport{\n\t\tForceAttemptHTTP2: true,\n\t\tTLSClientConfig: &tls.Config{\n\t\t\tInsecureSkipVerify: true, // self-signed dev cert\n\t\t\tNextProtos:         []string{"h2"},\n\t\t},\n\t},\n}\n\ntype result struct {\n\tproto   string\n\tstatus  string // grpc-status trailer, "" if absent\n\tbody    []byte\n\theader  http.Header\n\ttrailer http.Header\n\terr     string\n}\n\nfunc call(method string, msg []byte, meta map[string]string) result {\n\tframe := make([]byte, 5, 5+len(msg))\n\tbinary.BigEndian.PutUint32(frame[1:], uint32(len(msg)))\n\treq, _ := http.NewRequest("POST",\n\t\t"https://"+addr+"/usercenter.v2.UserService/"+method,\n\t\tbytes.NewReader(append(frame, msg...)))\n\treq.Header.Set("Content-Type", "application/grpc")\n\treq.Header.Set("Te", "trailers")\n\tfor k, v := range meta {\n\t\treq.Header.Set(k, v)\n\t}\n\tresp, err := client.Do(req)\n\tif err != nil {\n\t\treturn result{err: err.Error(), header: http.Header{}, trailer: http.Header{}}\n\t}\n\tdefer resp.Body.Close()\n\tbody, _ := io.ReadAll(resp.Body)\n\tif len(body) >= 5 {\n\t\tbody = body[5:]\n\t} else {\n\t\tbody = nil\n\t}\n\treturn result{proto: resp.Proto, status: resp.Trailer.Get("Grpc-Status"),\n\t\tbody: body, header: resp.Header, trailer: resp.Trailer}\n}\n\nfunc metaVal(r result, key string) string {\n\tif v := r.header.Get(key); v != "" {\n\t\treturn v\n\t}\n\treturn r.trailer.Get(key)\n}\n\nfunc main() {\n\tsuffix := "local"\n\tif len(os.Args) > 1 {\n\t\taddr = os.Args[1]\n\t}\n\tif len(os.Args) > 2 {\n\t\tsuffix = os.Args[2]\n\t}\n\tauth := map[string]string{"Authorization": "Bearer svc-token-2026", "X-Tenant-Id": "acme"}\n\tfails, total := 0, 0\n\tcheck := func(name string, cond bool, detail string) {\n\t\ttotal++\n\t\tif cond {\n\t\t\tfmt.Println("PASS", name, detail)\n\t\t} else {\n\t\t\tfmt.Println("FAIL", name, detail)\n\t\t\tfails++\n\t\t}\n\t}\n\tdetail := func(r result) string {\n\t\tif r.err != "" {\n\t\t\treturn "err=" + r.err\n\t\t}\n\t\treturn r.proto + " grpc-status=" + r.status\n\t}\n\n\t// ListUsers limit=3, tenant via metadata.\n\tlistMsg := varint(nil, 2, 3)\n\tr := call("ListUsers", listMsg, auth)\n\tcheck("grpc_list_h2_status0", strings.Contains(r.proto, "HTTP/2") && r.status == "0", detail(r))\n\tcheck("grpc_list_tenant_isolated_exact", r.status == "0" &&\n\t\tbytes.Contains(r.body, []byte("user01@example.test")) &&\n\t\tbytes.Contains(r.body, []byte("user03@example.test")) &&\n\t\tbytes.Contains(r.body, []byte("user05@example.test")) &&\n\t\t!bytes.Contains(r.body, []byte("user02@example.test")) &&\n\t\t!bytes.Contains(r.body, []byte("globex")),\n\t\tfmt.Sprintf("bytes=%d", len(r.body)))\n\t// No limit field (proto3 default 0) = server default 10: acme ids\n\t// 1..19 odd present, 21 absent.\n\tr = call("ListUsers", nil, auth)\n\tcheck("grpc_list_default_limit_10", r.status == "0" &&\n\t\tbytes.Contains(r.body, []byte("user19@example.test")) &&\n\t\t!bytes.Contains(r.body, []byte("user21@example.test")), detail(r))\n\t// GetUser id=1 (tenant field 2 + metadata).\n\tr = call("GetUser", varint(str(nil, 2, "acme"), 1, 1), auth)\n\tcheck("grpc_get_user1", r.status == "0" && bytes.Contains(r.body, []byte("User01")), detail(r))\n\t// Cross-tenant GetUser id=2 -> NOT_FOUND (5).\n\tr = call("GetUser", varint(nil, 1, 2), auth)\n\tcheck("grpc_cross_tenant_notfound5", r.status == "5", detail(r))\n\t// Auth: missing / wrong token -> UNAUTHENTICATED (16).\n\tr = call("ListUsers", listMsg, map[string]string{"X-Tenant-Id": "acme"})\n\tcheck("grpc_no_auth_16", r.status == "16", detail(r))\n\tr = call("ListUsers", listMsg, map[string]string{\n\t\t"Authorization": "Bearer wrong-token", "X-Tenant-Id": "acme"})\n\tcheck("grpc_wrong_token_16", r.status == "16", detail(r))\n\t// Missing tenant everywhere -> INVALID_ARGUMENT (3).\n\tr = call("ListUsers", listMsg, map[string]string{"Authorization": "Bearer svc-token-2026"})\n\tcheck("grpc_missing_tenant_3", r.status == "3", detail(r))\n\t// Unknown method: auth first (16 without token), then 12 with token.\n\tr = call("NoSuchMethod", nil, map[string]string{"X-Tenant-Id": "acme"})\n\tcheck("grpc_unknown_method_no_auth_16", r.status == "16", detail(r))\n\tr = call("NoSuchMethod", nil, auth)\n\tcheck("grpc_unknown_method_auth_12", r.status == "12", detail(r))\n\t// Metadata propagation: x-request-id echoed, generated when absent,\n\t// x-tenant-id echoed (initial or trailing metadata).\n\trid := "grpc-req-" + suffix\n\twithRID := map[string]string{"Authorization": "Bearer svc-token-2026",\n\t\t"X-Tenant-Id": "acme", "X-Request-Id": rid}\n\tr = call("ListUsers", listMsg, withRID)\n\tcheck("grpc_request_id_echoed", r.status == "0" && metaVal(r, "X-Request-Id") == rid,\n\t\t"got="+metaVal(r, "X-Request-Id"))\n\tr = call("ListUsers", listMsg, auth)\n\tcheck("grpc_request_id_generated", r.status == "0" && metaVal(r, "X-Request-Id") != "",\n\t\t"got="+metaVal(r, "X-Request-Id"))\n\tcheck("grpc_tenant_metadata_echoed", metaVal(r, "X-Tenant-Id") == "acme",\n\t\t"got="+metaVal(r, "X-Tenant-Id"))\n\t// Cursor tamper: flipped server cursor and hand-crafted unsigned\n\t// cursor both -> INVALID_ARGUMENT (3).\n\tr = call("ListUsers", varint(nil, 2, 5), auth)\n\tnextCursor := ""\n\tif f := pbFields(r.body)[2]; len(f) > 0 {\n\t\tnextCursor = string(f[0])\n\t}\n\tflipped := ""\n\tif len(nextCursor) > 4 {\n\t\tb := []byte(nextCursor)\n\t\tif b[len(b)/2] == \'A\' {\n\t\t\tb[len(b)/2] = \'B\'\n\t\t} else {\n\t\t\tb[len(b)/2] = \'A\'\n\t\t}\n\t\tflipped = string(b)\n\t}\n\tcrafted := base64.RawURLEncoding.EncodeToString([]byte("u:5"))\n\tr1 := call("ListUsers", str(varint(nil, 2, 5), 1, flipped), auth)\n\tr2 := call("ListUsers", str(varint(nil, 2, 5), 1, crafted), auth)\n\tcheck("grpc_cursor_tamper_3", nextCursor != "" && flipped != nextCursor &&\n\t\tr1.status == "3" && r2.status == "3",\n\t\tfmt.Sprintf("cursor=%q flipped_status=%s crafted_status=%s", nextCursor, r1.status, r2.status))\n\t// CreateUser + idempotent replay + conflict.\n\temail := "grpc-" + suffix + "@example.test"\n\tcreate := str(str(str(nil, 1, "Grpc Nia"), 2, email), 4, "grpc-k-"+suffix)\n\tr = call("CreateUser", create, auth)\n\tcheck("grpc_create", r.status == "0" && bytes.Contains(r.body, []byte(email)), detail(r))\n\tcreatedBody := r.body\n\tr = call("CreateUser", create, auth)\n\tcheck("grpc_create_replay_same", r.status == "0" && bytes.Equal(r.body, createdBody), detail(r))\n\tconflict := str(str(str(nil, 1, "Other"), 2, "grpc-other-"+suffix+"@example.test"), 4, "grpc-k-"+suffix)\n\tr = call("CreateUser", conflict, auth)\n\tcheck("grpc_create_conflict_6", r.status == "6", detail(r))\n\t// Deactivate the created user; still gettable as inactive.\n\tvar uid uint64\n\tif f := pbFields(createdBody)[1]; len(f) > 0 && len(f[0]) == 8 {\n\t\tuid = binary.LittleEndian.Uint64(f[0])\n\t}\n\tr = call("DeactivateUser", varint(nil, 1, uid), auth)\n\tdeactOK := r.status == "0" && bytes.Contains(r.body, []byte("inactive"))\n\tr = call("GetUser", varint(nil, 1, uid), auth)\n\tcheck("grpc_deactivate_and_get_inactive", uid > 25 && deactOK &&\n\t\tr.status == "0" && bytes.Contains(r.body, []byte("inactive")),\n\t\tfmt.Sprintf("uid=%d %s", uid, detail(r)))\n\n\tif fails > 0 {\n\t\tfmt.Printf("GRPC RESULT FAIL %d/%d\\n", total-fails, total)\n\t\tos.Exit(1)\n\t}\n\tfmt.Printf("GRPC RESULT PASS %d/%d\\n", total, total)\n}\n'

# --- Embedded fake PostgreSQL (wire protocol + SCRAM + transactions) ---
# Offline test double for persistence checks ONLY: pattern-matches the
# SQL shapes a stdlib simple-query client issues, with real transaction
# semantics (multi-statement simple query = one implicit transaction;
# explicit BEGIN/COMMIT/ROLLBACK honoured). It is NOT Postgres 16; the
# compose stack runs real postgres:16 where Docker is available.
# fail_idem fault injection makes idempotency inserts fail so atomicity
# (no partial user) is checked black-box across a restart.
class FakePG:
    PASSWORD = "testpass"
    def __init__(self, port):
        self.users, self.idem = {}, {}
        self.lock = threading.Lock()
        self.fail_idem = False
        self.srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self.srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self.srv.bind(("127.0.0.1", port)); self.srv.listen(5)
        threading.Thread(target=self._accept, daemon=True).start()
    def _accept(self):
        while True:
            try: c, _ = self.srv.accept()
            except OSError: return
            threading.Thread(target=self._serve, args=(c,), daemon=True).start()
    @staticmethod
    def _msg(t, payload=b""):
        return t + struct.pack("!I", len(payload) + 4) + payload
    @staticmethod
    def _recv_exact(c, n):
        data = b""
        while len(data) < n:
            chunk = c.recv(n - len(data))
            if not chunk: raise EOFError
            data += chunk
        return data
    def _recv_msg(self, c):
        t = self._recv_exact(c, 1)
        (ln,) = struct.unpack("!I", self._recv_exact(c, 4))
        return t, self._recv_exact(c, ln - 4)
    @staticmethod
    def _parse_values(s):
        out, cur, i, inq = [], "", 0, False
        while i < len(s):
            ch = s[i]
            if inq:
                if ch == "'":
                    if i + 1 < len(s) and s[i + 1] == "'":
                        cur += "'"; i += 2; continue
                    inq = False
                else: cur += ch
            elif ch == "'": inq = True
            elif ch == ",": out.append(cur.strip()); cur = ""
            else: cur += ch
            i += 1
        out.append(cur.strip())
        return out
    @staticmethod
    def _split(sql):
        out, cur, i, inq = [], "", 0, False
        while i < len(sql):
            ch = sql[i]
            if inq:
                cur += ch
                if ch == "'":
                    if i + 1 < len(sql) and sql[i + 1] == "'":
                        cur += "'"; i += 2; continue
                    inq = False
            elif ch == "'": inq = True; cur += ch
            elif ch == ";": out.append(cur); cur = ""
            else: cur += ch
            i += 1
        out.append(cur)
        return [x.strip() for x in out if x.strip()]
    def _apply(self, sql, users_d, idem_d):
        sql_n = " ".join(sql.split())
        if sql_n.startswith("CREATE TABLE"):
            return [], "CREATE TABLE"
        if sql_n.startswith("SELECT id,name,email,tenant,status FROM users"):
            rows = [[str(u[0]), u[1], u[2], u[3], u[4]] for u in sorted(users_d.values())]
            return rows, f"SELECT {len(rows)}"
        if sql_n.startswith("SELECT key,fingerprint,user_id FROM idempotency"):
            rows = [[k, v[0], str(v[1])] for k, v in idem_d.items()]
            return rows, f"SELECT {len(rows)}"
        m = re.match(r"INSERT INTO users\(.*?\) VALUES\((.*)\) ON CONFLICT", sql_n)
        if m:
            v = self._parse_values(m.group(1))
            users_d[int(v[0])] = (int(v[0]), v[1], v[2], v[3], v[4])
            return [], "INSERT 0 1"
        m = re.match(r"INSERT INTO idempotency\(.*?\) VALUES\((.*)\) ON CONFLICT", sql_n)
        if m:
            if self.fail_idem:
                raise ValueError("injected failure: idempotency insert")
            v = self._parse_values(m.group(1))
            idem_d[v[0]] = (v[1], int(v[2]))
            return [], "INSERT 0 1"
        raise ValueError("unsupported: " + sql_n[:80])
    def _handle_query(self, sql, state):
        stmts = self._split(sql)
        with self.lock:
            if len(stmts) == 1 and stmts[0].upper() == "BEGIN":
                if state["tx"] is None:
                    state["tx"] = (dict(self.users), dict(self.idem)); state["aborted"] = False
                return [], "BEGIN", None
            if len(stmts) == 1 and stmts[0].upper() in ("COMMIT", "ROLLBACK"):
                verb = stmts[0].upper()
                if state["tx"] is not None and verb == "COMMIT" and not state["aborted"]:
                    self.users.clear(); self.users.update(state["tx"][0])
                    self.idem.clear(); self.idem.update(state["tx"][1])
                state["tx"] = None; state["aborted"] = False
                return [], verb, None
            if state["tx"] is not None:
                if state["aborted"]:
                    return None, None, "current transaction is aborted"
                rows, tag = [], "OK"
                try:
                    for st in stmts:
                        rows, tag = self._apply(st, state["tx"][0], state["tx"][1])
                except ValueError as e:
                    state["aborted"] = True
                    return None, None, str(e)
                return rows, tag, None
            staging_u, staging_i = dict(self.users), dict(self.idem)
            rows, tag = [], "OK"
            try:
                for st in stmts:
                    rows, tag = self._apply(st, staging_u, staging_i)
            except ValueError as e:
                return None, None, str(e)  # implicit-tx rollback
            self.users.clear(); self.users.update(staging_u)
            self.idem.clear(); self.idem.update(staging_i)
            return rows, tag, None
    def _serve(self, c):
        try:
            (ln,) = struct.unpack("!I", self._recv_exact(c, 4))
            self._recv_exact(c, ln - 4)  # StartupMessage
            c.sendall(self._msg(b"R", struct.pack("!I", 10) + b"SCRAM-SHA-256\0\0"))
            t, payload = self._recv_msg(c)
            mech, rest = payload.split(b"\0", 1)
            (flen,) = struct.unpack("!I", rest[:4])
            client_first_bare = rest[4:4 + flen].decode()[3:]
            client_nonce = dict(p.split("=", 1) for p in client_first_bare.split(","))["r"]
            salt = os.urandom(16)
            server_first = (f"r={client_nonce + base64.b64encode(os.urandom(12)).decode()},"
                            f"s={base64.b64encode(salt).decode()},i=4096")
            c.sendall(self._msg(b"R", struct.pack("!I", 11) + server_first.encode()))
            t, payload = self._recv_msg(c)
            without_proof, proof_b64 = payload.decode().rsplit(",p=", 1)
            auth_msg = f"{client_first_bare},{server_first},{without_proof}"
            salted = hashlib.pbkdf2_hmac("sha256", self.PASSWORD.encode(), salt, 4096)
            client_key = hmac.new(salted, b"Client Key", hashlib.sha256).digest()
            stored_key = hashlib.sha256(client_key).digest()
            client_sig = hmac.new(stored_key, auth_msg.encode(), hashlib.sha256).digest()
            expected = bytes(a ^ b for a, b in zip(client_key, client_sig))
            if base64.b64decode(proof_b64) != expected:
                raise ValueError("SCRAM proof mismatch")
            server_key = hmac.new(salted, b"Server Key", hashlib.sha256).digest()
            server_sig = base64.b64encode(
                hmac.new(server_key, auth_msg.encode(), hashlib.sha256).digest()).decode()
            c.sendall(self._msg(b"R", struct.pack("!I", 12) + f"v={server_sig}".encode()))
            c.sendall(self._msg(b"R", struct.pack("!I", 0)))
            c.sendall(self._msg(b"S", b"server_version\0" + b"16.0-fake\0"))
            c.sendall(self._msg(b"K", struct.pack("!II", 1234, 5678)))
            c.sendall(self._msg(b"Z", b"I"))
            state = {"tx": None, "aborted": False}
            while True:
                t, payload = self._recv_msg(c)
                if t == b"X": return
                if t != b"Q": continue
                sql = payload.rstrip(b"\0").decode()
                rows, tag, qerr = self._handle_query(sql, state)
                if qerr is not None:
                    c.sendall(self._msg(b"E", b"SERROR\0M" + qerr.encode() + b"\0\0"))
                else:
                    if rows:
                        rd = struct.pack("!H", len(rows[0]))
                        for i in range(len(rows[0])):
                            rd += f"c{i}".encode() + b"\0" + struct.pack("!Ihihih", 0, 0, 25, -1, -1, 0)
                        c.sendall(self._msg(b"T", rd))
                        for row in rows:
                            dr = struct.pack("!H", len(row))
                            for col in row:
                                b = col.encode()
                                dr += struct.pack("!I", len(b)) + b
                            c.sendall(self._msg(b"D", dr))
                    elif sql.strip().upper().startswith("SELECT"):
                        ncols = 5 if "FROM users" in sql else 3
                        rd = struct.pack("!H", ncols)
                        for i in range(ncols):
                            rd += f"c{i}".encode() + b"\0" + struct.pack("!Ihihih", 0, 0, 25, -1, -1, 0)
                        c.sendall(self._msg(b"T", rd))
                    c.sendall(self._msg(b"C", tag.encode() + b"\0"))
                c.sendall(self._msg(b"Z", b"I"))
        except Exception:
            pass
        finally:
            c.close()


def start_instance(binary, extra_env=None):
    """Start candidate on free HTTP+gRPC ports; wait for /healthz.
    Returns (proc, client, grpc_port, up)."""
    port, grpc_port = free_port(), free_port()
    env = {k: v for k, v in os.environ.items() if k != "DATABASE_URL"}
    env.update(PORT=str(port), GRPC_PORT=str(grpc_port))
    if extra_env: env.update(extra_env)
    proc = subprocess.Popen([binary], env=env,
                            stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True)
    c = Client(f"http://127.0.0.1:{port}")
    up = False
    for _ in range(100):
        if proc.poll() is not None: break
        if c.call("GET", "/healthz", tenant=None, token=None)[0] == 200:
            up = True; break
        time.sleep(0.1)
    return proc, c, grpc_port, up

def stop_instance(proc):
    proc.terminate()
    try: proc.wait(timeout=5)
    except Exception: proc.kill()

def run_grpc_checks(tmp, grpc_port, env):
    """Build embedded client and run it; record each grpc_* check."""
    parsed = {}
    detail = ""
    try:
        # Wait briefly for the gRPC listener (started async by candidate).
        for _ in range(30):
            try:
                with socket.create_connection(("127.0.0.1", grpc_port), timeout=0.5):
                    break
            except OSError:
                time.sleep(0.1)
        cdir = Path(tmp) / "grpcclient"
        cdir.mkdir(exist_ok=True)
        (cdir / "main.go").write_text(GRPC_CLIENT_GO)
        (cdir / "go.mod").write_text("module grpcclient\n\ngo 1.22\n")
        cbin = str(cdir / "grpcclient")
        build = subprocess.run(["go", "build", "-o", cbin, "."], cwd=cdir, env=env,
                               capture_output=True, text=True, timeout=120)
        if build.returncode != 0:
            detail = "grpc client build failed: " + (build.stderr or "")[-300:]
        else:
            out = subprocess.run([cbin, f"127.0.0.1:{grpc_port}", secrets.token_hex(4)],
                                 capture_output=True, text=True, timeout=90)
            for line in out.stdout.splitlines():
                parts = line.split(None, 2)
                if len(parts) >= 2 and parts[0] in ("PASS", "FAIL"):
                    parsed[parts[1]] = (parts[0] == "PASS", parts[2] if len(parts) > 2 else "")
            detail = (out.stdout + out.stderr)[-300:]
    except Exception as e:
        detail = f"grpc checks error: {e!r}"
    for name in GRPC_CHECKS:
        ok, det = parsed.get(name, (False, detail or "grpc client produced no result"))
        check(name, ok, det)

def run_persistence_checks(binary):
    """DATABASE_URL persistence + atomicity across restarts (FakePG)."""
    suffix = secrets.token_hex(4)
    pg_port = free_port()
    pg = FakePG(pg_port)
    dsn = f"postgres://svc:{FakePG.PASSWORD}@127.0.0.1:{pg_port}/usercenter"
    env = {"DATABASE_URL": dsn}
    p1 = {"name": f"Persist {suffix}", "email": f"persist-{suffix}@example.test"}
    p1_key = f"persist-k-{suffix}"
    p2 = {"name": f"Atomic {suffix}", "email": f"atomic-{suffix}@example.test"}
    p2_key = f"atomic-k-{suffix}"
    acme_ids = list(range(1, 26, 2))
    uid = None
    # Boot 1: create + deactivate.
    proc, c, _, up = start_instance(binary, env)
    try:
        if not up: raise RuntimeError("persistence boot1 did not start")
        st, _, created = c.call("POST", "/v1/users", body=p1, headers={"Idempotency-Key": p1_key})
        uid = created.get("id")
        check("persistence_create_201", st == 201 and isinstance(uid, int) and uid > 25,
              f"{st} {created}")
        st, _, body = c.call("POST", f"/v1/users/{uid}/deactivate")
        check("persistence_deactivate_200", st == 200 and body.get("status") == "inactive",
              f"{st} {body}")
    except Exception as e:
        print(f"persistence boot1 exception (remaining checks FAIL): {e!r}")
    finally:
        stop_instance(proc)
    # Boot 2: state survived; replay; then fault-injected create.
    proc, c, _, up = start_instance(binary, env)
    try:
        if not up: raise RuntimeError("persistence boot2 did not start")
        st, _, body = c.call("GET", f"/v1/users/{uid}")
        stl, _, lst = c.call("GET", "/v1/users?limit=50")
        check("persistence_survives_restart_inactive",
              st == 200 and body.get("id") == uid and body.get("email") == p1["email"]
              and body.get("status") == "inactive" and ids(lst) == acme_ids,
              f"get={st} {body} list={ids(lst)}")
        st, _, replay = c.call("POST", "/v1/users", body=p1, headers={"Idempotency-Key": p1_key})
        check("persistence_replay_after_restart_same_id",
              st in (200, 201) and replay.get("id") == uid, f"{st} {replay}")
        pg.fail_idem = True
        try:
            st, _, body = c.call("POST", "/v1/users", body=p2, headers={"Idempotency-Key": p2_key})
        finally:
            pg.fail_idem = False
        check("persistence_failed_create_500", st == 500, f"got {st} {body}")
    except Exception as e:
        print(f"persistence boot2 exception (remaining checks FAIL): {e!r}")
    finally:
        pg.fail_idem = False
        stop_instance(proc)
    # Boot 3: failed create left NO partial user; same-key retry works.
    proc, c, _, up = start_instance(binary, env)
    try:
        if not up: raise RuntimeError("persistence boot3 did not start")
        st, _, lst = c.call("GET", "/v1/users?limit=50")
        check("persistence_atomic_no_partial_after_restart",
              st == 200 and ids(lst) == acme_ids
              and all(u.get("email") != p2["email"] for u in lst.get("items") or []),
              f"list={ids(lst)}")
        st, _, created = c.call("POST", "/v1/users", body=p2, headers={"Idempotency-Key": p2_key})
        stl, _, lst = c.call("GET", "/v1/users?limit=50")
        check("persistence_retry_same_key_201_single",
              st == 201 and isinstance(created.get("id"), int)
              and sum(1 for u in lst.get("items") or [] if u.get("email") == p2["email"]) == 1
              and len(lst.get("items") or []) == 14,
              f"{st} {created} list={ids(lst)}")
    except Exception as e:
        print(f"persistence boot3 exception (remaining checks FAIL): {e!r}")
    finally:
        stop_instance(proc)

def main():
    cand = Path(sys.argv[1]).resolve() if len(sys.argv) > 1 else Path(__file__).resolve().parent.parent / "solution"
    check("candidate_dir_exists", cand.is_dir(), str(cand))
    if not cand.is_dir(): return finish()
    tmp = tempfile.mkdtemp(prefix="verify20006-")
    binary = os.path.join(tmp, "svc")
    env = dict(os.environ, GOPROXY="off", GOSUMDB="off", GOFLAGS="-mod=mod")
    try:
        build = subprocess.run(["go", "build", "-o", binary, "."], cwd=cand, env=env,
                               capture_output=True, text=True, timeout=120)
        ok, detail = build.returncode == 0, (build.stderr or build.stdout)[-500:]
    except Exception as e:  # missing toolchain / timeout: FAIL, fixed denominator
        ok, detail = False, str(e)
    check("go_build", ok, detail)
    if not ok: return finish()
    # Phase 1: HTTP contract + gRPC contract (in-memory, no DATABASE_URL).
    proc, c, grpc_port, up = start_instance(binary)
    try:
        if not up:
            check("healthz_200", False, "service did not start")
            return finish()
        try:
            run(c)
        except Exception as e:
            print(f"verifier caught exception (remaining checks FAIL): {e!r}")
        run_grpc_checks(tmp, grpc_port, env)
    finally:
        stop_instance(proc)
    # Phase 2: persistence + atomicity across restarts.
    run_persistence_checks(binary)
    return finish()

if __name__ == "__main__":
    sys.exit(main())
