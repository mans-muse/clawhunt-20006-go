#!/usr/bin/env python3
"""Black-box verifier for task 20006 (Go microservice refactor/migration).

Builds the candidate with `go build` (offline: GOPROXY=off), starts it on a
free port, and checks the HTTP contract from instruction.md. No source
inspection: any implementation satisfying the contract passes.
Fail-closed: the denominator is fixed (PLANNED); build/start/transport/
parse failures and unrun checks all count as FAIL, never shrink the total.
Usage: verifier.py [candidate_dir]   (default: ../solution)
Exit 0 = all checks pass, 1 = any failure.
"""
import base64, concurrent.futures, json, os, secrets, socket, subprocess, sys
import tempfile, time, urllib.request, urllib.error
from pathlib import Path

TOKEN = "svc-token-2026"  # synthetic fixture from instruction.md
PLANNED = [
 "candidate_dir_exists","go_build","healthz_200","healthz_status_ok",
 "content_type_json","no_token_401","wrong_token_401","wrong_scheme_401",
 "missing_tenant_400","auth_on_get_401","auth_on_create_401",
 "auth_on_deactivate_401","auth_before_bad_id_401","auth_unknown_v1_401",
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
    port = free_port()
    proc = subprocess.Popen([binary], env=dict(os.environ, PORT=str(port)),
                            stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True)
    try:
        c = Client(f"http://127.0.0.1:{port}")
        up = False
        for _ in range(50):
            if proc.poll() is not None: break
            if c.call("GET", "/healthz", tenant=None, token=None)[0] == 200:
                up = True; break
            time.sleep(0.1)
        if not up:
            check("healthz_200", False, "service did not start")
            return finish()
        try:
            run(c)
        except Exception as e:
            print(f"verifier caught exception (remaining checks FAIL): {e!r}")
    finally:
        proc.terminate()
        try: proc.wait(timeout=5)
        except Exception: proc.kill()
    return finish()

if __name__ == "__main__":
    sys.exit(main())
