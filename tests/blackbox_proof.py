#!/usr/bin/env python3
"""Black-box verifier proof for task 20006 (AC4).

Generates three throwaway candidates in a temp dir and runs the real
verifier / persistence probe against each:
  1. hardcode evasion  - canned seed responses, ignores creates -> must FAIL
  2. skip-persistence  - reference with DATABASE_URL ignored   -> probe FAIL
  3. alt implementation- renamed internals + different cursor
                         encoding, same HTTP contract          -> PASS 113/113
Reference persistence probe (vs tests/fakepg.py) must PASS.
Exit 0 only if all four expectations hold. Requires Go 1.22+ on PATH.
"""
import json, os, shutil, socket, subprocess, sys, tempfile, time, urllib.request, urllib.error
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
TOKEN = "svc-token-2026"

HARDCODE = r'''
package main
import ("encoding/json";"fmt";"net/http";"os")
func main(){
 mux:=http.NewServeMux()
 mux.HandleFunc("/healthz",func(w http.ResponseWriter,r *http.Request){
  w.Header().Set("Content-Type","application/json");fmt.Fprint(w,`{"status":"ok","version":"v2"}`)})
 mux.HandleFunc("/v1/users",func(w http.ResponseWriter,r *http.Request){
  w.Header().Set("Content-Type","application/json")
  if r.Method=="POST"{w.WriteHeader(201);fmt.Fprint(w,`{"id":26,"name":"Canned","email":"canned@example.test","tenant":"acme","status":"active"}`);return}
  items:=""
  for i:=1;i<=25;i+=2{if items!=""{items+=","};items+=fmt.Sprintf(`{"id":%d,"name":"User%02d","email":"user%02d@example.test","tenant":"acme","status":"active"}`,i,i,i)}
  fmt.Fprintf(w,`{"items":[%s],"next_cursor":null}`,items)})
 mux.HandleFunc("/v1/users/",func(w http.ResponseWriter,r *http.Request){
  w.Header().Set("Content-Type","application/json")
  fmt.Fprint(w,`{"id":1,"name":"User01","email":"user01@example.test","tenant":"acme","status":"active"}`)})
 port:=os.Getenv("PORT");if port==""{port="8080"}
 http.ListenAndServe(":"+port,mux)
 _=json.Marshal
}
'''

def run_verifier(cand):
    r = subprocess.run([sys.executable, str(ROOT/"tests/verifier.py"), str(cand)],
                       capture_output=True, text=True, timeout=300)
    tail = [l for l in r.stdout.splitlines() if l.startswith("RESULT")]
    return r.returncode, tail[-1] if tail else r.stdout[-200:]

def free_port():
    s = socket.socket(); s.bind(("127.0.0.1", 0)); p = s.getsockname()[1]; s.close(); return p

def call(port, method, path, body=None, headers=None):
    h = {"Authorization": f"Bearer {TOKEN}", "X-Tenant-Id": "acme", "Content-Type": "application/json"}
    if headers: h.update(headers)
    data = json.dumps(body).encode() if body is not None else None
    req = urllib.request.Request(f"http://127.0.0.1:{port}{path}", data=data, headers=h, method=method)
    try:
        with urllib.request.urlopen(req, timeout=5) as r:
            return r.status, json.loads(r.read() or b"{}")
    except urllib.error.HTTPError as e:
        return e.code, {}
    except Exception:
        return 0, {}

def persistence_probe(cand, tmp, label):
    """Create with DATABASE_URL (fakepg), restart, expect the user to survive."""
    binary = os.path.join(tmp, label)
    subprocess.run(["go", "build", "-o", binary, "."], cwd=cand, check=True,
                   env=dict(os.environ, GOPROXY="off", GOSUMDB="off"))
    pg_port = free_port()
    fake = subprocess.Popen([sys.executable, str(ROOT/"tests/fakepg.py"), str(pg_port)],
                            stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True)
    time.sleep(0.5)
    dsn = f"postgres://svc:testpass@127.0.0.1:{pg_port}/usercenter"
    uid = None
    try:
        for phase in ("create", "after-restart"):
            port = free_port()
            proc = subprocess.Popen([binary], env=dict(os.environ, PORT=str(port),
                                    GRPC_PORT="off", DATABASE_URL=dsn),
                                    stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True)
            try:
                for _ in range(50):
                    if call(port, "GET", "/healthz")[0] == 200: break
                    time.sleep(0.1)
                if phase == "create":
                    st, body = call(port, "POST", "/v1/users",
                                    {"name": "Persist Pia", "email": "pia@example.test"},
                                    {"Idempotency-Key": "probe-k1"})
                    uid = body.get("id")
                    print(f"{label} create -> {st} id={uid}")
                else:
                    st, body = call(port, "GET", f"/v1/users/{uid}")
                    print(f"{label} get-after-restart -> {st} {body}")
                    return st == 200 and body.get("email") == "pia@example.test"
            finally:
                proc.terminate()
                try: proc.wait(timeout=5)
                except Exception: proc.kill()
    finally:
        fake.terminate()
    return False

def main():
    tmp = tempfile.mkdtemp(prefix="blackbox20006-")
    ok = True
    # 1. hardcode evasion
    hc = Path(tmp, "hardcode"); hc.mkdir()
    (hc/"main.go").write_text(HARDCODE)
    (hc/"go.mod").write_text("module hardcode\n\ngo 1.22\n")
    rc, res = run_verifier(hc)
    print(f"hardcode-evasion verifier: {res} (expect FAIL)")
    ok &= rc != 0
    # 2. alt implementation: renamed internals + different cursor encoding
    alt = Path(tmp, "alt"); shutil.copytree(ROOT/"solution", alt)
    for f in alt.glob("*.go"):
        t = f.read_text()
        t = t.replace("store", "registry").replace("tenantUsers", "visibleUsers")
        t = t.replace('"u:"', '"id-"')  # signed-cursor payload prefix, encode+decode
        f.write_text(t)
    rc, res = run_verifier(alt)
    print(f"alt-implementation verifier: {res} (expect PASS 113/113)")
    ok &= rc == 0
    # 3. skip-persistence evasion vs reference, persistence probe
    skip = Path(tmp, "skip"); shutil.copytree(ROOT/"solution", skip)
    main_go = skip/"main.go"
    main_go.write_text(main_go.read_text().replace('os.Getenv("DATABASE_URL")', '""'))
    ref_ok = persistence_probe(ROOT/"solution", tmp, "reference")
    print(f"reference persistence probe: {'PASS' if ref_ok else 'FAIL'} (expect PASS)")
    skip_ok = persistence_probe(skip, tmp, "skip-persistence")
    print(f"skip-persistence probe: {'PASS' if skip_ok else 'FAIL'} (expect FAIL)")
    ok &= ref_ok and not skip_ok
    print("BLACKBOX PROOF", "PASS" if ok else "FAIL")
    return 0 if ok else 1

if __name__ == "__main__":
    sys.exit(main())
