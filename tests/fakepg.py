#!/usr/bin/env python3
"""Fake PostgreSQL wire-protocol server for offline testing ONLY.

Implements startup + SCRAM-SHA-256 server auth + simple-query protocol
against an in-memory dict, pattern-matching the exact SQL shapes the
solution issues. This validates the solution's wire client, SCRAM auth and
write-through/restart-reload logic. It is NOT a real Postgres 16; real
Postgres runs via docker-compose (postgres:16) where Docker is available.
Usage: fakepg.py <port>   (password: testpass)
"""
import base64, hashlib, hmac, os, re, socket, struct, sys, threading

PASSWORD = "testpass"
users, idem = {}, {}
lock = threading.Lock()

def msg(t, payload=b""):
    return t + struct.pack("!I", len(payload) + 4) + payload

def recv_exact(c, n):
    data = b""
    while len(data) < n:
        chunk = c.recv(n - len(data))
        if not chunk:
            raise EOFError
        data += chunk
    return data

def recv_msg(c):
    t = recv_exact(c, 1)
    (ln,) = struct.unpack("!I", recv_exact(c, 4))
    return t, recv_exact(c, ln - 4)

def parse_values(s):
    out, cur, i, inq = [], "", 0, False
    while i < len(s):
        ch = s[i]
        if inq:
            if ch == "'":
                if i + 1 < len(s) and s[i + 1] == "'":
                    cur += "'"; i += 2; continue
                inq = False
            else:
                cur += ch
        elif ch == "'":
            inq = True
        elif ch == ",":
            out.append(cur.strip()); cur = ""
        else:
            cur += ch
        i += 1
    out.append(cur.strip())
    return out

def handle_query(sql):
    sql_n = " ".join(sql.split())
    with lock:
        if sql_n.startswith("CREATE TABLE"):
            return [], "CREATE TABLE"
        if sql_n.startswith("SELECT id,name,email,tenant,status FROM users"):
            rows = [[str(u[0]), u[1], u[2], u[3], u[4]] for u in sorted(users.values())]
            return rows, f"SELECT {len(rows)}"
        if sql_n.startswith("SELECT key,fingerprint,user_id FROM idempotency"):
            rows = [[k, v[0], str(v[1])] for k, v in idem.items()]
            return rows, f"SELECT {len(rows)}"
        m = re.match(r"INSERT INTO users\(.*?\) VALUES\((.*)\) ON CONFLICT", sql_n)
        if m:
            v = parse_values(m.group(1))
            users[int(v[0])] = (int(v[0]), v[1], v[2], v[3], v[4])
            return [], "INSERT 0 1"
        m = re.match(r"INSERT INTO idempotency\(.*?\) VALUES\((.*)\) ON CONFLICT", sql_n)
        if m:
            v = parse_values(m.group(1))
            idem[v[0]] = (v[1], int(v[2]))
            return [], "INSERT 0 1"
    return None, "unsupported: " + sql_n[:80]

def row_desc(ncols):
    payload = struct.pack("!H", ncols)
    for i in range(ncols):
        payload += f"c{i}".encode() + b"\0" + struct.pack("!Ihihih", 0, 0, 25, -1, -1, 0)
    return msg(b"T", payload)

def data_row(row):
    payload = struct.pack("!H", len(row))
    for col in row:
        b = col.encode()
        payload += struct.pack("!I", len(b)) + b
    return msg(b"D", payload)

def serve(c):
    try:
        # StartupMessage
        (ln,) = struct.unpack("!I", recv_exact(c, 4))
        recv_exact(c, ln - 4)
        # AuthenticationSASL
        c.sendall(msg(b"R", struct.pack("!I", 10) + b"SCRAM-SHA-256\0\0"))
        t, payload = recv_msg(c)  # SASLInitialResponse
        mech, rest = payload.split(b"\0", 1)
        (flen,) = struct.unpack("!I", rest[:4])
        client_first = rest[4:4 + flen].decode()
        client_first_bare = client_first[3:]  # strip "n,,"
        client_nonce = dict(p.split("=", 1) for p in client_first_bare.split(","))["r"]
        salt = os.urandom(16)
        server_nonce = client_nonce + base64.b64encode(os.urandom(12)).decode()
        server_first = f"r={server_nonce},s={base64.b64encode(salt).decode()},i=4096"
        c.sendall(msg(b"R", struct.pack("!I", 11) + server_first.encode()))
        t, payload = recv_msg(c)  # client-final
        client_final = payload.decode()
        without_proof, proof_b64 = client_final.rsplit(",p=", 1)
        auth_msg = f"{client_first_bare},{server_first},{without_proof}"
        salted = hashlib.pbkdf2_hmac("sha256", PASSWORD.encode(), salt, 4096)
        client_key = hmac.new(salted, b"Client Key", hashlib.sha256).digest()
        stored_key = hashlib.sha256(client_key).digest()
        client_sig = hmac.new(stored_key, auth_msg.encode(), hashlib.sha256).digest()
        expected_proof = bytes(a ^ b for a, b in zip(client_key, client_sig))
        assert base64.b64decode(proof_b64) == expected_proof, "SCRAM proof mismatch"
        server_key = hmac.new(salted, b"Server Key", hashlib.sha256).digest()
        server_sig = base64.b64encode(
            hmac.new(server_key, auth_msg.encode(), hashlib.sha256).digest()).decode()
        c.sendall(msg(b"R", struct.pack("!I", 12) + f"v={server_sig}".encode()))
        c.sendall(msg(b"R", struct.pack("!I", 0)))          # AuthenticationOk
        c.sendall(msg(b"S", b"server_version\0" + b"16.0-fake\0"))
        c.sendall(msg(b"K", struct.pack("!II", 1234, 5678)))
        c.sendall(msg(b"Z", b"I"))
        print("fakepg: SCRAM auth ok", flush=True)
        while True:
            t, payload = recv_msg(c)
            if t == b"X":
                return
            if t != b"Q":
                continue
            sql = payload.rstrip(b"\0").decode()
            rows, tag = handle_query(sql)
            if rows is None:
                c.sendall(msg(b"E", b"SERROR\0M" + tag.encode() + b"\0\0"))
            else:
                if rows:
                    c.sendall(row_desc(len(rows[0])))
                    for r in rows:
                        c.sendall(data_row(r))
                elif sql.strip().upper().startswith("SELECT"):
                    ncols = 5 if "FROM users" in sql else 3
                    c.sendall(row_desc(ncols))
                c.sendall(msg(b"C", tag.encode() + b"\0"))
            c.sendall(msg(b"Z", b"I"))
    except Exception as e:
        print("fakepg: conn ended:", e, flush=True)
    finally:
        c.close()

def main():
    port = int(sys.argv[1])
    srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    srv.bind(("127.0.0.1", port)); srv.listen(5)
    print(f"fakepg listening {port}", flush=True)
    while True:
        c, _ = srv.accept()
        threading.Thread(target=serve, args=(c,), daemon=True).start()

if __name__ == "__main__":
    main()
