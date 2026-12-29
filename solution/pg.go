package main

// Postgres persistence (Postgres 16 in docker-compose) using only the Go
// standard library: a minimal PostgreSQL wire-protocol client (simple query
// protocol; cleartext / MD5 / SCRAM-SHA-256 auth). No pgx/lib/pq modules are
// fetched, so the build stays offline. Enabled when DATABASE_URL is set;
// without it the service runs in-memory exactly as the verifier expects.
// Model: write-through persistence - state is loaded from Postgres at boot
// (seeded on first boot) and every mutation is upserted before responding,
// so data survives restarts. Queries/logic remain the shared handler code.

import (
	"bufio"
	"crypto/hmac"
	"crypto/md5"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"fmt"
	"io"
	"net"
	"net/url"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"
)

type pgStore struct {
	mu   sync.Mutex
	conn net.Conn
	r    *bufio.Reader
}

func pgEscape(s string) string { return strings.ReplaceAll(s, "'", "''") }

func (p *pgStore) send(typ byte, payload []byte) error {
	var hdr [5]byte
	hdr[0] = typ
	binary.BigEndian.PutUint32(hdr[1:], uint32(len(payload)+4))
	if _, err := p.conn.Write(hdr[:]); err != nil {
		return err
	}
	_, err := p.conn.Write(payload)
	return err
}

func (p *pgStore) recv() (byte, []byte, error) {
	var hdr [5]byte
	if _, err := io.ReadFull(p.r, hdr[:]); err != nil {
		return 0, nil, err
	}
	n := binary.BigEndian.Uint32(hdr[1:]) - 4
	if n > 1<<26 {
		return 0, nil, fmt.Errorf("pg: oversized message")
	}
	payload := make([]byte, n)
	_, err := io.ReadFull(p.r, payload)
	return hdr[0], payload, err
}

func pgConnect(dsn string) (*pgStore, error) {
	u, err := url.Parse(dsn)
	if err != nil {
		return nil, err
	}
	host := u.Hostname()
	port := u.Port()
	if port == "" {
		port = "5432"
	}
	user := u.User.Username()
	pass, _ := u.User.Password()
	db := strings.TrimPrefix(u.Path, "/")
	if db == "" {
		db = user
	}
	conn, err := net.DialTimeout("tcp", net.JoinHostPort(host, port), 5*time.Second)
	if err != nil {
		return nil, err
	}
	p := &pgStore{conn: conn, r: bufio.NewReader(conn)}
	// StartupMessage
	var body []byte
	var tmp [4]byte
	binary.BigEndian.PutUint32(tmp[:], 196608) // protocol 3.0
	body = append(body, tmp[:]...)
	for _, kv := range [][2]string{{"user", user}, {"database", db}} {
		body = append(body, kv[0]...)
		body = append(body, 0)
		body = append(body, kv[1]...)
		body = append(body, 0)
	}
	body = append(body, 0)
	var hdr [4]byte
	binary.BigEndian.PutUint32(hdr[:], uint32(len(body)+4))
	if _, err := conn.Write(append(hdr[:], body...)); err != nil {
		return nil, err
	}
	// Auth loop until ReadyForQuery
	var scram *scramClient
	for {
		typ, payload, err := p.recv()
		if err != nil {
			return nil, err
		}
		switch typ {
		case 'R':
			code := binary.BigEndian.Uint32(payload[:4])
			switch code {
			case 0: // ok
			case 3: // cleartext
				p.send('p', append([]byte(pass), 0))
			case 5: // md5: md5(md5(pass+user)+salt)
				inner := md5.Sum([]byte(pass + user))
				outer := md5.New()
				outer.Write([]byte(hex.EncodeToString(inner[:])))
				outer.Write(payload[4:8])
				p.send('p', append([]byte("md5"+hex.EncodeToString(outer.Sum(nil))), 0))
			case 10: // SASL: offer SCRAM-SHA-256
				scram = newScramClient(user, pass)
				first := scram.clientFirst()
				var msg []byte
				msg = append(msg, []byte("SCRAM-SHA-256")...)
				msg = append(msg, 0)
				var lb [4]byte
				binary.BigEndian.PutUint32(lb[:], uint32(len(first)))
				msg = append(msg, lb[:]...)
				msg = append(msg, first...)
				p.send('p', msg)
			case 11: // SASLContinue: server-first
				final, err := scram.clientFinal(string(payload[4:]))
				if err != nil {
					return nil, err
				}
				p.send('p', []byte(final))
			case 12: // SASLFinal: verify server signature
				if err := scram.verifyServerFinal(string(payload[4:])); err != nil {
					return nil, err
				}
			default:
				return nil, fmt.Errorf("pg: unsupported auth code %d", code)
			}
		case 'E':
			return nil, fmt.Errorf("pg: %s", pgErrorText(payload))
		case 'Z':
			return p, nil
		}
	}
}

func pgErrorText(payload []byte) string {
	parts := strings.Split(string(payload), "\x00")
	for _, s := range parts {
		if strings.HasPrefix(s, "M") {
			return s[1:]
		}
	}
	return "unknown error"
}

// query runs one simple query, returning rows as text columns.
func (p *pgStore) query(sql string) ([][]string, error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if err := p.send('Q', append([]byte(sql), 0)); err != nil {
		return nil, err
	}
	var rows [][]string
	var qerr error
	for {
		typ, payload, err := p.recv()
		if err != nil {
			return nil, err
		}
		switch typ {
		case 'D': // DataRow
			ncols := int(binary.BigEndian.Uint16(payload[:2]))
			off := 2
			row := make([]string, ncols)
			for i := 0; i < ncols; i++ {
				l := int32(binary.BigEndian.Uint32(payload[off:]))
				off += 4
				if l >= 0 {
					row[i] = string(payload[off : off+int(l)])
					off += int(l)
				}
			}
			rows = append(rows, row)
		case 'E':
			qerr = fmt.Errorf("pg: %s", pgErrorText(payload))
		case 'Z':
			return rows, qerr
		}
	}
}

func (p *pgStore) initAndLoad(s *store) error {
	stmts := []string{
		`CREATE TABLE IF NOT EXISTS users(id BIGINT PRIMARY KEY, name TEXT NOT NULL,
		   email TEXT NOT NULL, tenant TEXT NOT NULL, status TEXT NOT NULL)`,
		`CREATE TABLE IF NOT EXISTS idempotency(key TEXT PRIMARY KEY,
		   fingerprint TEXT NOT NULL, user_id BIGINT NOT NULL)`,
	}
	for _, q := range stmts {
		if _, err := p.query(q); err != nil {
			return err
		}
	}
	rows, err := p.query(`SELECT id,name,email,tenant,status FROM users ORDER BY id`)
	if err != nil {
		return err
	}
	if len(rows) == 0 {
		// First boot: persist the deterministic seed atomically (one
		// multi-statement simple query = one implicit transaction), so a
		// crash/failure mid-seed cannot leave a partial seed behind.
		ids := make([]int64, 0, len(s.users))
		for id := range s.users {
			ids = append(ids, id)
		}
		sort.Slice(ids, func(i, j int) bool { return ids[i] < ids[j] })
		stmts := make([]string, 0, len(ids))
		for _, id := range ids {
			stmts = append(stmts, upsertUserSQL(s.users[id]))
		}
		if _, err := p.query(strings.Join(stmts, ";\n")); err != nil {
			return err
		}
		return nil
	}
	s.users = map[int64]*User{}
	var maxID int64
	for _, r := range rows {
		id, _ := strconv.ParseInt(r[0], 10, 64)
		s.users[id] = &User{ID: id, Name: r[1], Email: r[2], Tenant: r[3], Status: r[4]}
		if id > maxID {
			maxID = id
		}
	}
	s.nextID = maxID + 1
	irows, err := p.query(`SELECT key,fingerprint,user_id FROM idempotency`)
	if err != nil {
		return err
	}
	for _, r := range irows {
		uid, _ := strconv.ParseInt(r[2], 10, 64)
		s.idem[r[0]] = idemRecord{fingerprint: r[1], userID: uid}
	}
	return nil
}

func upsertUserSQL(u *User) string {
	return fmt.Sprintf(
		`INSERT INTO users(id,name,email,tenant,status) VALUES(%d,'%s','%s','%s','%s')
		 ON CONFLICT(id) DO UPDATE SET name=EXCLUDED.name,email=EXCLUDED.email,
		   tenant=EXCLUDED.tenant,status=EXCLUDED.status`,
		u.ID, pgEscape(u.Name), pgEscape(u.Email), pgEscape(u.Tenant), pgEscape(u.Status))
}

func upsertIdemSQL(key string, rec idemRecord) string {
	return fmt.Sprintf(
		`INSERT INTO idempotency(key,fingerprint,user_id) VALUES('%s','%s',%d)
		 ON CONFLICT(key) DO UPDATE SET fingerprint=EXCLUDED.fingerprint,user_id=EXCLUDED.user_id`,
		pgEscape(key), pgEscape(rec.fingerprint), rec.userID)
}

func (p *pgStore) upsertUser(u *User) error {
	_, err := p.query(upsertUserSQL(u))
	return err
}

// createUserAtomic persists a new user AND its idempotency record in a
// single multi-statement simple query. PostgreSQL executes the commands
// in one simple Query message as a single implicit transaction: if the
// idempotency insert fails, the user insert is rolled back too. There is
// no window where a user exists without its idempotency record (which
// would make a same-key retry after restart hit duplicate-email instead
// of replaying/creating exactly once).
func (p *pgStore) createUserAtomic(u *User, key string, rec idemRecord) error {
	_, err := p.query(upsertUserSQL(u) + ";\n" + upsertIdemSQL(key, rec))
	return err
}

// --- SCRAM-SHA-256 client (RFC 5802/7677), stdlib crypto only ---
type scramClient struct {
	user, pass, clientNonce, clientFirstBare, authMessage string
	saltedPassword                                        []byte
}

func newScramClient(user, pass string) *scramClient {
	b := make([]byte, 18)
	rand.Read(b)
	return &scramClient{user: user, pass: pass,
		clientNonce: base64.StdEncoding.EncodeToString(b)}
}
func (c *scramClient) clientFirst() string {
	c.clientFirstBare = "n=" + c.user + ",r=" + c.clientNonce
	return "n,," + c.clientFirstBare
}
func pbkdf2SHA256(password, salt []byte, iter int) []byte {
	mac := hmac.New(sha256.New, password)
	mac.Write(salt)
	mac.Write([]byte{0, 0, 0, 1})
	u := mac.Sum(nil)
	out := append([]byte(nil), u...)
	for i := 1; i < iter; i++ {
		mac = hmac.New(sha256.New, password)
		mac.Write(u)
		u = mac.Sum(nil)
		for j := range out {
			out[j] ^= u[j]
		}
	}
	return out
}
func hmacSHA256(key, msg []byte) []byte {
	mac := hmac.New(sha256.New, key)
	mac.Write(msg)
	return mac.Sum(nil)
}
func (c *scramClient) clientFinal(serverFirst string) (string, error) {
	attrs := map[string]string{}
	for _, part := range strings.Split(serverFirst, ",") {
		if len(part) > 2 {
			attrs[part[:1]] = part[2:]
		}
	}
	salt, err := base64.StdEncoding.DecodeString(attrs["s"])
	if err != nil {
		return "", err
	}
	iter, _ := strconv.Atoi(attrs["i"])
	c.saltedPassword = pbkdf2SHA256([]byte(c.pass), salt, iter)
	withoutProof := "c=" + base64.StdEncoding.EncodeToString([]byte("n,,")) + ",r=" + attrs["r"]
	c.authMessage = c.clientFirstBare + "," + serverFirst + "," + withoutProof
	clientKey := hmacSHA256(c.saltedPassword, []byte("Client Key"))
	storedKey := sha256.Sum256(clientKey)
	clientSig := hmacSHA256(storedKey[:], []byte(c.authMessage))
	proof := make([]byte, len(clientKey))
	for i := range proof {
		proof[i] = clientKey[i] ^ clientSig[i]
	}
	return withoutProof + ",p=" + base64.StdEncoding.EncodeToString(proof), nil
}
func (c *scramClient) verifyServerFinal(serverFinal string) error {
	if strings.HasPrefix(serverFinal, "e=") {
		return fmt.Errorf("pg: scram error %s", serverFinal)
	}
	serverKey := hmacSHA256(c.saltedPassword, []byte("Server Key"))
	expected := base64.StdEncoding.EncodeToString(hmacSHA256(serverKey, []byte(c.authMessage)))
	if !strings.Contains(serverFinal, "v="+expected) {
		return fmt.Errorf("pg: scram server signature mismatch")
	}
	return nil
}
