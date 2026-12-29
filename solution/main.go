package main

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"log"
	"net/http"
	"os"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

// Reference solution: REST gateway -> internal service layer (proto/user.proto contract).
// Stdlib only so the task reproduces offline. Auth metadata (tenant, request-id)
// is propagated from gateway headers into every service call.

var requestSeq int64

const serviceToken = "svc-token-2026"

type User struct {
	ID     int64  `json:"id"`
	Name   string `json:"name"`
	Email  string `json:"email"`
	Tenant string `json:"tenant"`
	Status string `json:"status"`
}

type store struct {
	mu     sync.Mutex
	users  map[int64]*User
	nextID int64
	idem   map[string]idemRecord
	pg     *pgStore // nil = in-memory; set when DATABASE_URL is configured
	// cursorSecret signs pagination cursors (per-process, never exposed):
	// only server-issued cursors verify; any tampering/crafting -> 400.
	cursorSecret []byte
}
type idemRecord struct {
	fingerprint string
	userID      int64
}

func newStore() *store {
	secret := make([]byte, 32)
	if _, err := rand.Read(secret); err != nil {
		panic(err)
	}
	s := &store{users: map[int64]*User{}, nextID: 26, idem: map[string]idemRecord{}, cursorSecret: secret}
	for i := int64(1); i <= 25; i++ {
		tenant := "globex"
		if i%2 == 1 {
			tenant = "acme"
		}
		s.users[i] = &User{ID: i, Name: fmt.Sprintf("User%02d", i),
			Email: fmt.Sprintf("user%02d@example.test", i), Tenant: tenant, Status: "active"}
	}
	return s
}

func writeJSON(w http.ResponseWriter, code int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(code)
	json.NewEncoder(w).Encode(v)
}
func errJSON(w http.ResponseWriter, code int, msg string) {
	writeJSON(w, code, map[string]string{"error": msg})
}

// queryParam reports presence separately: "?limit=" / "?cursor=" (present
// but empty) is malformed -> 400, not silently the default.
func queryParam(r *http.Request, name string) (string, bool) {
	vals, ok := r.URL.Query()[name]
	if !ok || len(vals) == 0 {
		return "", false
	}
	return vals[0], true
}

// authContext is the propagated metadata: bearer token + tenant + request id.
type authContext struct{ tenant, requestID string }

func authenticate(w http.ResponseWriter, r *http.Request) (authContext, bool) {
	rid := r.Header.Get("X-Request-Id")
	if rid == "" {
		rid = "req-generated-" + strconv.FormatInt(atomic.AddInt64(&requestSeq, 1), 10)
	}
	w.Header().Set("X-Request-Id", rid)
	if r.Header.Get("Authorization") != "Bearer "+serviceToken {
		errJSON(w, http.StatusUnauthorized, "unauthorized")
		return authContext{}, false
	}
	tenant := r.Header.Get("X-Tenant-Id")
	if tenant == "" {
		errJSON(w, http.StatusBadRequest, "missing tenant")
		return authContext{}, false
	}
	w.Header().Set("X-Tenant-Id", tenant)
	return authContext{tenant: tenant, requestID: rid}, true
}

func (s *store) tenantUsers(tenant string, includeInactive bool) []User {
	out := []User{}
	for _, u := range s.users {
		if u.Tenant != tenant {
			continue // tenant isolation: never leak other tenants
		}
		if !includeInactive && u.Status != "active" {
			continue
		}
		out = append(out, *u)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].ID < out[j].ID })
	return out
}

// Cursors are opaque and tamper-evident: base64url("u:<id>.<hmac>") where
// hmac is HMAC-SHA256 (truncated) over the payload with a per-process
// secret. Modified, truncated, appended, padded, or hand-crafted cursors
// (e.g. base64 of "u:13") all fail verification -> 400.
func (s *store) encodeCursor(id int64) string {
	payload := "u:" + strconv.FormatInt(id, 10)
	mac := hmac.New(sha256.New, s.cursorSecret)
	mac.Write([]byte(payload))
	sig := base64.RawURLEncoding.EncodeToString(mac.Sum(nil)[:16])
	return base64.RawURLEncoding.EncodeToString([]byte(payload + "." + sig))
}
func (s *store) decodeCursor(c string) (int64, error) {
	b, err := base64.RawURLEncoding.DecodeString(c)
	// Canonical encoding only: rejects padding / non-canonical trailing bits.
	if err != nil || base64.RawURLEncoding.EncodeToString(b) != c {
		return 0, fmt.Errorf("bad cursor")
	}
	payload, sig, found := strings.Cut(string(b), ".")
	if !found || !strings.HasPrefix(payload, "u:") {
		return 0, fmt.Errorf("bad cursor")
	}
	mac := hmac.New(sha256.New, s.cursorSecret)
	mac.Write([]byte(payload))
	want := base64.RawURLEncoding.EncodeToString(mac.Sum(nil)[:16])
	if !hmac.Equal([]byte(sig), []byte(want)) {
		return 0, fmt.Errorf("bad cursor")
	}
	idStr := strings.TrimPrefix(payload, "u:")
	id, err := strconv.ParseInt(idStr, 10, 64)
	if err != nil || id < 1 || strconv.FormatInt(id, 10) != idStr {
		return 0, fmt.Errorf("bad cursor")
	}
	return id, nil
}

func (s *store) list(w http.ResponseWriter, r *http.Request, ctx authContext) {
	s.mu.Lock()
	defer s.mu.Unlock()
	users := s.tenantUsers(ctx.tenant, false)
	if r.Header.Get("X-Api-Version") == "v1" { // gray rollback: legacy offset format
		page, size := 1, 10
		if v, present := queryParam(r, "page"); present {
			n, err := strconv.Atoi(v)
			if err != nil || n < 1 {
				errJSON(w, 400, "invalid page")
				return
			}
			page = n
		}
		if v, present := queryParam(r, "page_size"); present {
			n, err := strconv.Atoi(v)
			if err != nil || n < 1 {
				errJSON(w, 400, "invalid page_size")
				return
			}
			size = n
		}
		if size > 50 {
			size = 50
		}
		start := len(users)
		if page-1 <= len(users)/size {
			start = (page - 1) * size
		}
		end := start + size
		if end > len(users) {
			end = len(users)
		}
		writeJSON(w, 200, map[string]any{"items": users[start:end], "total": len(users), "page": page, "page_size": size})
		return
	}
	limit := 10
	if v, present := queryParam(r, "limit"); present {
		n, err := strconv.Atoi(v)
		if err != nil || n < 1 {
			errJSON(w, 400, "invalid limit")
			return
		}
		limit = n
	}
	if limit > 50 {
		limit = 50
	}
	var after int64
	if c, present := queryParam(r, "cursor"); present {
		id, err := s.decodeCursor(c)
		if err != nil {
			errJSON(w, 400, "invalid cursor")
			return
		}
		after = id
	}
	var page []User
	for _, u := range users {
		if u.ID > after && len(page) < limit {
			page = append(page, u)
		}
	}
	if page == nil {
		page = []User{}
	}
	var next any
	if len(page) == limit {
		// only emit a cursor when more rows remain
		last := page[len(page)-1].ID
		for _, u := range users {
			if u.ID > last {
				next = s.encodeCursor(last)
				break
			}
		}
	}
	writeJSON(w, 200, map[string]any{"items": page, "next_cursor": next})
}

func (s *store) get(w http.ResponseWriter, r *http.Request, id int64, ctx authContext) {
	s.mu.Lock()
	defer s.mu.Unlock()
	u, exists := s.users[id]
	if !exists || u.Tenant != ctx.tenant {
		errJSON(w, 404, "not found")
		return
	}
	writeJSON(w, 200, u)
}

func (s *store) create(w http.ResponseWriter, r *http.Request, ctx authContext) {
	key := r.Header.Get("Idempotency-Key")
	if key == "" {
		errJSON(w, 400, "missing Idempotency-Key")
		return
	}
	var body struct{ Name, Email string }
	dec := json.NewDecoder(io.LimitReader(r.Body, 1<<20))
	if dec.Decode(&body) != nil {
		errJSON(w, 400, "invalid json")
		return
	}
	if dec.Decode(&struct{}{}) != io.EOF { // trailing data after the object
		errJSON(w, 400, "invalid json")
		return
	}
	body.Name = strings.TrimSpace(body.Name)
	body.Email = strings.ToLower(strings.TrimSpace(body.Email))
	local, domain, found := strings.Cut(body.Email, "@")
	if body.Name == "" || strings.ContainsRune(body.Name, '\x00') ||
		strings.ContainsRune(body.Email, '\x00') || !found || local == "" || strings.Contains(domain, "@") ||
		!strings.Contains(domain, ".") || strings.HasPrefix(domain, ".") || strings.HasSuffix(domain, ".") {
		errJSON(w, 400, "invalid name or email")
		return
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	fp := body.Name + "|" + body.Email
	idemKey := strconv.Itoa(len(ctx.tenant)) + ":" + ctx.tenant + key // keys scoped per tenant
	if rec, seen := s.idem[idemKey]; seen {                           // idempotency: replay returns original
		if rec.fingerprint != fp {
			errJSON(w, 409, "idempotency key reused with different body")
			return
		}
		writeJSON(w, 200, s.users[rec.userID])
		return
	}
	for _, u := range s.users {
		if u.Tenant == ctx.tenant && u.Email == body.Email && u.Status == "active" {
			errJSON(w, 409, "email already exists")
			return
		}
	}
	u := &User{ID: s.nextID, Name: body.Name, Email: body.Email, Tenant: ctx.tenant, Status: "active"}
	if s.pg != nil { // write-through, atomic: user+idempotency in ONE
		// multi-statement simple query = one implicit PG transaction.
		// On failure nothing is persisted (no partial user without its
		// idempotency record) and nothing is added in memory: fail closed,
		// the client may retry the same key after the fault clears.
		if err := s.pg.createUserAtomic(u, idemKey, idemRecord{fingerprint: fp, userID: u.ID}); err != nil {
			errJSON(w, 500, "persistence failed")
			return
		}
	}
	s.nextID++
	s.users[u.ID] = u
	s.idem[idemKey] = idemRecord{fingerprint: fp, userID: u.ID}
	writeJSON(w, 201, u)
}

func (s *store) deactivate(w http.ResponseWriter, r *http.Request, id int64, ctx authContext) {
	s.mu.Lock()
	defer s.mu.Unlock()
	u, exists := s.users[id]
	if !exists || u.Tenant != ctx.tenant {
		errJSON(w, 404, "not found")
		return
	}
	prev := u.Status
	u.Status = "inactive" // idempotent: repeated calls keep returning the user
	if s.pg != nil {
		if err := s.pg.upsertUser(u); err != nil {
			u.Status = prev
			errJSON(w, 500, "persistence failed")
			return
		}
	}
	writeJSON(w, 200, u)
}

func (s *store) routes() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("/healthz", func(w http.ResponseWriter, r *http.Request) {
		writeJSON(w, 200, map[string]string{"status": "ok", "version": "v2"})
	})
	// Auth BEFORE method routing on every /v1/* path and every method:
	// an unauthenticated DELETE/PUT/PATCH/OPTIONS/HEAD/... gets 401 (or
	// 400 for missing tenant), never a 405 that bypasses auth. Only an
	// authenticated caller with a wrong method gets 405.
	mux.HandleFunc("/v1", func(w http.ResponseWriter, r *http.Request) {
		if _, ok := authenticate(w, r); !ok {
			return
		}
		errJSON(w, 404, "not found")
	})
	mux.HandleFunc("/v1/users", func(w http.ResponseWriter, r *http.Request) {
		ctx, ok := authenticate(w, r)
		if !ok {
			return
		}
		switch r.Method {
		case http.MethodGet:
			s.list(w, r, ctx)
		case http.MethodPost:
			s.create(w, r, ctx)
		default:
			w.Header().Set("Allow", "GET, POST")
			errJSON(w, 405, "method not allowed")
		}
	})
	mux.HandleFunc("/v1/", func(w http.ResponseWriter, r *http.Request) {
		if _, ok := authenticate(w, r); !ok {
			return
		}
		errJSON(w, 404, "not found")
	})
	mux.HandleFunc("/v1/users/", func(w http.ResponseWriter, r *http.Request) {
		ctx, ok := authenticate(w, r)
		if !ok {
			return
		}
		rest := strings.TrimPrefix(r.URL.Path, "/v1/users/")
		parts := strings.Split(rest, "/")
		id, err := strconv.ParseInt(parts[0], 10, 64)
		if err != nil || id < 1 {
			errJSON(w, 404, "not found")
			return
		}
		if len(parts) == 2 && parts[1] == "deactivate" {
			if r.Method != http.MethodPost {
				w.Header().Set("Allow", "POST")
				errJSON(w, 405, "method not allowed")
				return
			}
			s.deactivate(w, r, id, ctx)
			return
		}
		if len(parts) == 1 {
			if r.Method != http.MethodGet {
				w.Header().Set("Allow", "GET")
				errJSON(w, 405, "method not allowed")
				return
			}
			s.get(w, r, id, ctx)
			return
		}
		errJSON(w, 404, "not found")
	})
	return mux
}

func main() {
	s := newStore()
	if dsn := os.Getenv("DATABASE_URL"); dsn != "" {
		var pg *pgStore
		var err error
		for i := 0; i < 30; i++ { // retry while compose db becomes healthy
			pg, err = pgConnect(dsn)
			if err == nil {
				break
			}
			fmt.Println("postgres: waiting:", err)
			time.Sleep(time.Second)
		}
		if err != nil {
			log.Fatal("postgres: connect failed: ", err)
		}
		if err := pg.initAndLoad(s); err != nil {
			log.Fatal("postgres: init/load failed: ", err)
		}
		s.pg = pg
		fmt.Println("postgres: persistence enabled")
	}
	go s.startGRPC()
	port := os.Getenv("PORT")
	if port == "" {
		port = "8080"
	}
	log.Fatal(http.ListenAndServe(":"+port, s.routes()))
}
