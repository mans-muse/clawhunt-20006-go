package main

// Real gRPC contract layer (proto/user.proto) using only the Go standard
// library: HTTP/2 (via TLS ALPN "h2" in net/http) + gRPC length-prefixed
// protobuf framing + hand-rolled protobuf wire encoding. No grpc-go /
// protobuf modules are fetched, so the build stays offline/stdlib-only.
// Each RPC is translated to the same internal HTTP handler logic, so auth,
// tenant isolation, cursor, idempotency and validation semantics are
// identical on both transports. Metadata: "authorization" and
// "x-tenant-id" (gRPC metadata arrive as HTTP/2 headers).

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/binary"
	"encoding/json"
	"fmt"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"strconv"
	"strings"
	"sync/atomic"
	"time"
)

// --- protobuf wire helpers ---
func pbVarint(b []byte, field int, v uint64) []byte {
	b = append(b, byte(field<<3|0))
	for v >= 0x80 {
		b = append(b, byte(v)|0x80)
		v >>= 7
	}
	return append(b, byte(v))
}
func pbBytes(b []byte, field int, p []byte) []byte {
	b = append(b, byte(field<<3|2))
	l := uint64(len(p))
	for l >= 0x80 {
		b = append(b, byte(l)|0x80)
		l >>= 7
	}
	b = append(b, byte(l))
	return append(b, p...)
}
func pbString(b []byte, field int, s string) []byte {
	if s == "" {
		return b
	}
	return pbBytes(b, field, []byte(s))
}
func pbDecode(p []byte) map[int][]byte {
	out := map[int][]byte{}
	for len(p) > 0 {
		tag, n := binary.Uvarint(p)
		if n <= 0 {
			break
		}
		p = p[n:]
		field, wire := int(tag>>3), int(tag&7)
		switch wire {
		case 0:
			v, m := binary.Uvarint(p)
			if m <= 0 {
				return out
			}
			var buf [binary.MaxVarintLen64]byte
			out[field] = buf[:binary.PutUvarint(buf[:], v)]
			p = p[m:]
		case 2:
			l, m := binary.Uvarint(p)
			if m <= 0 || uint64(len(p)-m) < l {
				return out
			}
			out[field] = p[m : m+int(l)]
			p = p[m+int(l):]
		default:
			return out
		}
	}
	return out
}
func pbGetString(m map[int][]byte, f int) string { return string(m[f]) }
func pbGetInt(m map[int][]byte, f int) int64 {
	v, _ := binary.Uvarint(m[f])
	return int64(v)
}

func encodeUser(u User) []byte {
	var b []byte
	b = pbVarint(b, 1, uint64(u.ID))
	b = pbString(b, 2, u.Name)
	b = pbString(b, 3, u.Email)
	b = pbString(b, 4, u.Tenant)
	b = pbString(b, 5, u.Status)
	return b
}

func grpcStatusFor(httpCode int) int {
	switch httpCode {
	case 200, 201:
		return 0
	case 400:
		return 3 // INVALID_ARGUMENT
	case 401:
		return 16 // UNAUTHENTICATED
	case 404:
		return 5 // NOT_FOUND
	case 409:
		return 6 // ALREADY_EXISTS
	default:
		return 13 // INTERNAL
	}
}

// callInternal runs the shared HTTP handler logic in-process, returning
// its response headers too so propagated metadata (x-request-id,
// x-tenant-id) can be returned to the gRPC caller.
func (s *store) callInternal(method, path string, headers http.Header, body []byte) (int, http.Header, []byte) {
	req := httptest.NewRequest(method, path, bytes.NewReader(body))
	for k, vs := range headers {
		for _, v := range vs {
			req.Header.Add(k, v)
		}
	}
	rec := httptest.NewRecorder()
	s.routes().ServeHTTP(rec, req)
	return rec.Code, rec.Header(), rec.Body.Bytes()
}

func (s *store) grpcHandler(w http.ResponseWriter, r *http.Request) {
	// Metadata propagation: x-request-id is echoed when sent and
	// generated when absent, on success AND error replies (initial +
	// trailing metadata), exactly like the HTTP gateway header.
	rid := r.Header.Get("X-Request-Id")
	if rid == "" {
		rid = "req-generated-" + strconv.FormatInt(atomic.AddInt64(&requestSeq, 1), 10)
	}
	tenantMeta := r.Header.Get("X-Tenant-Id")
	// Auth before method routing (incl. unknown methods): no token ->
	// UNAUTHENTICATED (16), never UNIMPLEMENTED that bypasses auth.
	if r.Header.Get("Authorization") != "Bearer "+serviceToken {
		grpcReply(w, 16, "unauthorized", nil, rid, tenantMeta)
		return
	}
	if !strings.HasPrefix(r.Header.Get("Content-Type"), "application/grpc") {
		grpcReply(w, 3, "expected application/grpc", nil, rid, tenantMeta)
		return
	}
	raw, err := io.ReadAll(io.LimitReader(r.Body, 1<<20))
	if err != nil || len(raw) < 5 || raw[0] != 0 {
		grpcReply(w, 3, "bad grpc frame", nil, rid, tenantMeta)
		return
	}
	msgLen := binary.BigEndian.Uint32(raw[1:5])
	if uint32(len(raw)-5) != msgLen {
		grpcReply(w, 3, "truncated grpc frame", nil, rid, tenantMeta)
		return
	}
	fields := pbDecode(raw[5 : 5+msgLen])
	method := strings.TrimPrefix(r.URL.Path, "/usercenter.v2.UserService/")
	// Tenant metadata wins; the request message tenant field is the
	// fallback (field 3 for List/Create, field 2 for Get/Deactivate).
	tenant := tenantMeta
	if tenant == "" {
		switch method {
		case "ListUsers", "CreateUser":
			tenant = pbGetString(fields, 3)
		case "GetUser", "DeactivateUser":
			tenant = pbGetString(fields, 2)
		}
	}
	h := http.Header{}
	h.Set("Authorization", r.Header.Get("Authorization"))
	h.Set("X-Request-Id", rid)
	if tenant != "" {
		h.Set("X-Tenant-Id", tenant)
	}
	var code int
	var respHdr http.Header
	var payload []byte
	switch method {
	case "ListUsers":
		q := url.Values{}
		if limit := int32(pbGetInt(fields, 2)); limit != 0 {
			// proto3 default 0 = server default (10); negative -> 400.
			q.Set("limit", strconv.FormatInt(int64(limit), 10))
		}
		if c := pbGetString(fields, 1); c != "" {
			q.Set("cursor", c) // url-escaped: no query-param injection
		}
		var body []byte
		code, respHdr, body = s.callInternal("GET", "/v1/users?"+q.Encode(), h, nil)
		if code == 200 {
			var resp struct {
				Items      []User  `json:"items"`
				NextCursor *string `json:"next_cursor"`
			}
			json.Unmarshal(body, &resp)
			for _, u := range resp.Items {
				payload = pbBytes(payload, 1, encodeUser(u))
			}
			if resp.NextCursor != nil {
				payload = pbString(payload, 2, *resp.NextCursor)
			}
		} else {
			payload = body
		}
	case "GetUser", "DeactivateUser":
		id := pbGetInt(fields, 1)
		if method == "GetUser" {
			code, respHdr, payload = s.callInternal("GET", fmt.Sprintf("/v1/users/%d", id), h, nil)
		} else {
			code, respHdr, payload = s.callInternal("POST", fmt.Sprintf("/v1/users/%d/deactivate", id), h, nil)
		}
		if code == 200 {
			var u User
			json.Unmarshal(payload, &u)
			payload = encodeUser(u)
		}
	case "CreateUser":
		if k := pbGetString(fields, 4); k != "" {
			h.Set("Idempotency-Key", k)
		}
		body, _ := json.Marshal(map[string]string{
			"name": pbGetString(fields, 1), "email": pbGetString(fields, 2)})
		code, respHdr, payload = s.callInternal("POST", "/v1/users", h, body)
		if code == 200 || code == 201 {
			var u User
			json.Unmarshal(payload, &u)
			payload = encodeUser(u)
		}
	default:
		grpcReply(w, 12, "unimplemented method "+method, nil, rid, tenant)
		return
	}
	if v := respHdr.Get("X-Request-Id"); v != "" {
		rid = v
	}
	if v := respHdr.Get("X-Tenant-Id"); v != "" {
		tenant = v
	}
	if code >= 400 {
		grpcReply(w, grpcStatusFor(code), strings.TrimSpace(string(payload)), nil, rid, tenant)
		return
	}
	grpcReply(w, 0, "", payload, rid, tenant)
}

// grpcReply returns propagated metadata both as initial metadata
// (response headers) and trailing metadata (trailers): x-request-id
// always, x-tenant-id when known.
func grpcReply(w http.ResponseWriter, status int, msg string, payload []byte, rid, tenant string) {
	w.Header().Set("Content-Type", "application/grpc")
	w.Header().Set("X-Request-Id", rid)
	if tenant != "" {
		w.Header().Set("X-Tenant-Id", tenant)
	}
	w.Header().Set("Trailer", "Grpc-Status, Grpc-Message, X-Request-Id, X-Tenant-Id")
	w.WriteHeader(200)
	if status == 0 {
		frame := make([]byte, 5, 5+len(payload))
		binary.BigEndian.PutUint32(frame[1:5], uint32(len(payload)))
		w.Write(append(frame, payload...))
	}
	w.Header().Set("Grpc-Status", strconv.Itoa(status))
	if msg != "" {
		w.Header().Set("Grpc-Message", strings.ReplaceAll(msg, "\n", " "))
	}
	w.Header().Set("X-Request-Id", rid)
	if tenant != "" {
		w.Header().Set("X-Tenant-Id", tenant)
	}
}

func selfSignedCert() (tls.Certificate, error) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return tls.Certificate{}, err
	}
	tmpl := x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: "usercenter-grpc"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(24 * time.Hour),
		DNSNames:     []string{"localhost"},
		IPAddresses:  []net.IP{net.ParseIP("127.0.0.1")},
		KeyUsage:     x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, &tmpl, &tmpl, &key.PublicKey, key)
	if err != nil {
		return tls.Certificate{}, err
	}
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key}, nil
}

// startGRPC serves the gRPC contract on GRPC_PORT (default 50051, "off" disables).
// Failure to bind is logged, not fatal to the HTTP service.
func (s *store) startGRPC() {
	port := os.Getenv("GRPC_PORT")
	if port == "" {
		port = "50051"
	}
	if port == "off" || port == "0" {
		return
	}
	cert, err := selfSignedCert()
	if err != nil {
		fmt.Println("grpc: cert error:", err)
		return
	}
	mux := http.NewServeMux()
	mux.HandleFunc("/usercenter.v2.UserService/", s.grpcHandler)
	srv := &http.Server{
		Addr:      ":" + port,
		Handler:   mux,
		TLSConfig: &tls.Config{Certificates: []tls.Certificate{cert}, NextProtos: []string{"h2"}},
	}
	ln, err := net.Listen("tcp", srv.Addr)
	if err != nil {
		fmt.Println("grpc: listen error:", err)
		return
	}
	fmt.Println("grpc: UserService listening on", srv.Addr, "(h2/TLS, self-signed)")
	if err := srv.ServeTLS(ln, "", ""); err != nil {
		fmt.Println("grpc: serve error:", err)
	}
}
