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
	"os"
	"strconv"
	"strings"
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

// callInternal runs the shared HTTP handler logic in-process.
func (s *store) callInternal(method, path string, headers http.Header, body []byte) (int, []byte) {
	req := httptest.NewRequest(method, path, bytes.NewReader(body))
	for k, vs := range headers {
		for _, v := range vs {
			req.Header.Add(k, v)
		}
	}
	rec := httptest.NewRecorder()
	s.routes().ServeHTTP(rec, req)
	return rec.Code, rec.Body.Bytes()
}

func (s *store) grpcHandler(w http.ResponseWriter, r *http.Request) {
	if !strings.HasPrefix(r.Header.Get("Content-Type"), "application/grpc") {
		http.Error(w, "expected application/grpc", http.StatusUnsupportedMediaType)
		return
	}
	raw, err := io.ReadAll(io.LimitReader(r.Body, 1<<20))
	if err != nil || len(raw) < 5 {
		grpcReply(w, 3, "bad grpc frame", nil)
		return
	}
	msgLen := binary.BigEndian.Uint32(raw[1:5])
	if uint32(len(raw)-5) < msgLen {
		grpcReply(w, 3, "truncated grpc frame", nil)
		return
	}
	fields := pbDecode(raw[5 : 5+msgLen])
	// Propagate auth/tenant metadata exactly like the gateway headers.
	h := http.Header{}
	if v := r.Header.Get("Authorization"); v != "" {
		h.Set("Authorization", v)
	}
	tenant := r.Header.Get("X-Tenant-Id")
	if tenant == "" {
		tenant = pbGetString(fields, 3) // tenant field in requests (List/Get/Create)
	}
	if tenant != "" {
		h.Set("X-Tenant-Id", tenant)
	}
	method := strings.TrimPrefix(r.URL.Path, "/usercenter.v2.UserService/")
	var code int
	var payload []byte
	switch method {
	case "ListUsers":
		q := "/v1/users?limit=" + strconv.FormatInt(max64(pbGetInt(fields, 2), 0), 10)
		if c := pbGetString(fields, 1); c != "" {
			q += "&cursor=" + c
		}
		var body []byte
		code, body = s.callInternal("GET", q, h, nil)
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
			code, payload = s.callInternal("GET", fmt.Sprintf("/v1/users/%d", id), h, nil)
		} else {
			if tenant == "" {
				tenant = pbGetString(fields, 2)
				h.Set("X-Tenant-Id", tenant)
			}
			code, payload = s.callInternal("POST", fmt.Sprintf("/v1/users/%d/deactivate", id), h, nil)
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
		code, payload = s.callInternal("POST", "/v1/users", h, body)
		if code == 200 || code == 201 {
			var u User
			json.Unmarshal(payload, &u)
			payload = encodeUser(u)
		}
	default:
		grpcReply(w, 12, "unimplemented method "+method, nil)
		return
	}
	if code >= 400 {
		grpcReply(w, grpcStatusFor(code), strings.TrimSpace(string(payload)), nil)
		return
	}
	grpcReply(w, 0, "", payload)
}

func max64(a, b int64) int64 {
	if a > b {
		return a
	}
	return b
}

func grpcReply(w http.ResponseWriter, status int, msg string, payload []byte) {
	w.Header().Set("Content-Type", "application/grpc")
	w.Header().Set("Trailer", "Grpc-Status, Grpc-Message")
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
