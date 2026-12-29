package main

// Minimal real gRPC client check (stdlib only): HTTP/2 over TLS (ALPN h2),
// application/grpc, length-prefixed protobuf frames, metadata headers,
// grpc-status trailers. Usage: grpcclient [addr]  (default 127.0.0.1:50051)

import (
	"bytes"
	"crypto/tls"
	"encoding/binary"
	"fmt"
	"io"
	"net/http"
	"os"
	"strings"
	"time"
)

func varint(b []byte, field int, v uint64) []byte {
	b = append(b, byte(field<<3))
	for v >= 0x80 {
		b = append(b, byte(v)|0x80)
		v >>= 7
	}
	return append(b, byte(v))
}
func str(b []byte, field int, s string) []byte {
	b = append(b, byte(field<<3|2), byte(len(s)))
	return append(b, s...)
}

var addr = "127.0.0.1:50051"
var client = &http.Client{
	Timeout: 5 * time.Second,
	Transport: &http.Transport{
		ForceAttemptHTTP2: true,
		TLSClientConfig: &tls.Config{
			InsecureSkipVerify: true, // self-signed dev cert
			NextProtos:         []string{"h2"},
		},
	},
}

func call(method string, msg []byte, meta map[string]string) (string, []byte, string) {
	frame := make([]byte, 5, 5+len(msg))
	binary.BigEndian.PutUint32(frame[1:], uint32(len(msg)))
	req, _ := http.NewRequest("POST",
		"https://"+addr+"/usercenter.v2.UserService/"+method,
		bytes.NewReader(append(frame, msg...)))
	req.Header.Set("Content-Type", "application/grpc")
	req.Header.Set("Te", "trailers")
	for k, v := range meta {
		req.Header.Set(k, v)
	}
	resp, err := client.Do(req)
	if err != nil {
		return "ERR", nil, err.Error()
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(resp.Body)
	proto := resp.Proto
	status := resp.Trailer.Get("Grpc-Status")
	if len(body) >= 5 {
		body = body[5:]
	}
	return proto + " grpc-status=" + status, body, resp.Trailer.Get("Grpc-Message")
}

func main() {
	if len(os.Args) > 1 {
		addr = os.Args[1]
	}
	auth := map[string]string{"Authorization": "Bearer svc-token-2026", "X-Tenant-Id": "acme"}
	fails := 0
	check := func(name string, cond bool, detail string) {
		if cond {
			fmt.Println("PASS", name, detail)
		} else {
			fmt.Println("FAIL", name, detail)
			fails++
		}
	}
	// ListUsers limit=3 tenant=acme
	msg := varint(nil, 2, 3)
	msg = str(msg, 3, "acme")
	st, body, gmsg := call("ListUsers", msg, auth)
	check("grpc_list_h2_status0", strings.Contains(st, "HTTP/2") && strings.HasSuffix(st, "=0"), st+" "+gmsg)
	check("grpc_list_has_user01_acme", bytes.Contains(body, []byte("user01@example.test")) &&
		bytes.Contains(body, []byte("acme")) && !bytes.Contains(body, []byte("globex")),
		fmt.Sprintf("bytes=%d", len(body)))
	// GetUser id=1
	st, body, _ = call("GetUser", varint(str(nil, 2, "acme"), 1, 1), auth)
	// note: field order irrelevant in protobuf
	check("grpc_get_user1", strings.HasSuffix(st, "=0") && bytes.Contains(body, []byte("User01")), st)
	// Cross-tenant GetUser id=2 -> NOT_FOUND (5)
	st, _, _ = call("GetUser", varint(nil, 1, 2), auth)
	check("grpc_cross_tenant_notfound5", strings.HasSuffix(st, "=5"), st)
	// No auth -> UNAUTHENTICATED (16)
	st, _, _ = call("ListUsers", varint(nil, 2, 3), map[string]string{"X-Tenant-Id": "acme"})
	check("grpc_no_auth_16", strings.HasSuffix(st, "=16"), st)
	// CreateUser + idempotent replay
	create := str(str(str(nil, 1, "Grpc Nia"), 2, "grpcnia@example.test"), 4, "grpc-k1")
	st, body, _ = call("CreateUser", create, auth)
	check("grpc_create", strings.HasSuffix(st, "=0") && bytes.Contains(body, []byte("grpcnia@example.test")), st)
	st2, body2, _ := call("CreateUser", create, auth)
	check("grpc_create_replay_same", strings.HasSuffix(st2, "=0") && bytes.Equal(body, body2), st2)
	if fails > 0 {
		fmt.Printf("GRPC RESULT FAIL %d\n", fails)
		os.Exit(1)
	}
	fmt.Println("GRPC RESULT PASS 6/6")
}
