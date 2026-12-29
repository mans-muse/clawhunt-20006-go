package main

// Real gRPC client check (stdlib only): HTTP/2 over TLS (ALPN h2),
// application/grpc, length-prefixed protobuf frames, metadata headers,
// grpc-status trailers. Usage: grpcclient [addr] [suffix]
// Prints one "PASS|FAIL <name> <detail>" line per check; exit 1 on any FAIL.
// The verifier embeds this same client source so gRPC coverage does not
// depend on files outside tests/verifier.py.

import (
	"bytes"
	"crypto/tls"
	"encoding/base64"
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
	b = append(b, byte(field<<3|2))
	l := uint64(len(s))
	for l >= 0x80 {
		b = append(b, byte(l)|0x80)
		l >>= 7
	}
	b = append(b, byte(l))
	return append(b, s...)
}

// pbFields decodes top-level protobuf fields: varints as 8-byte LE, bytes raw.
func pbFields(p []byte) map[int][][]byte {
	out := map[int][][]byte{}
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
			var buf [8]byte
			binary.LittleEndian.PutUint64(buf[:], v)
			out[field] = append(out[field], buf[:])
			p = p[m:]
		case 2:
			l, m := binary.Uvarint(p)
			if m <= 0 || uint64(len(p)-m) < l {
				return out
			}
			out[field] = append(out[field], p[m:m+int(l)])
			p = p[m+int(l):]
		default:
			return out
		}
	}
	return out
}

var addr = "127.0.0.1:50051"
var client = &http.Client{
	Timeout: 3 * time.Second,
	Transport: &http.Transport{
		ForceAttemptHTTP2: true,
		TLSClientConfig: &tls.Config{
			InsecureSkipVerify: true, // self-signed dev cert
			NextProtos:         []string{"h2"},
		},
	},
}

type result struct {
	proto   string
	status  string // grpc-status trailer, "" if absent
	body    []byte
	header  http.Header
	trailer http.Header
	err     string
}

func call(method string, msg []byte, meta map[string]string) result {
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
		return result{err: err.Error(), header: http.Header{}, trailer: http.Header{}}
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(resp.Body)
	if len(body) >= 5 {
		body = body[5:]
	} else {
		body = nil
	}
	return result{proto: resp.Proto, status: resp.Trailer.Get("Grpc-Status"),
		body: body, header: resp.Header, trailer: resp.Trailer}
}

func metaVal(r result, key string) string {
	if v := r.header.Get(key); v != "" {
		return v
	}
	return r.trailer.Get(key)
}

func main() {
	suffix := "local"
	if len(os.Args) > 1 {
		addr = os.Args[1]
	}
	if len(os.Args) > 2 {
		suffix = os.Args[2]
	}
	auth := map[string]string{"Authorization": "Bearer svc-token-2026", "X-Tenant-Id": "acme"}
	fails, total := 0, 0
	check := func(name string, cond bool, detail string) {
		total++
		if cond {
			fmt.Println("PASS", name, detail)
		} else {
			fmt.Println("FAIL", name, detail)
			fails++
		}
	}
	detail := func(r result) string {
		if r.err != "" {
			return "err=" + r.err
		}
		return r.proto + " grpc-status=" + r.status
	}

	// ListUsers limit=3, tenant via metadata.
	listMsg := varint(nil, 2, 3)
	r := call("ListUsers", listMsg, auth)
	check("grpc_list_h2_status0", strings.Contains(r.proto, "HTTP/2") && r.status == "0", detail(r))
	check("grpc_list_tenant_isolated_exact", r.status == "0" &&
		bytes.Contains(r.body, []byte("user01@example.test")) &&
		bytes.Contains(r.body, []byte("user03@example.test")) &&
		bytes.Contains(r.body, []byte("user05@example.test")) &&
		!bytes.Contains(r.body, []byte("user02@example.test")) &&
		!bytes.Contains(r.body, []byte("globex")),
		fmt.Sprintf("bytes=%d", len(r.body)))
	// No limit field (proto3 default 0) = server default 10: acme ids
	// 1..19 odd present, 21 absent.
	r = call("ListUsers", nil, auth)
	check("grpc_list_default_limit_10", r.status == "0" &&
		bytes.Contains(r.body, []byte("user19@example.test")) &&
		!bytes.Contains(r.body, []byte("user21@example.test")), detail(r))
	// GetUser id=1 (tenant field 2 + metadata).
	r = call("GetUser", varint(str(nil, 2, "acme"), 1, 1), auth)
	check("grpc_get_user1", r.status == "0" && bytes.Contains(r.body, []byte("User01")), detail(r))
	// Cross-tenant GetUser id=2 -> NOT_FOUND (5).
	r = call("GetUser", varint(nil, 1, 2), auth)
	check("grpc_cross_tenant_notfound5", r.status == "5", detail(r))
	// Auth: missing / wrong token -> UNAUTHENTICATED (16).
	r = call("ListUsers", listMsg, map[string]string{"X-Tenant-Id": "acme"})
	check("grpc_no_auth_16", r.status == "16", detail(r))
	r = call("ListUsers", listMsg, map[string]string{
		"Authorization": "Bearer wrong-token", "X-Tenant-Id": "acme"})
	check("grpc_wrong_token_16", r.status == "16", detail(r))
	// Missing tenant everywhere -> INVALID_ARGUMENT (3).
	r = call("ListUsers", listMsg, map[string]string{"Authorization": "Bearer svc-token-2026"})
	check("grpc_missing_tenant_3", r.status == "3", detail(r))
	// Unknown method: auth first (16 without token), then 12 with token.
	r = call("NoSuchMethod", nil, map[string]string{"X-Tenant-Id": "acme"})
	check("grpc_unknown_method_no_auth_16", r.status == "16", detail(r))
	r = call("NoSuchMethod", nil, auth)
	check("grpc_unknown_method_auth_12", r.status == "12", detail(r))
	// Metadata propagation: x-request-id echoed, generated when absent,
	// x-tenant-id echoed (initial or trailing metadata).
	rid := "grpc-req-" + suffix
	withRID := map[string]string{"Authorization": "Bearer svc-token-2026",
		"X-Tenant-Id": "acme", "X-Request-Id": rid}
	r = call("ListUsers", listMsg, withRID)
	check("grpc_request_id_echoed", r.status == "0" && metaVal(r, "X-Request-Id") == rid,
		"got="+metaVal(r, "X-Request-Id"))
	r = call("ListUsers", listMsg, auth)
	check("grpc_request_id_generated", r.status == "0" && metaVal(r, "X-Request-Id") != "",
		"got="+metaVal(r, "X-Request-Id"))
	check("grpc_tenant_metadata_echoed", metaVal(r, "X-Tenant-Id") == "acme",
		"got="+metaVal(r, "X-Tenant-Id"))
	// Cursor tamper: flipped server cursor and hand-crafted unsigned
	// cursor both -> INVALID_ARGUMENT (3).
	r = call("ListUsers", varint(nil, 2, 5), auth)
	nextCursor := ""
	if f := pbFields(r.body)[2]; len(f) > 0 {
		nextCursor = string(f[0])
	}
	flipped := ""
	if len(nextCursor) > 4 {
		b := []byte(nextCursor)
		if b[len(b)/2] == 'A' {
			b[len(b)/2] = 'B'
		} else {
			b[len(b)/2] = 'A'
		}
		flipped = string(b)
	}
	crafted := base64.RawURLEncoding.EncodeToString([]byte("u:5"))
	r1 := call("ListUsers", str(varint(nil, 2, 5), 1, flipped), auth)
	r2 := call("ListUsers", str(varint(nil, 2, 5), 1, crafted), auth)
	check("grpc_cursor_tamper_3", nextCursor != "" && flipped != nextCursor &&
		r1.status == "3" && r2.status == "3",
		fmt.Sprintf("cursor=%q flipped_status=%s crafted_status=%s", nextCursor, r1.status, r2.status))
	// CreateUser + idempotent replay + conflict.
	email := "grpc-" + suffix + "@example.test"
	create := str(str(str(nil, 1, "Grpc Nia"), 2, email), 4, "grpc-k-"+suffix)
	r = call("CreateUser", create, auth)
	check("grpc_create", r.status == "0" && bytes.Contains(r.body, []byte(email)), detail(r))
	createdBody := r.body
	r = call("CreateUser", create, auth)
	check("grpc_create_replay_same", r.status == "0" && bytes.Equal(r.body, createdBody), detail(r))
	conflict := str(str(str(nil, 1, "Other"), 2, "grpc-other-"+suffix+"@example.test"), 4, "grpc-k-"+suffix)
	r = call("CreateUser", conflict, auth)
	check("grpc_create_conflict_6", r.status == "6", detail(r))
	// Deactivate the created user; still gettable as inactive.
	var uid uint64
	if f := pbFields(createdBody)[1]; len(f) > 0 && len(f[0]) == 8 {
		uid = binary.LittleEndian.Uint64(f[0])
	}
	r = call("DeactivateUser", varint(nil, 1, uid), auth)
	deactOK := r.status == "0" && bytes.Contains(r.body, []byte("inactive"))
	r = call("GetUser", varint(nil, 1, uid), auth)
	check("grpc_deactivate_and_get_inactive", uid > 25 && deactOK &&
		r.status == "0" && bytes.Contains(r.body, []byte("inactive")),
		fmt.Sprintf("uid=%d %s", uid, detail(r)))

	if fails > 0 {
		fmt.Printf("GRPC RESULT FAIL %d/%d\n", total-fails, total)
		os.Exit(1)
	}
	fmt.Printf("GRPC RESULT PASS %d/%d\n", total, total)
}
