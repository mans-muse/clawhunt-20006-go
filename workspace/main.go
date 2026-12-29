package main

// Initial (defective) workspace: pre-migration REST service.
// Known migration gaps are described in instruction.md; do not ship as-is.

import (
	"encoding/json"
	"fmt"
	"net/http"
	"os"
	"sort"
	"strconv"
	"strings"
	"sync"
)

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
}

func newStore() *store {
	s := &store{users: map[int64]*User{}, nextID: 26}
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

func main() {
	s := newStore()
	mux := http.NewServeMux()
	mux.HandleFunc("/healthz", func(w http.ResponseWriter, r *http.Request) {
		writeJSON(w, 200, map[string]string{"status": "ok", "version": "v1"})
	})
	mux.HandleFunc("/v1/users", func(w http.ResponseWriter, r *http.Request) {
		s.mu.Lock()
		defer s.mu.Unlock()
		if r.Method == http.MethodPost {
			var body struct{ Name, Email string }
			json.NewDecoder(r.Body).Decode(&body)
			u := &User{ID: s.nextID, Name: body.Name, Email: body.Email,
				Tenant: r.Header.Get("X-Tenant-Id"), Status: "active"}
			s.nextID++
			s.users[u.ID] = u
			writeJSON(w, 201, u)
			return
		}
		// Legacy offset pagination for every caller; cursor/limit ignored,
		// no auth check, all tenants mixed together.
		var all []User
		for _, u := range s.users {
			all = append(all, *u)
		}
		sort.Slice(all, func(i, j int) bool { return all[i].ID < all[j].ID })
		page, _ := strconv.Atoi(r.URL.Query().Get("page"))
		if page < 1 {
			page = 1
		}
		size, _ := strconv.Atoi(r.URL.Query().Get("page_size"))
		if size < 1 {
			size = 10
		}
		start := (page - 1) * size
		if start > len(all) {
			start = len(all)
		}
		end := start + size
		if end > len(all) {
			end = len(all)
		}
		writeJSON(w, 200, map[string]any{"items": all[start:end], "total": len(all), "page": page, "page_size": size})
	})
	mux.HandleFunc("/v1/users/", func(w http.ResponseWriter, r *http.Request) {
		rest := strings.TrimPrefix(r.URL.Path, "/v1/users/")
		parts := strings.Split(rest, "/")
		id, err := strconv.ParseInt(parts[0], 10, 64)
		s.mu.Lock()
		defer s.mu.Unlock()
		u, exists := s.users[id]
		if err != nil || !exists {
			writeJSON(w, 404, map[string]string{"error": "not found"})
			return
		}
		if len(parts) == 2 && parts[1] == "deactivate" && r.Method == http.MethodPost {
			u.Status = "inactive"
		}
		writeJSON(w, 200, u)
	})
	port := os.Getenv("PORT")
	if port == "" {
		port = "8080"
	}
	http.ListenAndServe(":"+port, mux)
}
