package acl

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/rest-sh/restish/v2/config"
)

func TestExpand(t *testing.T) {
	lookup := func(name string) (string, bool) {
		switch name {
		case "UCID":
			return "u-123", true
		case "TOKEN":
			return "tok", true
		}
		return "", false
	}
	cases := []struct {
		name, in, want string
		identity       string
		missingEnv     string
		wantErr        bool
	}{
		{name: "plain", in: "hello", want: "hello"},
		{name: "env", in: "x-${UCID}", want: "x-u-123"},
		{name: "identity", in: "${identity}", identity: "u-9", want: "u-9"},
		{name: "default", in: "${MISSING:-def}", want: "def"},
		{name: "escape", in: "$${UCID}", want: "${UCID}"},
		{name: "missing empty", in: "x-${MISSING}-y", want: "x--y"},
		{name: "missing fail", in: "x-${MISSING}", missingEnv: "fail", wantErr: true},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			got, err := Expand(c.in, lookup, c.identity, c.missingEnv)
			if c.wantErr {
				if err == nil {
					t.Fatalf("want error, got %q", got)
				}
				return
			}
			if err != nil {
				t.Fatalf("unexpected error: %v", err)
			}
			if got != c.want {
				t.Fatalf("got %q, want %q", got, c.want)
			}
		})
	}
}

func TestReferencedVars(t *testing.T) {
	got := ReferencedVars("${UCID} ${identity} ${TOKEN:-x}")
	want := map[string]bool{"UCID": true, "TOKEN": true}
	if len(got) != len(want) {
		t.Fatalf("got %v, want %v", got, want)
	}
	for _, v := range got {
		if !want[v] {
			t.Fatalf("unexpected var %q", v)
		}
	}
}

func TestVisibilityDecisions(t *testing.T) {
	v := &Visibility{
		APIs:       map[string]bool{"trade-cost": true, "warehouse": true},
		Operations: map[string]map[string]bool{"trade-cost": {"getOrder": true}},
	}
	if !v.AllowsAPI("trade-cost") {
		t.Fatal("trade-cost should be allowed")
	}
	if v.AllowsAPI("hidden") {
		t.Fatal("hidden should be denied")
	}
	if !v.AllowsOperation("trade-cost", "getOrder") {
		t.Fatal("getOrder should be allowed")
	}
	if v.AllowsOperation("trade-cost", "deleteOrder") {
		t.Fatal("deleteOrder should be denied")
	}
	if v.AllowsOperation("hidden", "getOrder") {
		t.Fatal("hidden API operation should be denied")
	}
}

func TestLoaderSuccessAndCache(t *testing.T) {
	var hits int
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits++
		if r.Header.Get("X-UCID") != "u-123" {
			t.Errorf("X-UCID = %q", r.Header.Get("X-UCID"))
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{
			"subject": "u-123",
			"apis":    []string{"trade-cost"},
			"operations": map[string][]string{
				"trade-cost": {"getOrder"},
			},
			"capabilities": map[string]bool{"manage_apis": false},
			"revision":     "42",
		})
	}))
	defer srv.Close()

	dir := t.TempDir()
	cfg := config.ACLConfig{
		Enabled:  true,
		Identity: "${UCID}",
		Request: config.ACLRequestConfig{
			Method:  "POST",
			URL:     srv.URL,
			Headers: map[string]string{"X-UCID": "${identity}"},
			Body:    map[string]any{"subject": "${identity}"},
		},
	}
	l, err := NewLoader(cfg, filepath.Join(dir, "cache"))
	if err != nil {
		t.Fatal(err)
	}
	l.SetLookup(func(name string) (string, bool) {
		if name == "UCID" {
			return "u-123", true
		}
		return "", false
	})

	id, err := l.ResolveIdentity()
	if err != nil || id != "u-123" {
		t.Fatalf("identity = %q, err=%v", id, err)
	}

	r1 := l.Load(context.Background(), id)
	if r1.Err != nil || r1.V == nil {
		t.Fatalf("first load: err=%v v=%v", r1.Err, r1.V)
	}
	if !r1.V.AllowsAPI("trade-cost") {
		t.Fatal("trade-cost should be visible")
	}
	if hits != 1 {
		t.Fatalf("hits = %d, want 1", hits)
	}

	r2 := l.Load(context.Background(), id)
	if r2.Err != nil || r2.V == nil {
		t.Fatalf("second load failed")
	}
	if hits != 1 {
		t.Fatalf("second load hit RPC %d times, want cached", hits)
	}

	// A fresh loader (new process) should read the disk cache.
	l2, _ := NewLoader(cfg, filepath.Join(dir, "cache"))
	l2.SetLookup(l.lookup)
	r3 := l2.Load(context.Background(), id)
	if r3.Err != nil || r3.V == nil || hits != 1 {
		t.Fatalf("disk cache load: err=%v v=%v hits=%d", r3.Err, r3.V, hits)
	}
}

func TestLoaderFailureNegativeCache(t *testing.T) {
	var hits int
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits++
		http.Error(w, "boom", http.StatusInternalServerError)
	}))
	defer srv.Close()

	cfg := config.ACLConfig{
		Enabled:  true,
		Identity: "${UCID}",
		Request:  config.ACLRequestConfig{URL: srv.URL},
	}
	l, _ := NewLoader(cfg, "")
	l.SetLookup(func(name string) (string, bool) { return "u-1", true })

	r := l.Load(context.Background(), "u-1")
	if r.Err == nil {
		t.Fatal("want error on failed RPC with no cache")
	}
	if hits != 1 {
		t.Fatalf("hits = %d", hits)
	}
	// Negative cache should suppress a second RPC within the negative TTL.
	_ = l.Load(context.Background(), "u-1")
	if hits != 1 {
		t.Fatalf("negative cache missed: hits=%d", hits)
	}
}

func TestLoaderStaleOnFailure(t *testing.T) {
	var fail bool
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if fail {
			http.Error(w, "down", http.StatusServiceUnavailable)
			return
		}
		_ = json.NewEncoder(w).Encode(map[string]any{
			"apis": []string{"trade-cost"},
		})
	}))
	defer srv.Close()

	dir := t.TempDir()
	cfg := config.ACLConfig{
		Enabled: true,
		Request: config.ACLRequestConfig{URL: srv.URL},
		Cache:   config.ACLCacheConfig{TTL: "50ms", MaxStale: "1h"},
	}
	l, _ := NewLoader(cfg, filepath.Join(dir, "cache"))
	l.SetLookup(func(name string) (string, bool) { return "u-1", true })
	l.SetNow(func() time.Time { return time.Now() })

	if r := l.Load(context.Background(), "u-1"); r.Err != nil || r.V == nil {
		t.Fatalf("initial load failed: %v", r.Err)
	}
	time.Sleep(60 * time.Millisecond)
	fail = true
	r := l.Load(context.Background(), "u-1")
	if r.Err != nil {
		t.Fatalf("expected stale fallback, got error: %v", r.Err)
	}
	if !r.Stale {
		t.Fatal("expected stale result")
	}
	if !r.V.AllowsAPI("trade-cost") {
		t.Fatal("stale result should retain visibility")
	}
}

func TestResolveIdentityMissingEnv(t *testing.T) {
	cfg := config.ACLConfig{Identity: "${NO_SUCH_VAR}"}
	l, _ := NewLoader(cfg, "")
	l.SetLookup(func(name string) (string, bool) { return "", false })
	id, err := l.ResolveIdentity()
	if err != nil {
		t.Fatalf("err = %v", err)
	}
	if id != "" {
		t.Fatalf("identity = %q, want empty", id)
	}
}

func TestDiskCacheDirHonorsEnvIsolation(t *testing.T) {
	dir := t.TempDir()
	cfg := config.ACLConfig{Enabled: true, Request: config.ACLRequestConfig{URL: "http://example.com"}, Cache: config.ACLCacheConfig{KeyPrefix: "a"}}
	l, _ := NewLoader(cfg, dir)
	k1 := l.cacheKey("u-1")
	k2 := l.cacheKey("u-2")
	if k1 == k2 {
		t.Fatal("different identities must produce different cache keys")
	}
	_ = os.RemoveAll(filepath.Join(dir, "acl"))
}
