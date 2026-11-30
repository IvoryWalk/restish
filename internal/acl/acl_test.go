package acl

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"testing"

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

func TestResolutionAllowsPerm(t *testing.T) {
	policy := &Policy{RolePerms: map[string]map[string]bool{
		"trader":  {"trade-cost:order:read": true},
		"auditor": {"trade-cost:order:list": true},
	}}
	subject := &Subject{Roles: []string{"trader"}}
	res := BuildResolution(subject, policy)

	if !res.AllowsPerm("trade-cost:order:read") {
		t.Fatal("read perm should be granted")
	}
	if res.AllowsPerm("trade-cost:order:write") {
		t.Fatal("write perm should not be granted")
	}
	if res.AllowsPerm("") {
		t.Fatal("empty perm must never be granted (deny-by-default)")
	}

	subject2 := &Subject{Roles: []string{"trader", "auditor"}}
	res2 := BuildResolution(subject2, policy)
	if !res2.AllowsPerm("trade-cost:order:list") {
		t.Fatal("auditor perm should be granted through role union")
	}
}

func TestResolutionWildcards(t *testing.T) {
	policy := &Policy{RolePerms: map[string]map[string]bool{
		"admin":  {"*": true},
		"domain": {"trade-cost:*": true},
	}}
	admin := BuildResolution(&Subject{Roles: []string{"admin"}}, policy)
	if !admin.AllowsPerm("anything:at:all") {
		t.Fatal("admin * wildcard should grant everything")
	}
	if admin.AllowsPerm("") {
		t.Fatal("empty perm must still be denied")
	}

	domain := BuildResolution(&Subject{Roles: []string{"domain"}}, policy)
	if !domain.AllowsPerm("trade-cost:order:read") {
		t.Fatal("trade-cost:* wildcard should grant any perm under trade-cost")
	}
	if domain.AllowsPerm("warehouse:stock:read") {
		t.Fatal("trade-cost:* wildcard must not grant other domains")
	}
}

func twoEndpoints(t *testing.T) (rolesURL, policyURL string) {
	mux := http.NewServeMux()
	mux.HandleFunc("/roles", func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Query().Get("ucid") != "u-123" {
			t.Errorf("ucid = %q", r.URL.Query().Get("ucid"))
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{
			"subject": "u-123",
			"roles":   []string{"trader"},
			"capabilities": map[string]bool{
				"manage_apis": false, "admin": false, "write": true,
			},
		})
	})
	mux.HandleFunc("/policy", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{
			"revision": "r42",
			"roles": map[string][]string{
				"trader": {"trade-cost:order:read"},
			},
		})
	})
	srv := httptest.NewServer(mux)
	t.Cleanup(srv.Close)
	return srv.URL + "/roles", srv.URL + "/policy"
}

func TestLoaderSuccessAndCache(t *testing.T) {
	rolesURL, policyURL := twoEndpoints(t)
	dir := t.TempDir()
	cfg := config.ACLConfig{
		Enabled:  true,
		Identity: "${UCID}",
		Request:  config.ACLRequestConfig{Method: "GET", URL: rolesURL, Query: map[string]string{"ucid": "${identity}"}},
		Policy:   config.ACLRequestConfig{Method: "GET", URL: policyURL},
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
	if r1.Err != nil || r1.Res == nil {
		t.Fatalf("first load: err=%v res=%v", r1.Err, r1.Res)
	}
	if !r1.Res.AllowsPerm("trade-cost:order:read") {
		t.Fatal("read perm should be granted")
	}
	if r1.Res.Subject == nil || len(r1.Res.Subject.Roles) != 1 || r1.Res.Subject.Roles[0] != "trader" {
		t.Fatal("subject roles not parsed")
	}

	r2 := l.Load(context.Background(), id)
	if r2.Err != nil || r2.Res == nil {
		t.Fatalf("second load failed")
	}

	l2, _ := NewLoader(cfg, filepath.Join(dir, "cache"))
	l2.SetLookup(l.lookup)
	r3 := l2.Load(context.Background(), id)
	if r3.Err != nil || r3.Res == nil {
		t.Fatalf("disk cache load: err=%v res=%v", r3.Err, r3.Res)
	}
	if !r3.Res.AllowsPerm("trade-cost:order:read") {
		t.Fatal("disk-cached policy/roles should still grant the perm")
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
		Policy:   config.ACLRequestConfig{URL: srv.URL},
	}
	l, _ := NewLoader(cfg, "")
	l.SetLookup(func(name string) (string, bool) { return "u-1", true })

	r := l.Load(context.Background(), "u-1")
	if r.Err == nil {
		t.Fatal("want error on failed RPC with no cache")
	}
	if hits < 2 {
		t.Fatalf("expected subject+policy fetches, hits=%d", hits)
	}
	_ = l.Load(context.Background(), "u-1")
	if hits != 2 {
		t.Fatalf("negative cache missed: hits=%d", hits)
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

func TestCacheKeysIsolateIdentityAndKind(t *testing.T) {
	cfg := config.ACLConfig{
		Enabled: true,
		Request: config.ACLRequestConfig{URL: "http://example.com/roles"},
		Policy:  config.ACLRequestConfig{URL: "http://example.com/policy"},
		Cache:   config.ACLCacheConfig{KeyPrefix: "a"},
	}
	l, _ := NewLoader(cfg, "")
	if l.subjectCacheKey("u-1") == l.subjectCacheKey("u-2") {
		t.Fatal("different identities must produce different subject keys")
	}
	if l.subjectCacheKey("u-1") == l.policyCacheKey() {
		t.Fatal("subject and policy keys must differ")
	}
}

func TestCacheKeyIsolatesEnvironmentTemplates(t *testing.T) {
	cfg := config.ACLConfig{
		Enabled: true,
		Request: config.ACLRequestConfig{URL: "${ACL_BASE}/roles"},
		Policy:  config.ACLRequestConfig{URL: "${ACL_BASE}/policy"},
		Cache:   config.ACLCacheConfig{KeyPrefix: "a"},
	}
	l, _ := NewLoader(cfg, "")
	l.SetLookup(func(name string) (string, bool) {
		if name == "ACL_BASE" {
			return "http://staging.example.com", true
		}
		return "", false
	})
	stagingKey := l.subjectCacheKey("u-1")

	l.SetLookup(func(name string) (string, bool) {
		if name == "ACL_BASE" {
			return "http://prod.example.com", true
		}
		return "", false
	})
	prodKey := l.subjectCacheKey("u-1")

	if stagingKey == prodKey {
		t.Fatal("different interpolated endpoints must produce different cache keys")
	}
}
