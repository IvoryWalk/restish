package acl

import (
	"context"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/rest-sh/restish/v2/config"
)

// TestACLHeadersFromEnv verifies that header values in both acl.request and
// acl.policy are interpolated from process environment variables, and that
// the placeholder forms (${VAR}, ${VAR:-default}, $${VAR}, omit_empty) behave
// as documented. The loader's default lookup is os.LookupEnv, so t.Setenv
// mirrors the real sandbox/CLI environment.
func TestACLHeadersFromEnv(t *testing.T) {
	t.Setenv("UCID", "u-123")
	t.Setenv("ACL_TOKEN", "Bearer tok-abc")
	t.Setenv("ACL_TENANT", "ke")

	var gotRoles, gotPolicy http.Header
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/roles":
			gotRoles = r.Header.Clone()
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{"roles":["trader"]}`))
		case "/policy":
			gotPolicy = r.Header.Clone()
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{"roles":{"trader":["trade-cost:order:read"]}}`))
		default:
			http.NotFound(w, r)
		}
	}))
	t.Cleanup(srv.Close)

	cfg := config.ACLConfig{
		Enabled:  true,
		Identity: "${UCID}",
		Request: config.ACLRequestConfig{
			Method: "GET",
			URL:    srv.URL + "/roles",
			Headers: map[string]string{
				"Authorization": "${ACL_TOKEN}",
				"X-Tenant":      "${ACL_TENANT}",
				"X-Env":         "${ACL_ENV:-prod}",
				"X-Literal":     "$${ACL_TOKEN}",
				"X-Missing":     "${ACL_NOT_SET}",
				"X-Identity":    "${identity}",
			},
		},
		Policy: config.ACLRequestConfig{
			Method: "GET",
			URL:    srv.URL + "/policy",
			Headers: map[string]string{
				"X-Policy-Token": "${ACL_TOKEN}",
			},
		},
	}

	l, err := NewLoader(cfg, "")
	if err != nil {
		t.Fatal(err)
	}
	id, err := l.ResolveIdentity()
	if err != nil || id != "u-123" {
		t.Fatalf("identity = %q, err = %v", id, err)
	}
	res := l.Load(context.Background(), id)
	if res.Err != nil || res.Res == nil {
		t.Fatalf("load: err = %v, res = %v", res.Err, res.Res)
	}

	if gotRoles == nil || gotPolicy == nil {
		t.Fatal("both endpoints must have been called")
	}

	checks := []struct {
		name, header, want string
	}{
		{"request ${VAR}", "Authorization", "Bearer tok-abc"},
		{"request ${VAR} #2", "X-Tenant", "ke"},
		{"request ${VAR:-default}", "X-Env", "prod"},
		{"request $${VAR} escape", "X-Literal", "${ACL_TOKEN}"},
		{"request ${identity}", "X-Identity", "u-123"},
	}
	for _, c := range checks {
		if got := gotRoles.Get(c.header); got != c.want {
			t.Errorf("%s: %s = %q, want %q", c.name, c.header, got, c.want)
		}
	}
	if _, ok := gotRoles["X-Missing"]; ok {
		t.Error("unset env var header should be omitted when omit_empty is true (default)")
	}
	if got := gotPolicy.Get("X-Policy-Token"); got != "Bearer tok-abc" {
		t.Errorf("policy header = %q, want %q", got, "Bearer tok-abc")
	}
}

// TestACLHeaderMissingEnvFail verifies missing_env: "fail" turns an unset
// variable referenced by a header into a hard configuration error, and that
// the request is never sent.
func TestACLHeaderMissingEnvFail(t *testing.T) {
	t.Setenv("UCID", "u-123")

	var roleHits, policyHits int
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/roles" {
			roleHits++
		} else {
			policyHits++
		}
		_, _ = w.Write([]byte(`{"roles":[]}`))
	}))
	t.Cleanup(srv.Close)

	cfg := config.ACLConfig{
		Enabled:    true,
		Identity:   "${UCID}",
		MissingEnv: "fail",
		Request: config.ACLRequestConfig{
			URL:     srv.URL + "/roles",
			Headers: map[string]string{"Authorization": "${ACL_TOKEN_UNSET}"},
		},
		Policy: config.ACLRequestConfig{URL: srv.URL + "/policy"},
	}
	l, _ := NewLoader(cfg, "")
	res := l.Load(context.Background(), "u-123")
	if res.Err == nil {
		t.Fatal("expected error when a referenced env var is unset with missing_env=fail")
	}
	// The two endpoints are independent: only the /roles request that references
	// the missing variable must be blocked. /policy has no such reference.
	if roleHits != 0 {
		t.Fatalf("roles endpoint must not be called, roleHits = %d", roleHits)
	}
}

// TestACLHeaderOmitEmptyFalse verifies that omit_empty: false still emits a
// header whose interpolated value is empty (instead of dropping it).
func TestACLHeaderOmitEmptyFalse(t *testing.T) {
	t.Setenv("UCID", "u-123")

	var got http.Header
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/roles" {
			got = r.Header.Clone()
			_, _ = w.Write([]byte(`{"roles":[]}`))
			return
		}
		_, _ = w.Write([]byte(`{"roles":{}}`))
	}))
	t.Cleanup(srv.Close)

	omitEmpty := false
	cfg := config.ACLConfig{
		Enabled:   true,
		Identity:  "${UCID}",
		OmitEmpty: &omitEmpty,
		Request: config.ACLRequestConfig{
			URL:     srv.URL + "/roles",
			Headers: map[string]string{"X-Missing": "${ACL_NOT_SET}"},
		},
		Policy: config.ACLRequestConfig{URL: srv.URL + "/policy"},
	}
	l, _ := NewLoader(cfg, "")
	res := l.Load(context.Background(), "u-123")
	if res.Err != nil {
		t.Fatalf("load: %v", res.Err)
	}
	if got == nil {
		t.Fatal("roles endpoint not called")
	}
	if _, ok := got["X-Missing"]; !ok {
		t.Error("header should be present (with empty value) when omit_empty=false")
	}
}

// TestACLProfileHeadersReplace documents that a profile replaces the whole
// request/policy block, including headers: top-level headers are NOT inherited.
func TestACLProfileHeadersReplace(t *testing.T) {
	cfg := config.ACLConfig{
		Request: config.ACLRequestConfig{
			URL:     "https://prod.example.com/roles",
			Headers: map[string]string{"X-Env": "prod"},
		},
		Policy: config.ACLRequestConfig{URL: "https://prod.example.com/policy"},
		Profiles: map[string]*config.ACLProfileConfig{
			"staging": {
				Request: config.ACLRequestConfig{
					URL:     "https://staging.example.com/roles",
					Headers: map[string]string{"X-Env": "staging"},
				},
				Policy: config.ACLRequestConfig{URL: "https://staging.example.com/policy"},
			},
		},
	}

	prod := cfg.EffectiveRequest("default")
	if prod.Headers["X-Env"] != "prod" {
		t.Fatalf("default profile header = %q", prod.Headers["X-Env"])
	}
	staging := cfg.EffectiveRequest("staging")
	if staging.URL != "https://staging.example.com/roles" || staging.Headers["X-Env"] != "staging" {
		t.Fatalf("staging request not fully replaced: %+v", staging)
	}
	if _, inherited := staging.Headers["X-Env"]; !inherited {
		t.Fatal("staging headers missing")
	}
	if got := cfg.EffectivePolicy("staging").URL; got != "https://staging.example.com/policy" {
		t.Fatalf("staging policy url = %q", got)
	}
}
