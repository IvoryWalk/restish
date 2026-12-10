package acl

import (
	"context"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/rest-sh/restish/v2/config"
)

// TestCommonHeadersMergedAndOverridden verifies acl.headers are applied to both
// endpoints and that endpoint-specific headers win on a name collision.
func TestCommonHeadersMergedAndOverridden(t *testing.T) {
	t.Setenv("UCID", "u-1")
	t.Setenv("GLOBAL_TOKEN", "global-value")

	var rolesHdr, policyHdr http.Header
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/roles" {
			rolesHdr = r.Header.Clone()
			_, _ = w.Write([]byte(`{"roles":[]}`))
			return
		}
		policyHdr = r.Header.Clone()
		_, _ = w.Write([]byte(`{"roles":{}}`))
	}))
	t.Cleanup(srv.Close)

	cfg := config.ACLConfig{
		Enabled:  true,
		Identity: "${UCID}",
		Headers: map[string]string{
			"X-Global":    "${GLOBAL_TOKEN}",
			"X-Overridden": "common",
		},
		Request: config.ACLRequestConfig{
			URL: srv.URL + "/roles",
			Headers: map[string]string{
				"X-Overridden": "roles",
			},
		},
		Policy: config.ACLRequestConfig{URL: srv.URL + "/policy"},
	}
	l, _ := NewLoader(cfg, "")
	res := l.Load(context.Background(), "u-1")
	if res.Err != nil {
		t.Fatalf("load: %v", res.Err)
	}
	if rolesHdr == nil || policyHdr == nil {
		t.Fatal("both endpoints must be called")
	}
	// Common header reaches both endpoints.
	if got := rolesHdr.Get("X-Global"); got != "global-value" {
		t.Errorf("roles X-Global = %q", got)
	}
	if got := policyHdr.Get("X-Global"); got != "global-value" {
		t.Errorf("policy X-Global = %q", got)
	}
	// Endpoint override wins only on /roles; /policy keeps the common value.
	if got := rolesHdr.Get("X-Overridden"); got != "roles" {
		t.Errorf("roles X-Overridden = %q, want roles", got)
	}
	if got := policyHdr.Get("X-Overridden"); got != "common" {
		t.Errorf("policy X-Overridden = %q, want common", got)
	}
}

// TestSignerInjectsDynamicHeaders verifies the external signer is invoked per
// request, receives the request context on stdin, and its returned headers are
// applied (including deletion via null).
func TestSignerInjectsDynamicHeaders(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("signer test uses a shell script")
	}
	dir := t.TempDir()
	script := filepath.Join(dir, "sign.sh")
	// Write a marker of the incoming method/path to a file and return headers.
	body := `#!/bin/sh
cat >> "` + dir + `/signer-input.json"
echo >> "` + dir + `/signer-input.json"
printf '%s' '{"headers":{"X-Timestamp":"1796000000","X-Signature":"sig-abc","X-Global":null}}'
`
	if err := os.WriteFile(script, []byte(body), 0o755); err != nil {
		t.Fatal(err)
	}

	t.Setenv("UCID", "u-9")
	var got http.Header
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		got = r.Header.Clone()
		if r.URL.Path == "/roles" {
			_, _ = w.Write([]byte(`{"roles":[]}`))
		} else {
			_, _ = w.Write([]byte(`{"roles":{}}`))
		}
	}))
	t.Cleanup(srv.Close)

	cfg := config.ACLConfig{
		Enabled:  true,
		Identity: "${UCID}",
		Headers:  map[string]string{"X-Global": "base"},
		Signer:   config.ACLSignerConfig{Command: script, Timeout: "3s"},
		Request:  config.ACLRequestConfig{URL: srv.URL + "/roles"},
		Policy:   config.ACLRequestConfig{URL: srv.URL + "/policy"},
	}
	l, _ := NewLoader(cfg, "")
	res := l.Load(context.Background(), "u-9")
	if res.Err != nil {
		t.Fatalf("load: %v", res.Err)
	}

	input, err := os.ReadFile(filepath.Join(dir, "signer-input.json"))
	if err != nil {
		t.Fatalf("signer was not invoked: %v", err)
	}
	if !strings.Contains(string(input), `"method":"GET"`) || !strings.Contains(string(input), `"identity":"u-9"`) {
		t.Errorf("signer input missing context: %s", input)
	}
	if !strings.Contains(string(input), `"path":"/roles"`) || !strings.Contains(string(input), `"path":"/policy"`) {
		t.Errorf("signer should run for both endpoints: %s", input)
	}
	// The signer output is applied to the last request (policy, since both share
	// the same handler; we assert it on whichever header was captured).
	if got == nil {
		t.Fatal("no request captured")
	}
	if got.Get("X-Timestamp") != "1796000000" || got.Get("X-Signature") != "sig-abc" {
		t.Errorf("dynamic headers not applied: %v", got)
	}
	if _, ok := got["X-Global"]; ok {
		t.Error("signer null value should delete X-Global")
	}
}
