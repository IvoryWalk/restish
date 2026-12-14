package acl

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/rest-sh/restish/v2/config"
)

// newRefreshTestLoader builds a Loader backed by a test HTTP server with
// controllable subject/policy handlers and a fixed (advanceable) clock.
func newRefreshTestLoader(t *testing.T, subjectHandler, policyHandler http.HandlerFunc) (*Loader, *time.Time) {
	t.Helper()
	mux := http.NewServeMux()
	mux.HandleFunc("/roles", subjectHandler)
	mux.HandleFunc("/policy", policyHandler)
	srv := httptest.NewServer(mux)
	t.Cleanup(srv.Close)

	cfg := config.ACLConfig{
		Request: config.ACLRequestConfig{Method: "GET", URL: srv.URL + "/roles"},
		Policy:  config.ACLRequestConfig{Method: "GET", URL: srv.URL + "/policy"},
		Cache: config.ACLCacheConfig{
			TTL:         "2m",
			PolicyTTL:   "5m",
			NegativeTTL: "30s",
			MaxStale:    "5m",
		},
	}
	l, err := NewLoader(cfg, t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	clock := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	l.SetNow(func() time.Time { return clock })
	l.SetClient(srv.Client())
	return l, &clock
}

func fixedSubjectHandler() http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{
			"subject":      "u-1",
			"roles":        []string{"Admin"},
			"capabilities": map[string]bool{},
		})
	}
}

// TestPolicyRefreshOnExpiry verifies the fixed semantics: an expired policy
// entry (past TTL) is re-fetched immediately, even while still inside the
// max_stale window (which previously served stale data without refreshing).
func TestPolicyRefreshOnExpiry(t *testing.T) {
	revision := "1"
	policyCalls := 0
	policyHandler := func(w http.ResponseWriter, r *http.Request) {
		policyCalls++
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{
			"revision": revision,
			"roles":    map[string][]string{"Admin": {"perm-a"}},
		})
	}

	l, clock := newRefreshTestLoader(t, fixedSubjectHandler(), policyHandler)

	// ① first load fetches revision 1
	res := l.Load(context.Background(), "u-1")
	if res.Err != nil {
		t.Fatal(res.Err)
	}
	if got := res.Res.Policy.Revision; got != "1" {
		t.Fatalf("first load revision = %q, want 1", got)
	}
	callsAfterFirst := policyCalls

	// ② +4m (within 5m TTL) → served from cache, no re-fetch
	*clock = (*clock).Add(4 * time.Minute)
	revision = "2"
	res = l.Load(context.Background(), "u-1")
	if got := res.Res.Policy.Revision; got != "1" {
		t.Fatalf("+4m revision = %q, want cached 1", got)
	}
	if policyCalls != callsAfterFirst {
		t.Fatalf("+4m should not re-fetch (calls %d -> %d)", callsAfterFirst, policyCalls)
	}

	// ③ +6m (past 5m TTL, still within 5m max_stale) → must re-fetch revision 2
	*clock = (*clock).Add(2 * time.Minute)
	res = l.Load(context.Background(), "u-1")
	if got := res.Res.Policy.Revision; got != "2" {
		t.Fatalf("+6m revision = %q, want refreshed 2 (expired entry must re-fetch)", got)
	}
	if policyCalls == callsAfterFirst {
		t.Fatalf("+6m should re-fetch after TTL expiry (calls unchanged at %d)", policyCalls)
	}
}

// TestPolicyStaleFallbackOnFetchError verifies stale is still served when a
// re-fetch fails, but only within the max_stale window.
func TestPolicyStaleFallbackOnFetchError(t *testing.T) {
	fail := false
	policyCalls := 0
	policyHandler := func(w http.ResponseWriter, r *http.Request) {
		policyCalls++
		if fail {
			http.Error(w, "boom", http.StatusInternalServerError)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{
			"revision": "1",
			"roles":    map[string][]string{"Admin": {"perm-a"}},
		})
	}

	l, clock := newRefreshTestLoader(t, fixedSubjectHandler(), policyHandler)

	// first load caches revision 1 (expires +5m)
	res := l.Load(context.Background(), "u-1")
	if res.Err != nil {
		t.Fatal(res.Err)
	}

	// +6m (expired) with upstream failing → fall back to stale, no error
	*clock = (*clock).Add(6 * time.Minute)
	fail = true
	res = l.Load(context.Background(), "u-1")
	if res.Err != nil {
		t.Fatalf("expected stale fallback, got error: %v", res.Err)
	}
	if !res.Stale {
		t.Fatalf("expected stale result, got fresh")
	}
	if got := res.Res.Policy.Revision; got != "1" {
		t.Fatalf("stale revision = %q, want 1", got)
	}
}

// TestPolicyExpiredBeyondStaleWithError verifies that beyond max_stale, a
// failed re-fetch surfaces the error instead of silently serving stale data.
func TestPolicyExpiredBeyondStaleWithError(t *testing.T) {
	fail := false
	policyHandler := func(w http.ResponseWriter, r *http.Request) {
		if fail {
			http.Error(w, "boom", http.StatusInternalServerError)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{
			"revision": "1",
			"roles":    map[string][]string{"Admin": {"perm-a"}},
		})
	}

	l, clock := newRefreshTestLoader(t, fixedSubjectHandler(), policyHandler)

	if res := l.Load(context.Background(), "u-1"); res.Err != nil {
		t.Fatal(res.Err)
	}

	// +11m (TTL 5m + max_stale 5m = 10m exceeded) with upstream failing
	*clock = (*clock).Add(11 * time.Minute)
	fail = true
	res := l.Load(context.Background(), "u-1")
	if res.Err == nil {
		t.Fatalf("expected error beyond max_stale, got nil")
	}
}
