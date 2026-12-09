package cli

import (
	"testing"
	"time"

	"github.com/rest-sh/restish/v2/config"
	"github.com/rest-sh/restish/v2/internal/acl"
	"github.com/rest-sh/restish/v2/internal/spec"
	"github.com/spf13/cobra"
)

func enabledACLCfg() config.ACLConfig {
	return config.ACLConfig{
		Enabled: true,
		Request: config.ACLRequestConfig{URL: "https://policy.example.com/roles"},
		Policy:  config.ACLRequestConfig{URL: "https://policy.example.com/policy"},
	}
}

func aclTestCLI(aclCfg config.ACLConfig) *CLI {
	return &CLI{cfg: &config.Config{ACL: aclCfg}}
}

func traderResolution() *acl.Resolution {
	return acl.BuildResolution(
		&acl.Subject{Roles: []string{"trader"}},
		&acl.Policy{RolePerms: map[string]map[string]bool{
			"trader": {"trade-cost:order:read": true},
		}},
	)
}

func TestIsWriteMethod(t *testing.T) {
	writes := []string{"POST", "PUT", "PATCH", "DELETE", "post"}
	reads := []string{"GET", "HEAD", "OPTIONS"}
	for _, m := range writes {
		if !isWriteMethod(m) {
			t.Errorf("%s should be a write method", m)
		}
	}
	for _, m := range reads {
		if isWriteMethod(m) {
			t.Errorf("%s should be a read method", m)
		}
	}
}

func TestACLDisabledIsNoop(t *testing.T) {
	c := aclTestCLI(config.ACLConfig{})
	if c.aclEnabled() {
		t.Fatal("should be disabled")
	}
	if !c.aclAllowsPerm("anything") {
		t.Fatal("disabled ACL should allow everything")
	}
	if err := c.aclEnforce("svc", "POST", "", nil); err != nil {
		t.Fatalf("disabled ACL should not deny: %v", err)
	}
}

func TestACLEnabledRequiresBothEndpoints(t *testing.T) {
	c := aclTestCLI(config.ACLConfig{Enabled: true, Request: config.ACLRequestConfig{URL: "https://x/roles"}})
	if c.aclEnabled() {
		t.Fatal("missing policy endpoint should disable the feature")
	}
}

func TestACLCacheDirPrecedence(t *testing.T) {
	// 1. explicit acl.cache.dir wins, with ${VAR} interpolation
	t.Setenv("ACL_CACHE_DIR", "/tmp/acl-explicit")
	cfg := enabledACLCfg()
	cfg.Cache.Dir = "${ACL_CACHE_DIR}"
	c := aclTestCLI(cfg)
	if got := c.aclCacheDir(); got != "/tmp/acl-explicit" {
		t.Fatalf("explicit dir should win, got %q", got)
	}

	// 2. ${TMPDIR} interpolation inside the explicit dir
	t.Setenv("TMPDIR", "/tmp/sandbox/run-1/tmp")
	cfg2 := enabledACLCfg()
	cfg2.Cache.Dir = "${TMPDIR}/restish-acl"
	c2 := aclTestCLI(cfg2)
	if got := c2.aclCacheDir(); got != "/tmp/sandbox/run-1/tmp/restish-acl" {
		t.Fatalf("${TMPDIR} interpolation failed, got %q", got)
	}

	// 3. no explicit dir → /tmp/sh-cache-{identity}
	cfg3 := enabledACLCfg()
	cfg3.Identity = "${UCID}"
	t.Setenv("UCID", "u-123")
	c3 := aclTestCLI(cfg3)
	if got := c3.aclCacheDir(); got != "/tmp/sh-cache-u-123" {
		t.Fatalf("default should be /tmp/sh-cache-{identity}, got %q", got)
	}

	// 4. empty identity → /tmp/sh-cache-anonymous
	cfg4 := enabledACLCfg()
	t.Setenv("UCID", "")
	c4 := aclTestCLI(cfg4)
	if got := c4.aclCacheDir(); got != "/tmp/sh-cache-anonymous" {
		t.Fatalf("empty identity should default to anonymous, got %q", got)
	}
}

func TestACLAllowsPermUnmarkedDefaultAllow(t *testing.T) {
	c := aclTestCLI(enabledACLCfg())
	c.aclRes = traderResolution()
	if !c.aclAllowsPerm("") {
		t.Fatal("unmarked perm should be allowed by default (visibility.unmarked=allow)")
	}
	if !c.aclAllowsPerm("trade-cost:order:read") {
		t.Fatal("granted perm should be allowed")
	}
	if c.aclAllowsPerm("trade-cost:order:write") {
		t.Fatal("ungranted perm should be denied")
	}
}

func TestACLAllowsPermUnmarkedDeny(t *testing.T) {
	cfg := enabledACLCfg()
	cfg.Visibility.Unmarked = "deny"
	c := aclTestCLI(cfg)
	c.aclRes = traderResolution()
	if c.aclAllowsPerm("") {
		t.Fatal("unmarked perm should be denied when visibility.unmarked=deny")
	}
}

func TestACLAllowsPermFailOpen(t *testing.T) {
	c := aclTestCLI(enabledACLCfg())
	c.aclErr = acl.ErrUnavailable
	if !c.aclAllowsPerm("trade-cost:order:read") {
		t.Fatal("marked perm should fail open on error")
	}
	if !c.aclAllowsPerm("") {
		t.Fatal("unmarked perm should stay allowed on fail-open (visibility.unmarked=allow)")
	}
}

func TestFilterACLOperations(t *testing.T) {
	ops := []spec.Operation{
		{ID: "getOrder", Perm: "trade-cost:order:read"},
		{ID: "deleteOrder", Perm: "trade-cost:order:write"},
		{ID: "unmarked", Perm: ""},
	}
	c := aclTestCLI(enabledACLCfg())
	c.aclRes = traderResolution()
	got := c.filterACLOperations(ops)
	// unmarked is visible by default; deleteOrder (ungranted write) is dropped.
	if len(got) != 2 || got[0].ID != "getOrder" || got[1].ID != "unmarked" {
		t.Fatalf("filtered = %+v, want getOrder + unmarked", got)
	}
}

func TestFilterACLOperationsUnmarkedDeny(t *testing.T) {
	ops := []spec.Operation{
		{ID: "getOrder", Perm: "trade-cost:order:read"},
		{ID: "unmarked", Perm: ""},
	}
	cfg := enabledACLCfg()
	cfg.Visibility.Unmarked = "deny"
	c := aclTestCLI(cfg)
	c.aclRes = traderResolution()
	got := c.filterACLOperations(ops)
	if len(got) != 1 || got[0].ID != "getOrder" {
		t.Fatalf("unmarked=deny should drop unmarked ops: %+v", got)
	}
}

func TestFilterACLOperationsFailOpenKeepsMarked(t *testing.T) {
	ops := []spec.Operation{
		{ID: "getOrder", Perm: "trade-cost:order:read"},
		{ID: "unmarked", Perm: ""},
	}
	c := aclTestCLI(enabledACLCfg())
	c.aclErr = acl.ErrUnavailable
	got := c.filterACLOperations(ops)
	if len(got) != 2 {
		t.Fatalf("fail-open should keep marked and unmarked ops: %+v", got)
	}
}

func TestACLEnforceReadWriteFailSemantics(t *testing.T) {
	c := aclTestCLI(enabledACLCfg())
	c.aclErr = acl.ErrUnavailable
	if err := c.aclEnforce("svc", "GET", "", nil); err != nil {
		t.Fatalf("read should fail open: %v", err)
	}
	if err := c.aclEnforce("svc", "POST", "", nil); err == nil {
		t.Fatal("write should fail closed on ACL error")
	}
}

func TestACLEnforceOperationGranularity(t *testing.T) {
	c := aclTestCLI(enabledACLCfg())
	c.aclRes = traderResolution()
	denied := spec.Operation{ID: "deleteOrder", Perm: "trade-cost:order:write", Method: "DELETE"}
	if err := c.aclEnforce("trade-cost", "DELETE", "", &denied); err == nil {
		t.Fatal("denied perm should be rejected")
	}
	allowed := spec.Operation{ID: "getOrder", Perm: "trade-cost:order:read", Method: "GET"}
	if err := c.aclEnforce("trade-cost", "GET", "", &allowed); err != nil {
		t.Fatalf("allowed perm should pass: %v", err)
	}
	unmarked := spec.Operation{ID: "unmarked", Perm: "", Method: "GET"}
	if err := c.aclEnforce("trade-cost", "GET", "", &unmarked); err != nil {
		t.Fatalf("unmarked operation should be allowed by default: %v", err)
	}
}

func TestACLEnforceStaleWriteWindow(t *testing.T) {
	c := aclTestCLI(enabledACLCfg())
	c.aclRes = traderResolution()
	c.aclStale = true
	c.aclFetchedAt = time.Now().Add(-time.Hour)
	c.aclEnforcementMaxStale = 30 * time.Second
	allowed := spec.Operation{ID: "getOrder", Perm: "trade-cost:order:read", Method: "GET"}
	if err := c.aclEnforce("trade-cost", "GET", "", &allowed); err != nil {
		t.Fatalf("stale read should still be allowed: %v", err)
	}
	write := spec.Operation{ID: "createOrder", Perm: "trade-cost:order:write", Method: "POST"}
	if err := c.aclEnforce("trade-cost", "POST", "", &write); err == nil {
		t.Fatal("stale write beyond enforcement window should be denied")
	}
}

func TestACLEnforceUnmatchedURL(t *testing.T) {
	cfg := enabledACLCfg()
	cfg.Enforcement.UnmatchedURLs = acl.UnmatchedURLsDeny
	c := aclTestCLI(cfg)
	c.aclRes = traderResolution()
	if err := c.aclEnforce("", "GET", "", nil); err == nil {
		t.Fatal("unmatched URL should be denied when configured to deny")
	}
}

func TestACLAnonymousOpenFailOpen(t *testing.T) {
	// Anonymous mode open: initACL skips the ACL RPC for an empty identity and
	// leaves aclRes=nil, aclErr=nil, aclDenyAll=false. Visibility must fail
	// open (marked and unmarked perms visible).
	c := aclTestCLI(enabledACLCfg())
	c.aclRes = nil
	c.aclErr = nil
	c.aclDenyAll = false
	if !c.aclAllowsPerm("trade-cost:order:read") {
		t.Fatal("anonymous open should fail-open marked perms")
	}
	if !c.aclAllowsPerm("") {
		t.Fatal("unmarked perm should be allowed when anonymous-open")
	}
}

func TestACLAnonymousClosedDenyAll(t *testing.T) {
	c := aclTestCLI(enabledACLCfg())
	c.aclDenyAll = true
	if c.aclAllowsPerm("trade-cost:order:read") {
		t.Fatal("anonymous closed should deny all perms")
	}
	if err := c.aclEnforce("svc", "POST", "", nil); err == nil {
		t.Fatal("anonymous closed should deny writes")
	}
}

func TestMatchOperationPath(t *testing.T) {
	cases := []struct {
		tmpl, actual string
		want         bool
	}{
		{"/orders/{id}", "/orders/42", true},
		{"/orders/{id}", "/orders", false},
		{"/orders/{id}/items", "/orders/42/items", true},
		{"/orders/{id}", "/customers/42", false},
		{"/orders", "/orders", true},
		{"/{a}/{b}", "/x/y", true},
		{"/tc/orders/{id}", "/tc/orders/42", true},
		{"/tc/orders/{id}", "/tc/v2/orders/42", false},
		{"/wh/stock", "/wh/stock", true},
	}
	for _, c := range cases {
		if got := matchOperationPath(c.tmpl, c.actual); got != c.want {
			t.Errorf("matchOperationPath(%q, %q) = %v, want %v", c.tmpl, c.actual, got, c.want)
		}
	}
}

func TestResolveACLCommandPath(t *testing.T) {
	root := &cobra.Command{Use: "restish"}
	api := &cobra.Command{Use: "api"}
	remove := &cobra.Command{Use: "remove"}
	api.AddCommand(remove)
	root.AddCommand(api)
	if got := resolveACLCommandPath(root, []string{"api", "remove", "svc"}); got != "api remove" {
		t.Fatalf("got %q", got)
	}
}

func TestACLIsBootstrapConnect(t *testing.T) {
	c := aclTestCLI(enabledACLCfg())
	if !c.aclIsBootstrapConnect("api connect") {
		t.Fatal("zero-API bootstrap connect should be allowed")
	}
	c.cfg.APIs = map[string]*config.APIConfig{"svc": {}}
	if c.aclIsBootstrapConnect("api connect") {
		t.Fatal("bootstrap connect should be disallowed once APIs exist")
	}
	if c.aclIsBootstrapConnect("api remove") {
		t.Fatal("non-connect command must not bootstrap")
	}
}

func TestFilterACLPermRows(t *testing.T) {
	rows := []aclPermRow{
		{API: "svc", Command: "read-orders", XPerm: "svc:order:read", Visible: true},
		{API: "svc", Command: "write-orders", XPerm: "svc:order:write", Visible: false},
		{API: "svc", Command: "get-health", Unmarked: true, Visible: true},
	}
	if got := filterACLPermRows(rows, "", false); len(got) != 2 {
		t.Fatalf("default should hide ACL-denied operations, got %d", len(got))
	}
	if got := filterACLPermRows(rows, "", true); len(got) != 3 {
		t.Fatalf("--all should include ACL-denied operations, got %d", len(got))
	}
	if got := filterACLPermRows(rows, "WRITE", true); len(got) != 1 || got[0].Command != "write-orders" {
		t.Fatalf("--match should be case-insensitive and match x-perm, got %#v", got)
	}
}

func TestACLPermsReportUnmarkedPolicy(t *testing.T) {
	cfg := enabledACLCfg()
	cfg.Visibility.Unmarked = "deny"
	c := aclTestCLI(cfg)
	rows := []aclPermRow{{API: "svc", Command: "get-health", Unmarked: true, Visible: false}}
	report := c.aclPermsReport("default", rows, nil)
	if report.UnmarkedPolicy != "deny" {
		t.Fatalf("unmarked policy = %q, want deny", report.UnmarkedPolicy)
	}
	if got := aclPermDisplay(rows[0], report.UnmarkedPolicy); got != "(unmarked:deny)" {
		t.Fatalf("display = %q", got)
	}
	if report.Hidden != 1 || report.Unmarked != 1 {
		t.Fatalf("unexpected report counts: %#v", report)
	}
}
