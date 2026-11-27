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

func TestACLAllowsPermDenyByDefault(t *testing.T) {
	c := aclTestCLI(enabledACLCfg())
	c.aclRes = traderResolution()
	if c.aclAllowsPerm("") {
		t.Fatal("empty perm must be denied (deny-by-default)")
	}
	if !c.aclAllowsPerm("trade-cost:order:read") {
		t.Fatal("granted perm should be allowed")
	}
	if c.aclAllowsPerm("trade-cost:order:write") {
		t.Fatal("ungranted perm should be denied")
	}
}

func TestACLAllowsPermFailOpen(t *testing.T) {
	c := aclTestCLI(enabledACLCfg())
	c.aclErr = acl.ErrUnavailable
	if !c.aclAllowsPerm("trade-cost:order:read") {
		t.Fatal("marked perm should fail open on error")
	}
	if c.aclAllowsPerm("") {
		t.Fatal("empty perm must stay denied even on fail-open")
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
	if len(got) != 1 || got[0].ID != "getOrder" {
		t.Fatalf("filtered = %+v, want only getOrder", got)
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
	if len(got) != 1 || got[0].ID != "getOrder" {
		t.Fatalf("fail-open should keep marked ops but drop unmarked: %+v", got)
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
	if err := c.aclEnforce("trade-cost", "GET", "", &unmarked); err == nil {
		t.Fatal("unmarked operation must be denied (deny-by-default)")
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
	// open (marked perms visible), while unmarked perms stay denied.
	c := aclTestCLI(enabledACLCfg())
	c.aclRes = nil
	c.aclErr = nil
	c.aclDenyAll = false
	if !c.aclAllowsPerm("trade-cost:order:read") {
		t.Fatal("anonymous open should fail-open marked perms")
	}
	if c.aclAllowsPerm("") {
		t.Fatal("empty perm must stay denied (deny-by-default) even when anonymous-open")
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
