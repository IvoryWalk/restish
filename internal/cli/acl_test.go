package cli

import (
	"testing"
	"time"

	"github.com/rest-sh/restish/v2/config"
	"github.com/rest-sh/restish/v2/internal/acl"
	"github.com/rest-sh/restish/v2/internal/spec"
	"github.com/spf13/cobra"
)

func aclTestCLI(aclCfg config.ACLConfig) *CLI {
	return &CLI{
		cfg: &config.Config{ACL: aclCfg},
	}
}

func enabledACL(ops map[string]map[string]bool, caps acl.Capabilities) config.ACLConfig {
	return config.ACLConfig{
		Enabled: true,
		Request: config.ACLRequestConfig{URL: "https://policy.example.com/visibility"},
	}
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
	if !c.aclAllowsAPI("anything") {
		t.Fatal("disabled ACL should allow everything")
	}
	if err := c.aclEnforce("svc", "POST", nil); err != nil {
		t.Fatalf("disabled ACL should not deny: %v", err)
	}
}

func TestACLAllowsAPIFailOpen(t *testing.T) {
	c := aclTestCLI(enabledACL(nil, acl.Capabilities{}))
	c.aclErr = acl.ErrUnavailable
	if !c.aclAllowsAPI("hidden") {
		t.Fatal("error state should fail open for visibility")
	}
}

func TestACLAllowsAPIAndOperation(t *testing.T) {
	c := aclTestCLI(enabledACL(nil, acl.Capabilities{}))
	c.aclVis = &acl.Visibility{
		APIs:       map[string]bool{"trade-cost": true},
		Operations: map[string]map[string]bool{"trade-cost": {"getOrder": true}},
	}
	if !c.aclAllowsAPI("trade-cost") {
		t.Fatal("trade-cost should be visible")
	}
	if c.aclAllowsAPI("warehouse") {
		t.Fatal("warehouse should be hidden")
	}
	if !c.aclAllowsOperation("trade-cost", "getOrder") {
		t.Fatal("getOrder should be visible")
	}
	if c.aclAllowsOperation("trade-cost", "deleteOrder") {
		t.Fatal("deleteOrder should be hidden")
	}
}

func TestACLEnforceReadWriteFailSemantics(t *testing.T) {
	c := aclTestCLI(enabledACL(nil, acl.Capabilities{}))
	c.aclErr = acl.ErrUnavailable
	if err := c.aclEnforce("svc", "GET", nil); err != nil {
		t.Fatalf("read should fail open: %v", err)
	}
	if err := c.aclEnforce("svc", "POST", nil); err == nil {
		t.Fatal("write should fail closed on ACL error")
	}
}

func TestACLEnforceDeniesHiddenAPI(t *testing.T) {
	c := aclTestCLI(enabledACL(nil, acl.Capabilities{}))
	c.aclVis = &acl.Visibility{APIs: map[string]bool{"trade-cost": true}}
	if err := c.aclEnforce("warehouse", "GET", nil); err == nil {
		t.Fatal("hidden API should be denied")
	}
	if err := c.aclEnforce("trade-cost", "GET", nil); err != nil {
		t.Fatalf("visible API should be allowed: %v", err)
	}
}

func TestACLEnforceStaleWriteWindow(t *testing.T) {
	c := aclTestCLI(enabledACL(nil, acl.Capabilities{}))
	c.aclVis = &acl.Visibility{APIs: map[string]bool{"trade-cost": true}}
	c.aclStale = true
	c.aclFetchedAt = time.Now().Add(-time.Hour)
	c.aclEnforcementMaxStale = 30 * time.Second
	if err := c.aclEnforce("trade-cost", "POST", nil); err == nil {
		t.Fatal("stale write beyond enforcement window should be denied")
	}
	if err := c.aclEnforce("trade-cost", "GET", nil); err != nil {
		t.Fatalf("stale read should still be allowed: %v", err)
	}
}

func TestACLEnforceOperationGranularity(t *testing.T) {
	c := aclTestCLI(enabledACL(nil, acl.Capabilities{}))
	c.aclVis = &acl.Visibility{
		APIs:       map[string]bool{"trade-cost": true},
		Operations: map[string]map[string]bool{"trade-cost": {"getOrder": true}},
	}
	denied := spec.Operation{ID: "deleteOrder", Method: "DELETE", Path: "/orders/{id}"}
	if err := c.aclEnforce("trade-cost", "DELETE", &denied); err == nil {
		t.Fatal("denied operation should be rejected")
	}
	allowed := spec.Operation{ID: "getOrder", Method: "GET", Path: "/orders/{id}"}
	if err := c.aclEnforce("trade-cost", "GET", &allowed); err != nil {
		t.Fatalf("allowed operation should pass: %v", err)
	}
}

func TestACLEnforceUnmatchedURL(t *testing.T) {
	c := aclTestCLI(config.ACLConfig{
		Enabled: true,
		Request: config.ACLRequestConfig{URL: "https://policy.example.com/visibility"},
		Enforcement: config.ACLEnforcementConfig{
			UnmatchedURLs: acl.UnmatchedURLsDeny,
		},
	})
	c.aclVis = &acl.Visibility{APIs: map[string]bool{"trade-cost": true}}
	if err := c.aclEnforce("", "GET", nil); err == nil {
		t.Fatal("unmatched URL should be denied when configured to deny")
	}
}

func TestResolveACLCommandPath(t *testing.T) {
	root := &cobra.Command{Use: "restish"}
	api := &cobra.Command{Use: "api"}
	remove := &cobra.Command{Use: "remove"}
	api.AddCommand(remove)
	root.AddCommand(api)
	got := resolveACLCommandPath(root, []string{"api", "remove", "svc"})
	if got != "api remove" {
		t.Fatalf("got %q", got)
	}
}

func TestACLIsBootstrapConnect(t *testing.T) {
	c := aclTestCLI(enabledACL(nil, acl.Capabilities{}))
	// zero APIs -> allowed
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
