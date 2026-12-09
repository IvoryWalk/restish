package cli_test

import (
	"os"
	"strings"
	"testing"
)

const aclPermsSpec = `openapi: 3.0.3
info:
  title: Perm API
  version: "1.0"
servers:
  - url: https://api.example.com
paths:
  /orders:
    get:
      operationId: listOrders
      x-perm: trade-cost:order:read
      responses:
        "200": {description: OK}
    post:
      operationId: createOrder
      x-perm: trade-cost:order:write
      responses:
        "200": {description: OK}
  /health:
    get:
      operationId: getHealth
      responses:
        "200": {description: OK}
  /internal:
    get:
      operationId: internalPing
      x-perm: trade-cost:internal:read
      x-cli-hidden: true
      responses:
        "200": {description: OK}
`

func registerACLPermsAPI(t *testing.T, dir string) {
	t.Helper()
	specPath := dir + "/openapi.yaml"
	if err := os.WriteFile(specPath, []byte(aclPermsSpec), 0o600); err != nil {
		t.Fatalf("write spec: %v", err)
	}
	c, _, _ := newTestCLI(t)
	if err := c.Run([]string{"restish", "api", "connect", "permsapi", "https://api.example.com", "--spec", specPath, "--replace", "--yes"}); err != nil {
		t.Fatalf("api connect: %v", err)
	}
}

func TestACLPermsListsXPerm(t *testing.T) {
	dir := t.TempDir()
	t.Setenv("RSH_CONFIG_DIR", dir)
	registerACLPermsAPI(t, dir)

	c, out, _ := newTestCLI(t)
	if err := c.Run([]string{"restish", "acl", "perms", "permsapi"}); err != nil {
		t.Fatalf("acl perms: %v", err)
	}
	got := out.String()
	for _, want := range []string{
		"X-PERM", "VISIBLE",
		"list-orders", "trade-cost:order:read",
		"create-order", "trade-cost:order:write",
		"get-health", "(unmarked:allow)",
		"internal-ping", "trade-cost:internal:read", "yes (hidden)",
		"4 operations (4 visible, 0 hidden), 3 marked, 1 unmarked",
	} {
		if !strings.Contains(got, want) {
			t.Errorf("acl perms output missing %q:\n%s", want, got)
		}
	}
}

func TestACLPermsAllMatchAndJSON(t *testing.T) {
	dir := t.TempDir()
	t.Setenv("RSH_CONFIG_DIR", dir)
	registerACLPermsAPI(t, dir)

	c, out, _ := newTestCLI(t)
	if err := c.Run([]string{"restish", "acl", "perms", "permsapi", "--all"}); err != nil {
		t.Fatalf("acl perms --all: %v", err)
	}
	if got := out.String(); !strings.Contains(got, "internal-ping") {
		t.Errorf("--all should include hidden operations:\n%s", got)
	}

	c, out, _ = newTestCLI(t)
	if err := c.Run([]string{"restish", "acl", "perms", "permsapi", "--match", "write"}); err != nil {
		t.Fatalf("acl perms --match: %v", err)
	}
	got := out.String()
	if !strings.Contains(got, "create-order") || strings.Contains(got, "list-orders") {
		t.Errorf("--match write should only show create-order:\n%s", got)
	}

	c, out, _ = newTestCLI(t)
	if err := c.Run([]string{"restish", "acl", "perms", "permsapi", "-o", "json"}); err != nil {
		t.Fatalf("acl perms -o json: %v", err)
	}
	got = out.String()
	for _, want := range []string{`"x_perm"`, "trade-cost:order:read", `"unmarked"`, `"visible"`, `"x_cli_hidden"`} {
		if !strings.Contains(got, want) {
			t.Errorf("json output missing %q:\n%s", want, got)
		}
	}
}

func TestACLPermsUnknownAPIAndStatusCompat(t *testing.T) {
	dir := t.TempDir()
	t.Setenv("RSH_CONFIG_DIR", dir)
	registerACLPermsAPI(t, dir)

	c, _, _ := newTestCLI(t)
	if err := c.Run([]string{"restish", "acl", "perms", "missing"}); err == nil || !strings.Contains(err.Error(), "not registered") {
		t.Fatalf("expected unknown API error, got %v", err)
	}

	c, out, _ := newTestCLI(t)
	if err := c.Run([]string{"restish", "acl"}); err != nil {
		t.Fatalf("acl status compat: %v", err)
	}
	if !strings.Contains(out.String(), "ACL: disabled") {
		t.Errorf("bare acl should still print status:\n%s", out.String())
	}

	c, out, _ = newTestCLI(t)
	if err := c.Run([]string{"restish", "acl", "status"}); err != nil {
		t.Fatalf("acl status: %v", err)
	}
	if !strings.Contains(out.String(), "ACL: disabled") {
		t.Errorf("acl status should print status:\n%s", out.String())
	}
}
