package cli

import (
	"context"
	"fmt"
	"sort"
	"strings"
	"time"

	"github.com/rest-sh/restish/v2/internal/acl"
	"github.com/rest-sh/restish/v2/internal/spec"
	"github.com/spf13/cobra"
)

// ACL state is populated once per invocation in initACL. It is intentionally a
// separate view from c.cfg so that profile/auth/URL matching keeps the full
// registered API set while only the visible command surface is filtered.

// aclEnabled reports whether the feature is active for this invocation.
func (c *CLI) aclEnabled() bool {
	return c.cfg != nil && c.cfg.ACL.Enabled && strings.TrimSpace(c.cfg.ACL.Request.URL) != ""
}

// initACL resolves the identity and loads the visibility result (fail-open).
func (c *CLI) initACL(ctx context.Context) {
	c.aclLoader = nil
	c.aclVis = nil
	c.aclStale = false
	c.aclErr = nil
	c.aclFetchedAt = time.Time{}
	c.aclDenyAll = false

	if !c.aclEnabled() {
		return
	}

	loader, err := acl.NewLoader(c.cfg.ACL, c.cacheDir())
	if err != nil {
		c.aclErr = err
		return
	}
	c.aclLoader = loader
	c.aclEnforcementMaxStale = aclDurationOrDefault(c.cfg.ACL.Cache.EnforcementMaxStale, 30*time.Second)

	identity, err := loader.ResolveIdentity()
	if err != nil {
		c.aclErr = err
		return
	}
	if identity == "" {
		if c.cfg.ACL.IdentityRequired {
			c.aclErr = fmt.Errorf("acl.identity resolved to an empty value")
			return
		}
		if c.cfg.ACL.Visibility.AnonymousMode == acl.FailClosed {
			c.aclIdentity = identity
			c.aclDenyAll = true
			return
		}
	}
	c.aclIdentity = identity

	res := loader.Load(ctx, identity)
	c.aclVis = res.V
	c.aclStale = res.Stale
	c.aclErr = res.Err
	if res.V != nil {
		c.aclFetchedAt = res.V.FetchedAt
	}
}

// aclVisibilityFailOpen reports whether visibility should fail open when the
// ACL result is unavailable. Defaults to open.
func (c *CLI) aclVisibilityFailOpen() bool {
	return c.cfg.ACL.Visibility.FailMode != acl.FailClosed
}

// aclAllowsAPI reports whether the API is visible. Fail-open by default.
func (c *CLI) aclAllowsAPI(name string) bool {
	if !c.aclEnabled() {
		return true
	}
	if c.aclDenyAll {
		return false
	}
	if c.aclErr != nil || c.aclVis == nil {
		return c.aclVisibilityFailOpen()
	}
	return c.aclVis.AllowsAPI(name)
}

// aclAllowsOperation reports whether an operation is visible. Fail-open.
func (c *CLI) aclAllowsOperation(api, op string) bool {
	if !c.aclEnabled() {
		return true
	}
	if c.aclDenyAll {
		return false
	}
	if c.aclErr != nil || c.aclVis == nil {
		return c.aclVisibilityFailOpen()
	}
	return c.aclVis.AllowsOperation(api, op)
}

// filterACLOperations returns the operations visible to the current subject.
// Operations without an ID are kept (they cannot be matched against the ACL).
func (c *CLI) filterACLOperations(apiName string, ops []spec.Operation) []spec.Operation {
	if !c.aclEnabled() || c.aclErr != nil || c.aclVis == nil {
		return ops
	}
	out := make([]spec.Operation, 0, len(ops))
	for _, op := range ops {
		if op.ID == "" || c.aclVis.AllowsOperation(apiName, op.ID) {
			out = append(out, op)
		}
	}
	return out
}

// aclEnforce gates an outbound request before it is sent. op may be nil for
// generic/raw-URL requests (API-level enforcement only). method determines the
// read/write fail semantics.
func (c *CLI) aclEnforce(apiName, method string, op *spec.Operation) error {
	if !c.aclEnabled() || !c.cfg.ACL.ACLEnforcementEnabled() {
		return nil
	}
	write := isWriteMethod(method)

	if c.aclDenyAll {
		if write || c.cfg.ACL.Enforcement.FailMode == acl.FailClosed {
			return c.aclDenyError(apiName)
		}
		return nil
	}

	if c.aclErr != nil {
		if write {
			if c.cfg.ACL.Enforcement.WriteFailMode != acl.FailOpen {
				return c.aclDenyError(apiName)
			}
			return nil
		}
		if c.cfg.ACL.Enforcement.FailMode == acl.FailClosed {
			return c.aclDenyError(apiName)
		}
		return nil
	}
	if c.aclVis == nil {
		if write && c.cfg.ACL.Enforcement.WriteFailMode != acl.FailOpen {
			return c.aclDenyError(apiName)
		}
		if !write && c.cfg.ACL.Enforcement.FailMode == acl.FailClosed {
			return c.aclDenyError(apiName)
		}
		return nil
	}

	// A stale result may still authorize a short write window, but not beyond
	// enforcement_max_stale.
	if write && c.aclStale && !c.aclFetchedAt.IsZero() && time.Since(c.aclFetchedAt) > c.aclEnforcementMaxStale {
		return c.aclDenyError(apiName)
	}

	if apiName == "" {
		if c.cfg.ACL.Enforcement.UnmatchedURLs == acl.UnmatchedURLsDeny {
			return c.aclDenyError(apiName)
		}
		return nil
	}
	if !c.aclVis.AllowsAPI(apiName) {
		return c.aclDenyError(apiName)
	}
	if op != nil && op.ID != "" && !c.aclVis.AllowsOperation(apiName, op.ID) {
		return c.aclDenyError(apiName)
	}
	return nil
}

// enforceACLOperation gates a generated command using its precise operation.
func (c *CLI) enforceACLOperation(apiName string, op spec.Operation) error {
	return c.aclEnforce(apiName, op.Method, &op)
}

func (c *CLI) aclDenyError(apiName string) error {
	if apiName == "" {
		return fmt.Errorf("acl: request denied for the current identity")
	}
	return fmt.Errorf("acl: request denied for %q under the current identity", apiName)
}

func isWriteMethod(method string) bool {
	switch strings.ToUpper(method) {
	case "POST", "PUT", "PATCH", "DELETE":
		return true
	default:
		return false
	}
}

func aclDurationOrDefault(raw string, def time.Duration) time.Duration {
	s := strings.TrimSpace(raw)
	if s == "" {
		return def
	}
	d, err := time.ParseDuration(s)
	if err != nil || d <= 0 {
		return def
	}
	return d
}

// aclManagementCommands are mutation commands gated by deny_by_default.
var aclManagementCommands = map[string]bool{
	"api connect":      true,
	"api sync":         true,
	"api set":          true,
	"api remove":       true,
	"api auth add":     true,
	"api auth remove":  true,
	"api auth logout":  true,
	"config set":       true,
	"config edit":      true,
	"config theme set": true,
	"cache clear":      true,
	"plugin install":   true,
	"plugin remove":    true,
}

// aclCheckManagement enforces management-command authorization before execution.
func (c *CLI) aclCheckManagement(root *cobra.Command, args []string) error {
	if !c.aclEnabled() {
		return nil
	}
	path := resolveACLCommandPath(root, args)
	if path == "" || !aclManagementCommands[path] {
		return nil
	}
	if c.aclIsBootstrapConnect(path) {
		return nil
	}
	if c.aclErr != nil {
		return c.aclDenyManagementError(path)
	}
	if !c.cfg.ACL.ACLDenyManagementByDefault() {
		return nil
	}
	required := c.cfg.ACL.Management.RequireCapability
	if required == "" {
		required = acl.CapManageAPIs
	}
	if c.aclVis != nil && (c.aclVis.Capabilities.Has(required) || c.aclVis.Capabilities.Admin) {
		return nil
	}
	if c.aclAllowlisted(path) {
		return nil
	}
	return c.aclDenyManagementError(path)
}

func (c *CLI) aclIsBootstrapConnect(path string) bool {
	return path == "api connect" && c.cfg.ACL.ACLBootstrapConnect() && len(c.cfg.APIs) == 0
}

func (c *CLI) aclAllowlisted(path string) bool {
	for _, allowed := range c.cfg.ACL.Management.Allow {
		if strings.TrimSpace(allowed) == path {
			return true
		}
	}
	return false
}

func (c *CLI) aclDenyManagementError(path string) error {
	return fmt.Errorf("acl: %q requires management capability; ask your ACL administrator or use an admin config via --rsh-config", path)
}

func resolveACLCommandPath(root *cobra.Command, args []string) string {
	cmd, _, _ := root.Find(args)
	if cmd == nil {
		return ""
	}
	var parts []string
	for cur := cmd; cur != nil && cur.Parent() != nil; cur = cur.Parent() {
		parts = append([]string{cur.Name()}, parts...)
	}
	return strings.Join(parts, " ")
}

// addACLCommand registers the read-only "acl status" diagnostic command.
func (c *CLI) addACLCommand(root *cobra.Command) {
	root.AddCommand(&cobra.Command{
		Use:     "acl",
		Short:   "Show ACL visibility status",
		GroupID: rootGroupConfig,
		RunE: func(cmd *cobra.Command, args []string) error {
			return c.runACLStatus(cmd)
		},
	})
}

func (c *CLI) runACLStatus(cmd *cobra.Command) error {
	if c.cfg == nil || !c.cfg.ACL.Enabled {
		fmt.Fprintln(c.Stdout, "ACL: disabled")
		return nil
	}
	if strings.TrimSpace(c.cfg.ACL.Request.URL) == "" {
		fmt.Fprintln(c.Stdout, "ACL: enabled but no endpoint configured; feature inactive")
		return nil
	}
	fmt.Fprintf(c.Stdout, "ACL: enabled\n")
	fmt.Fprintf(c.Stdout, "endpoint: %s\n", c.cfg.ACL.Request.URL)
	fmt.Fprintf(c.Stdout, "identity template: %s\n", printableACLIdentity(c.cfg.ACL.Identity))
	fmt.Fprintf(c.Stdout, "identity present: %v\n", c.aclIdentity != "")
	if c.aclErr != nil {
		fmt.Fprintf(c.Stdout, "status: error (%v)\n", c.aclErr)
		return nil
	}
	if c.aclVis == nil {
		fmt.Fprintln(c.Stdout, "status: no data (fail-open)")
		return nil
	}
	stale := ""
	if c.aclStale {
		stale = " (stale)"
	}
	fmt.Fprintf(c.Stdout, "status: ok%s\n", stale)
	fmt.Fprintf(c.Stdout, "revision: %s\n", c.aclVis.Revision)
	fmt.Fprintf(c.Stdout, "visible APIs: %s\n", strings.Join(sortedACLKeys(c.aclVis.APIs), ", "))
	fmt.Fprintf(c.Stdout, "manage_apis: %v\n", c.aclVis.Capabilities.ManageAPIs)
	fmt.Fprintf(c.Stdout, "admin: %v\n", c.aclVis.Capabilities.Admin)
	return nil
}

func printableACLIdentity(tmpl string) string {
	if tmpl == "" {
		return "(none)"
	}
	return tmpl
}

func sortedACLKeys(m map[string]bool) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}
