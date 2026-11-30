package cli

import (
	"context"
	"fmt"
	"net/url"
	"os"
	"sort"
	"strings"
	"time"

	"github.com/rest-sh/restish/v2/config"
	"github.com/rest-sh/restish/v2/internal/acl"
	"github.com/rest-sh/restish/v2/internal/spec"
	"github.com/spf13/cobra"
)

// ACL state is populated once per invocation in initACL. It is a separate view
// from c.cfg so profile/auth/URL matching keeps the full registered API set
// while only the visible command surface is filtered. The model is role→perm:
// the subject's roles (from the roles RPC) are joined with the shared policy
// catalog (role→perms) to produce the granted permission-point set.

// aclEnabled reports whether the feature is active: enabled and both the roles
// and policy endpoints are configured.
func (c *CLI) aclEnabled() bool {
	return c.cfg != nil && c.cfg.ACL.Enabled &&
		strings.TrimSpace(c.cfg.ACL.Request.URL) != "" &&
		strings.TrimSpace(c.cfg.ACL.Policy.URL) != ""
}

// initACL resolves the identity and loads the joined resolution (fail-open).
// The active profile selects per-environment ACL endpoint overrides when
// acl.profiles.<name> is configured; otherwise the top-level request/policy
// are used.
func (c *CLI) initACL(ctx context.Context, profileName string) {
	c.aclLoader = nil
	c.aclRes = nil
	c.aclStale = false
	c.aclErr = nil
	c.aclFetchedAt = time.Time{}
	c.aclDenyAll = false

	if !c.aclEnabled() {
		return
	}

	// Apply the profile-specific endpoints (computed before overwriting so the
	// top-level Request/Policy remain the fallback for other code paths).
	c.cfg.ACL.Request = c.cfg.ACL.EffectiveRequest(profileName)
	c.cfg.ACL.Policy = c.cfg.ACL.EffectivePolicy(profileName)

	loader, err := acl.NewLoader(c.cfg.ACL, c.aclCacheDir())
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
	c.aclIdentity = identity
	if identity == "" {
		if c.cfg.ACL.IdentityRequired {
			c.aclErr = fmt.Errorf("acl.identity resolved to an empty value")
			return
		}
		if c.cfg.ACL.Visibility.AnonymousMode == acl.FailClosed {
			c.aclDenyAll = true
			return
		}
		// Anonymous mode is open: fail-open without contacting the ACL
		// endpoints (there is no identity to query). aclRes stays nil, which
		// fail-opens visibility everywhere per aclVisibilityFailOpen.
		return
	}

	res := loader.Load(ctx, identity)
	c.aclRes = res.Res
	c.aclStale = res.Stale
	c.aclErr = res.Err
	if res.Res != nil && res.Res.Subject != nil {
		c.aclFetchedAt = res.Res.Subject.FetchedAt
	}
}

// aclCacheDir resolves the on-disk cache directory for ACL results. Priority:
//
//  1. acl.cache.dir (supports ${VAR} interpolation, e.g. "${TMPDIR}")
//  2. /tmp/sh-cache-{identity} — a per-user temp-like directory so each
//     request's cache is isolated by identity
func (c *CLI) aclCacheDir() string {
	if c.cfg != nil {
		if dir := strings.TrimSpace(c.cfg.ACL.Cache.Dir); dir != "" {
			if expanded, err := acl.Expand(dir, os.LookupEnv, "", c.cfg.ACL.MissingEnv); err == nil {
				if expanded = strings.TrimSpace(expanded); expanded != "" {
					return expanded
				}
			}
		}
	}
	return "/tmp/sh-cache-" + c.aclCacheIdentity()
}

// aclCacheIdentity returns the resolved identity used for the default cache
// directory name, sanitized for use as a single path segment. Empty identities
// fall back to "anonymous".
func (c *CLI) aclCacheIdentity() string {
	identity := "anonymous"
	if c.cfg != nil {
		if resolved, err := acl.Expand(c.cfg.ACL.Identity, os.LookupEnv, "", c.cfg.ACL.MissingEnv); err == nil {
			if v := strings.TrimSpace(resolved); v != "" {
				identity = v
			}
		}
	}
	var b strings.Builder
	for _, r := range identity {
		switch {
		case r >= 'a' && r <= 'z', r >= 'A' && r <= 'Z', r >= '0' && r <= '9', r == '.', r == '_', r == '-':
			b.WriteRune(r)
		default:
			b.WriteRune('_')
		}
	}
	return b.String()
}

// aclVisibilityFailOpen reports whether visibility should fail open when the
// ACL result is unavailable. Defaults to open.
func (c *CLI) aclVisibilityFailOpen() bool {
	return c.cfg.ACL.Visibility.FailMode != acl.FailClosed
}

// aclAllowsPerm reports whether the subject is granted a permission point.
// An empty perm (unmarked operation) follows the visibility.unmarked policy,
// which defaults to allow.
func (c *CLI) aclAllowsPerm(perm string) bool {
	if !c.aclEnabled() {
		return true
	}
	if perm == "" {
		return c.cfg.ACL.ACLUnmarkedAllowed()
	}
	if c.aclDenyAll {
		return false
	}
	if c.aclErr != nil || c.aclRes == nil {
		return c.aclVisibilityFailOpen()
	}
	return c.aclRes.AllowsPerm(perm)
}

// aclAllowsAPI reports whether the API has at least one command whose perm is
// granted. Fail-open by default; an API with no spec/operation is hidden.
func (c *CLI) aclAllowsAPI(apiName string, apiCfg *config.APIConfig) bool {
	if !c.aclEnabled() {
		return true
	}
	if c.aclDenyAll {
		return false
	}
	if c.aclErr != nil || c.aclRes == nil {
		return c.aclVisibilityFailOpen()
	}
	set, _, ok := c.cachedOperationSetStatusForAPI(apiName, apiCfg, "default")
	if !ok {
		return false
	}
	for _, op := range set.Operations {
		if c.aclAllowsPerm(op.Perm) {
			return true
		}
	}
	return false
}

// filterACLOperations returns the operations that are visible to the subject.
// Unmarked operations follow the visibility.unmarked policy (default allow).
func (c *CLI) filterACLOperations(ops []spec.Operation) []spec.Operation {
	if !c.aclEnabled() {
		return ops
	}
	if (c.aclErr != nil || c.aclRes == nil) && !c.aclVisibilityFailOpen() {
		return nil
	}
	out := make([]spec.Operation, 0, len(ops))
	for _, op := range ops {
		if c.aclAllowsPerm(op.Perm) {
			out = append(out, op)
		}
	}
	return out
}

// aclEnforce gates an outbound request before it is sent. op may be nil for
// generic/raw-URL requests, in which case the operation is resolved from the
// request path. method determines the read/write fail semantics.
func (c *CLI) aclEnforce(apiName, method, path string, op *spec.Operation) error {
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

	if c.aclErr != nil || c.aclRes == nil {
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

	if write && c.aclStale && !c.aclFetchedAt.IsZero() && time.Since(c.aclFetchedAt) > c.aclEnforcementMaxStale {
		return c.aclDenyError(apiName)
	}

	if apiName == "" {
		if c.cfg.ACL.Enforcement.UnmatchedURLs == acl.UnmatchedURLsDeny {
			return c.aclDenyError(apiName)
		}
		return nil
	}

	if op != nil {
		if !c.aclAllowsPerm(op.Perm) {
			return c.aclDenyError(apiName)
		}
		return nil
	}

	// Generic/raw-URL path: resolve the operation from the spec and enforce its
	// perm when a match exists; otherwise fall back to API-level visibility.
	if perm, ok := c.aclOperationPerm(apiName, method, path); ok {
		if !c.aclAllowsPerm(perm) {
			return c.aclDenyError(apiName)
		}
		return nil
	}

	apiCfg := c.cfg.APIs[apiName]
	if !c.aclAllowsAPI(apiName, apiCfg) {
		return c.aclDenyError(apiName)
	}
	return nil
}

// aclOperationPerm resolves the permission point of an operation matching the
// request method and path. It reports false when no operation matches.
func (c *CLI) aclOperationPerm(apiName, method, path string) (string, bool) {
	apiCfg := c.cfg.APIs[apiName]
	set, _, ok := c.cachedOperationSetStatusForAPI(apiName, apiCfg, "default")
	if !ok {
		return "", false
	}
	basePath := aclBasePath(apiCfg, "default")
	for _, op := range set.Operations {
		if !strings.EqualFold(op.Method, method) {
			continue
		}
		if matchOperationPath(joinACLPath(basePath, op.Path), path) {
			return op.Perm, true
		}
	}
	return "", false
}

// aclBasePath returns the path portion of an API's effective base URL.
func aclBasePath(apiCfg *config.APIConfig, profileName string) string {
	base := effectiveProfileBaseURL(apiCfg, profileName)
	if u, err := url.Parse(base); err == nil {
		return u.Path
	}
	return ""
}

// joinACLPath joins a base URL path prefix with an operation path template.
func joinACLPath(base, op string) string {
	return strings.TrimRight(base, "/") + "/" + strings.TrimLeft(op, "/")
}

// matchOperationPath reports whether an actual request path matches an OpenAPI
// path template such as "/orders/{id}" (equal segment count, template params
// match any single segment).
func matchOperationPath(template, actual string) bool {
	t := strings.Split(strings.Trim(template, "/"), "/")
	a := strings.Split(strings.Trim(actual, "/"), "/")
	if len(t) != len(a) {
		return false
	}
	for i := range t {
		if strings.HasPrefix(t[i], "{") && strings.HasSuffix(t[i], "}") {
			continue
		}
		if t[i] != a[i] {
			return false
		}
	}
	return true
}

// enforceACLOperation gates a generated command using its precise perm.
func (c *CLI) enforceACLOperation(apiName string, op spec.Operation) error {
	return c.aclEnforce(apiName, op.Method, op.Path, &op)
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
	if c.aclRes != nil && c.aclRes.Subject != nil && (c.aclRes.Subject.Capabilities.Has(required) || c.aclRes.Subject.Capabilities.Admin) {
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
	if strings.TrimSpace(c.cfg.ACL.Request.URL) == "" || strings.TrimSpace(c.cfg.ACL.Policy.URL) == "" {
		fmt.Fprintln(c.Stdout, "ACL: enabled but roles/policy endpoints not configured; feature inactive")
		return nil
	}
	fmt.Fprintln(c.Stdout, "ACL: enabled")
	fmt.Fprintf(c.Stdout, "roles endpoint: %s\n", c.cfg.ACL.Request.URL)
	fmt.Fprintf(c.Stdout, "policy endpoint: %s\n", c.cfg.ACL.Policy.URL)
	fmt.Fprintf(c.Stdout, "identity template: %s\n", printableACLIdentity(c.cfg.ACL.Identity))
	fmt.Fprintf(c.Stdout, "identity present: %v\n", c.aclIdentity != "")
	if c.aclErr != nil {
		fmt.Fprintf(c.Stdout, "status: error (%v)\n", c.aclErr)
		return nil
	}
	if c.aclRes == nil {
		fmt.Fprintln(c.Stdout, "status: no data (fail-open)")
		return nil
	}
	stale := ""
	if c.aclStale {
		stale = " (stale)"
	}
	fmt.Fprintf(c.Stdout, "status: ok%s\n", stale)
	if c.aclRes.Policy != nil {
		fmt.Fprintf(c.Stdout, "policy revision: %s\n", c.aclRes.Policy.Revision)
		fmt.Fprintf(c.Stdout, "policy roles: %d\n", len(c.aclRes.Policy.RolePerms))
	}
	if c.aclRes.Subject != nil {
		fmt.Fprintf(c.Stdout, "subject roles: %s\n", strings.Join(c.aclRes.Subject.Roles, ", "))
		fmt.Fprintf(c.Stdout, "manage_apis: %v\n", c.aclRes.Subject.Capabilities.ManageAPIs)
		fmt.Fprintf(c.Stdout, "admin: %v\n", c.aclRes.Subject.Capabilities.Admin)
	}
	fmt.Fprintf(c.Stdout, "granted perms: %d\n", len(c.aclRes.Perms()))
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
