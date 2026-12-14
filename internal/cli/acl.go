package cli

import (
	"context"
	"errors"
	"fmt"
	"net/url"
	"os"
	"path/filepath"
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

// addACLCommand registers the read-only "acl" diagnostic command tree.
//
// "restish acl" and "restish acl status" both print the resolution status for
// backward compatibility. "restish acl perms" lists the x-perm marker attached
// to every registered operation, which is the sole source of permission
// points used by the ACL layer.
func (c *CLI) addACLCommand(root *cobra.Command) {
	commandName := c.commandNameOrDefault()
	aclCmd := &cobra.Command{
		Use:     "acl",
		Short:   "Show ACL visibility status and permission markers",
		Long:    "Inspect the ACL resolution for the current identity and the x-perm markers declared by registered OpenAPI operations.",
		GroupID: rootGroupConfig,
		RunE: func(cmd *cobra.Command, args []string) error {
			return c.runACLStatus(cmd)
		},
	}
	aclCmd.AddCommand(&cobra.Command{
		Use:   "status",
		Short: "Show ACL visibility status",
		Args:  usageNoArgs,
		RunE: func(cmd *cobra.Command, args []string) error {
			return c.runACLStatus(cmd)
		},
	})
	permsCmd := &cobra.Command{
		Use:   "perms [api...]",
		Short: "List x-perm markers for registered API operations",
		Long: `List the x-perm permission point declared by each operation of the
registered APIs, together with the generated command name and whether the
operation is visible to the current identity.

Permission points are static OpenAPI extensions (x-perm) stored in the spec
cache. This command never calls the ACL roles/policy endpoints and never
changes configuration. By default only operations visible to the current
identity are listed; use --all for a full audit including hidden ones.`,
		Example: fmt.Sprintf(`  %s acl perms
  %s acl perms customer-skill-hub
  %s acl perms --all
  %s acl perms --match order
  %s acl perms -o json`, commandName, commandName, commandName, commandName, commandName),
		RunE: c.runACLPerms,
	}
	permsCmd.Flags().Bool("all", false, "Include operations hidden by ACL for a full audit")
	permsCmd.Flags().String("match", "", "Filter by substring in command, operationId, path, or x-perm")
	aclCmd.AddCommand(permsCmd)

	refreshCmd := &cobra.Command{
		Use:   "refresh [api...]",
		Short: "Force-refresh the ACL roles/policy and spec x-perm caches",
		Long: `Clear the cached ACL roles/policy resolution and re-fetch it, then
re-fetch the cached OpenAPI spec (x-perm markers) for the given APIs
(or all registered APIs when no names are given).

This refreshes local caches only and does not change any configuration.
Use it after the role→perm catalog or permission points change upstream,
instead of waiting for the cache TTL.`,
		Example: fmt.Sprintf(`  %s acl refresh
  %s acl refresh customer-skill-hub
  %s acl refresh --yes`, commandName, commandName, commandName),
		RunE: c.runACLRefresh,
	}
	refreshCmd.Flags().Bool("allow-cross-origin-spec", false, "Allow safe Link-header spec discovery from another host for this refresh run")
	refreshCmd.Flags().Bool("yes", false, "Accept safe api sync prompts without asking")
	aclCmd.AddCommand(refreshCmd)
	root.AddCommand(aclCmd)
}

// runACLRefresh force-clears the on-disk roles/policy cache, re-fetches the
// resolution, and re-fetches the spec cache (x-perm) for the named APIs (or
// every registered API). It never changes configuration.
func (c *CLI) runACLRefresh(cmd *cobra.Command, args []string) error {
	// ① 清除 roles/policy 磁盘缓存，强制重新拉取（角色→权限点）
	cacheDir := c.aclCacheDir()
	if cacheDir != "" {
		_ = os.RemoveAll(filepath.Join(cacheDir, "acl", "subject"))
		_ = os.RemoveAll(filepath.Join(cacheDir, "acl", "policy"))
	}
	profile := c.profileFromCmd(cmd)
	c.initACL(cmd.Context(), profile)
	if c.aclErr != nil {
		return c.aclErr
	}

	// 先输出 roles/policy 刷新摘要（即便后续 spec 刷新失败也可见）
	fmt.Fprintln(c.Stdout, "ACL roles/policy cache refreshed")
	if c.aclRes != nil {
		if c.aclRes.Policy != nil {
			fmt.Fprintf(c.Stdout, "policy revision: %s\n", c.aclRes.Policy.Revision)
		}
		if c.aclRes.Subject != nil {
			fmt.Fprintf(c.Stdout, "subject roles: %s\n", strings.Join(c.aclRes.Subject.Roles, ", "))
		}
	}

	// 刷新 spec 缓存（x-perm）：复用 api sync 的 discover+cache 逻辑
	names, err := c.aclPermsAPINames(args)
	if err != nil {
		return err
	}
	var errs []error
	for _, name := range names {
		if err := c.syncOneAPI(cmd, name, nil); err != nil {
			errs = append(errs, err)
		}
	}
	return errors.Join(errs...)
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

// aclPermRow is the permission-point view of one registered operation. The
// x_perm value is the raw x-perm extension stored in the spec cache, not a
// value resolved from the policy service.
type aclPermRow struct {
	API         string `json:"api"`
	Command     string `json:"command"`
	OperationID string `json:"operation_id,omitempty"`
	Method      string `json:"method"`
	Path        string `json:"path"`
	XPerm       string `json:"x_perm"`
	Unmarked    bool   `json:"unmarked"`
	Visible     bool   `json:"visible"`
	XCLIIgnore  bool   `json:"x_cli_ignore"`
	XCLIHidden  bool   `json:"x_cli_hidden,omitempty"`
}

type aclPermsReport struct {
	Profile        string       `json:"profile"`
	ACLEnabled     bool         `json:"acl_enabled"`
	UnmarkedPolicy string       `json:"unmarked_policy"`
	Total          int          `json:"total"`
	Visible        int          `json:"visible"`
	Hidden         int          `json:"hidden"`
	Marked         int          `json:"marked"`
	Unmarked       int          `json:"unmarked"`
	MissingSpec    []string     `json:"missing_spec,omitempty"`
	Operations     []aclPermRow `json:"operations"`
}

// runACLPerms lists x-perm markers for registered operations.
func (c *CLI) runACLPerms(cmd *cobra.Command, args []string) error {
	jsonOut, err := commandJSONOutputRequested(cmd)
	if err != nil {
		return err
	}
	showAll, _ := cmd.Flags().GetBool("all")
	match, _ := cmd.Flags().GetString("match")
	profile := c.profileFromCmd(cmd)

	names, err := c.aclPermsAPINames(args)
	if err != nil {
		return err
	}
	rows, missing := c.collectACLPermRows(cmd.Context(), profile, names)
	rows = filterACLPermRows(rows, match, showAll)
	report := c.aclPermsReport(profile, rows, missing)
	if jsonOut {
		return c.writePrettyJSON(report)
	}
	return c.printACLPermsReport(report)
}

func (c *CLI) aclPermsAPINames(args []string) ([]string, error) {
	if c.cfg == nil {
		return nil, nil
	}
	if len(args) > 0 {
		seen := make(map[string]bool, len(args))
		names := make([]string, 0, len(args))
		for _, name := range args {
			if _, ok := c.cfg.APIs[name]; !ok {
				return nil, fmt.Errorf("api %q is not registered", name)
			}
			if !seen[name] {
				seen[name] = true
				names = append(names, name)
			}
		}
		sort.Strings(names)
		return names, nil
	}
	names := make([]string, 0, len(c.cfg.APIs))
	for name := range c.cfg.APIs {
		names = append(names, name)
	}
	sort.Strings(names)
	return names, nil
}

// aclAPIVisibleFromSet mirrors aclAllowsAPI without re-reading the spec cache,
// so listing thousands of operations stays cheap.
func (c *CLI) aclAPIVisibleFromSet(set spec.OperationSet) bool {
	if !c.aclEnabled() {
		return true
	}
	if c.aclDenyAll {
		return false
	}
	if c.aclErr != nil || c.aclRes == nil {
		return c.aclVisibilityFailOpen()
	}
	for _, op := range set.Operations {
		if c.aclAllowsPerm(op.Perm) {
			return true
		}
	}
	return false
}

func (c *CLI) collectACLPermRows(ctx context.Context, profile string, names []string) ([]aclPermRow, []string) {
	if profile == "" {
		profile = "default"
	}
	rows := make([]aclPermRow, 0)
	missing := make([]string, 0)
	for _, name := range names {
		apiCfg := c.cfg.APIs[name]
		set, _, ok := c.cachedOperationSetStatusForAPI(name, apiCfg, profile)
		if !ok {
			// A freshly registered API may only have the raw spec cached. Rebuild
			// the operation metadata from the local spec/source so "acl perms"
			// works immediately without requiring a separate api sync.
			if rebuilt, rebuiltOK, err := c.operationSetForAPI(ctx, name, apiCfg, profile, false); err == nil && rebuiltOK {
				set, ok = rebuilt, true
			}
		}
		if !ok {
			missing = append(missing, name)
			continue
		}
		base := effectiveOperationBase(apiCfg, profile)
		apiVisible := c.aclAPIVisibleFromSet(set)
		for _, op := range set.Operations {
			rows = append(rows, aclPermRow{
				API:         name,
				Command:     operationCommandName(op, base),
				OperationID: op.ID,
				Method:      strings.ToUpper(op.Method),
				Path:        op.Path,
				XPerm:       op.Perm,
				Unmarked:    op.Perm == "",
				Visible:     apiVisible && !op.XCLI.Ignore && c.aclAllowsPerm(op.Perm),
				XCLIIgnore:  op.XCLI.Ignore,
				XCLIHidden:  op.XCLI.Hidden,
			})
		}
	}
	sort.SliceStable(rows, func(i, j int) bool {
		if rows[i].API != rows[j].API {
			return rows[i].API < rows[j].API
		}
		return rows[i].Command < rows[j].Command
	})
	return rows, missing
}

func filterACLPermRows(rows []aclPermRow, match string, showAll bool) []aclPermRow {
	match = strings.ToLower(strings.TrimSpace(match))
	out := make([]aclPermRow, 0, len(rows))
	for _, r := range rows {
		if !showAll && !r.Visible {
			continue
		}
		if match != "" && !aclPermRowMatches(r, match) {
			continue
		}
		out = append(out, r)
	}
	return out
}

func aclPermRowMatches(r aclPermRow, match string) bool {
	for _, v := range []string{r.API, r.Command, r.OperationID, r.Path, r.XPerm} {
		if strings.Contains(strings.ToLower(v), match) {
			return true
		}
	}
	return false
}

func (c *CLI) aclPermsReport(profile string, rows []aclPermRow, missing []string) aclPermsReport {
	report := aclPermsReport{
		Profile:        profile,
		ACLEnabled:     c.aclEnabled(),
		UnmarkedPolicy: "allow",
		Total:          len(rows),
		MissingSpec:    missing,
		Operations:     rows,
	}
	if c.cfg != nil && !c.cfg.ACL.ACLUnmarkedAllowed() {
		report.UnmarkedPolicy = "deny"
	}
	for _, r := range rows {
		if r.Visible {
			report.Visible++
		} else {
			report.Hidden++
		}
		if r.Unmarked {
			report.Unmarked++
		} else {
			report.Marked++
		}
	}
	return report
}

func aclPermDisplay(r aclPermRow, policy string) string {
	if r.Unmarked {
		return "(unmarked:" + policy + ")"
	}
	return r.XPerm
}

func (c *CLI) printACLPermsReport(report aclPermsReport) error {
	commandName := c.commandNameOrDefault()
	if len(report.MissingSpec) > 0 && c.Stderr != nil {
		fmt.Fprintf(c.Stderr, "* no spec cache for: %s (run \"%s api sync <name>\")\n",
			strings.Join(report.MissingSpec, ", "), commandName)
	}
	if len(report.Operations) == 0 {
		fmt.Fprintf(c.Stdout, "No operations to show. Try --all, --match, --rsh-profile, or run \"%s api sync <name>\".\n", commandName)
		return nil
	}
	apiW, cmdW, methodW, pathW, permW := 3, 7, 6, 4, 6
	for _, r := range report.Operations {
		apiW = max(apiW, len(r.API))
		cmdW = max(cmdW, len(r.Command))
		methodW = max(methodW, len(r.Method))
		pathW = max(pathW, len(r.Path))
		permW = max(permW, len(aclPermDisplay(r, report.UnmarkedPolicy)))
	}
	fmt.Fprintf(c.Stdout, "%-*s  %-*s  %-*s  %-*s  %-*s  %s\n",
		apiW, "API", cmdW, "COMMAND", methodW, "METHOD", pathW, "PATH", permW, "X-PERM", "VISIBLE")
	for _, r := range report.Operations {
		visible := "yes"
		if !r.Visible {
			visible = "no"
		}
		if r.XCLIHidden {
			visible += " (hidden)"
		}
		fmt.Fprintf(c.Stdout, "%-*s  %-*s  %-*s  %-*s  %-*s  %s\n",
			apiW, r.API, cmdW, r.Command, methodW, r.Method, pathW, r.Path,
			permW, aclPermDisplay(r, report.UnmarkedPolicy), visible)
	}
	aclState := "disabled"
	if report.ACLEnabled {
		aclState = "enabled"
	}
	operationWord := "operations"
	if report.Total == 1 {
		operationWord = "operation"
	}
	fmt.Fprintf(c.Stdout, "\n%d %s (%d visible, %d hidden), %d marked, %d unmarked; profile=%s acl=%s unmarked=%s\n",
		report.Total, operationWord, report.Visible, report.Hidden, report.Marked, report.Unmarked,
		report.Profile, aclState, report.UnmarkedPolicy)
	return nil
}
