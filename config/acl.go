package config

import (
	"fmt"
	"net/url"
	"strings"
	"time"
)

// ACLConfig configures per-user API/operation visibility and request
// enforcement. When Enabled is false or Request.URL is empty, Restish behaves
// exactly as it did before this feature existed: no RPC, no filtering.
type ACLConfig struct {
	// Enabled turns the ACL feature on. Default false.
	Enabled bool `json:"enabled,omitempty"`

	// Identity declares the user identity as an environment-variable template,
	// for example "${UCID}". It is resolved once and made available to request
	// templates through the reserved "${identity}" placeholder.
	Identity string `json:"identity,omitempty"`

	// IdentityRequired, when true, fails closed when the identity resolves to
	// an empty value. When false (default), an empty identity degrades to the
	// anonymous visibility mode.
	IdentityRequired bool `json:"identity_required,omitempty"`

	// MissingEnv controls what happens when an environment variable referenced
	// by a request template is unset: "empty" (default) substitutes an empty
	// string, "fail" returns a configuration error.
	MissingEnv string `json:"missing_env,omitempty"`

	// OmitEmpty, when true (default), omits request header/query/body fields
	// whose resolved value is empty.
	OmitEmpty *bool `json:"omit_empty,omitempty"`

	// Headers holds common headers applied to BOTH the identity→role and the
	// role→perms RPC (including all profiles). Values support ${VAR}
	// interpolation. Endpoint-specific headers override a common header of the
	// same name; a dynamic signer overrides both.
	Headers map[string]string `json:"headers,omitempty"`

	// Signer optionally invokes an external command before each ACL request to
	// compute dynamic headers such as X-Timestamp and X-Signature. It is
	// invoked once per outgoing request (after cache misses), with the request
	// context on stdin; the command returns a JSON object of headers on stdout.
	Signer ACLSignerConfig `json:"signer,omitempty"`

	// Request describes the per-user roles RPC (lightweight, per invocation).
	Request ACLRequestConfig `json:"request,omitempty"`

	// Policy describes the role→perms catalog RPC (shared, TTL-refreshed).
	Policy ACLRequestConfig `json:"policy,omitempty"`

	// Profiles holds per-environment overrides for the ACL endpoints, keyed by
	// the profile name selected with -p/--rsh-profile or RSH_PROFILE. The
	// profile name matches the API profile so business and ACL switch together.
	// When the active profile is absent (or its URL is empty), the top-level
	// Request/Policy are used as the fallback.
	Profiles map[string]*ACLProfileConfig `json:"profiles,omitempty"`

	// Cache controls ACL result caching.
	Cache ACLCacheConfig `json:"cache,omitempty"`

	// Visibility controls what happens to the visible command surface when the
	// ACL result is unavailable.
	Visibility ACLVisibilityConfig `json:"visibility,omitempty"`

	// Enforcement controls whether outbound requests are gated by the ACL.
	Enforcement ACLEnforcementConfig `json:"enforcement,omitempty"`

	// Management controls management-command authorization.
	Management ACLManagementConfig `json:"management,omitempty"`
}

// ACLSignerConfig describes an external command invoked before an ACL request
// to compute dynamic headers (e.g. a timestamp plus an HMAC signature).
//
// The command is executed with the request context as JSON on stdin:
//
//	{"method":"GET","url":"https://...","path":"/v1/user/roles",
//	 "headers":{"X-AK":"..."},"body":"","identity":"u-123"}
//
// It must write a JSON object on stdout whose "headers" map contains the
// header name/value pairs to set on the outgoing request:
//
//	{"headers":{"X-Timestamp":"1796...","X-Signature":"<base64>"}}
//
// A header key with a null value removes that header. Extra environment
// variables can be supplied via Env (values support ${VAR} interpolation).
type ACLSignerConfig struct {
	// Algorithm selects a built-in signer so no external script is required.
	// Two forms:
	//   preset  : "aksk-zeta" reproduces Spec Gateway AkSkVerifier.sign
	//             (canonical = AK+"\n"+<millis>, Base64(HMAC-SHA256(SK,...))).
	//   generic : an HMAC algorithm name — "hmac-sha256" (default when the
	//             Algorithm is set but not a preset), "hmac-sha1", "hmac-sha512".
	// Canonical/Inputs/Output below fully describe a generic signer; the preset
	// merely supplies defaults for those fields.
	// When empty, the external Command below is used if set; when both are
	// empty, no dynamic signing is performed.
	Algorithm string `json:"algorithm,omitempty"`

	// Encoding of the signature bytes: "base64" (default), "base64url", "hex".
	Encoding string `json:"encoding,omitempty"`

	// Timestamp controls the generated timestamp value used by ${timestamp}.
	Timestamp ACLSignerTimestampConfig `json:"timestamp,omitempty"`

	// Canonical is the string template that gets signed. Placeholders are
	// resolved from Inputs then from built-ins: ${ak} ${timestamp} ${body}
	// ${path} ${identity} ${nonce}. When empty, a preset-appropriate default
	// is used (aksk-zeta: "${ak}\n${timestamp}").
	Canonical string `json:"canonical,omitempty"`

	// Inputs maps placeholder names (without ${}) to a value source. Sources:
	//   {"env":"NAME"}     read environment variable NAME (supports ${VAR})
	//   {"builtin":"now"}  generated timestamp (millis or secs per Timestamp.Unit)
	//   {"builtin":"nonce"}random nonce string
	//   {"literal":"text"} static value (supports ${VAR} interpolation)
	// Built-ins ak/timestamp/body/path/identity/nonce are available even when
	// not listed here; listing them overrides the built-in value.
	Inputs map[string]ACLSignerValueSource `json:"inputs,omitempty"`

	// Secret is the HMAC key source (same shape as an input). Defaults to
	// {"env": SKEnv} for compatibility.
	Secret ACLSignerValueSource `json:"secret,omitempty"`

	// Output maps logical names to the header name they are injected as.
	// Logical names: ak, timestamp, signature, and any custom input name.
	// Defaults (aksk-zeta): ak→X-AK, timestamp→X-Timestamp,
	// signature→X-Signature. A mapping to "" suppresses that header.
	Output map[string]string `json:"output,omitempty"`

	// AKEnv / SKEnv name the environment variables for the legacy preset.
	// Defaults: AK / SK. Kept for backward compatibility; in generic mode
	// prefer Inputs/Secret.
	AKEnv string `json:"ak_env,omitempty"`
	SKEnv string `json:"sk_env,omitempty"`

	Command string            `json:"command,omitempty"`
	Args    []string          `json:"args,omitempty"`
	Env     map[string]string `json:"env,omitempty"`
	Timeout string            `json:"timeout,omitempty"`
}

// ACLSignerTimestampConfig controls the ${timestamp} built-in.
type ACLSignerTimestampConfig struct {
	// Unit is "ms" (Unix milliseconds, default) or "s" (Unix seconds).
	Unit string `json:"unit,omitempty"`
}

// ACLSignerValueSource describes where one signing placeholder gets its value.
// Exactly one of Env, Builtin or Literal should be set.
type ACLSignerValueSource struct {
	Env     string `json:"env,omitempty"`
	Builtin string `json:"builtin,omitempty"`
	Literal string `json:"literal,omitempty"`
}

// AKEnvName returns the environment variable name holding the access key.
func (s ACLSignerConfig) AKEnvName() string {
	if strings.TrimSpace(s.AKEnv) != "" {
		return s.AKEnv
	}
	return "AK"
}

// SKEnvName returns the environment variable name holding the secret key.
func (s ACLSignerConfig) SKEnvName() string {
	if strings.TrimSpace(s.SKEnv) != "" {
		return s.SKEnv
	}
	return "SK"
}

// IsPreset reports whether the legacy aksk-zeta shortcut is selected.
func (s ACLSignerConfig) IsPreset() bool {
	return strings.EqualFold(strings.TrimSpace(s.Algorithm), "aksk-zeta")
}

// ACLRequestConfig describes the HTTP request used to fetch a user's visibility.
type ACLRequestConfig struct {
	Method      string            `json:"method,omitempty"`
	URL         string            `json:"url,omitempty"`
	ContentType string            `json:"content_type,omitempty"`
	Headers     map[string]string `json:"headers,omitempty"`
	Query       map[string]string `json:"query,omitempty"`
	Body        map[string]any    `json:"body,omitempty"`
	Timeout     string            `json:"timeout,omitempty"`
}

// ACLProfileConfig holds the per-environment ACL endpoint overrides for one
// profile.
type ACLProfileConfig struct {
	Request ACLRequestConfig `json:"request,omitempty"`
	Policy  ACLRequestConfig `json:"policy,omitempty"`
}

// ACLCacheConfig controls ACL result caching, keyed by the resolved identity.
type ACLCacheConfig struct {
	TTL                   string `json:"ttl,omitempty"`
	PolicyTTL             string `json:"policy_ttl,omitempty"`
	NegativeTTL           string `json:"negative_ttl,omitempty"`
	MaxStale              string `json:"max_stale,omitempty"`
	EnforcementMaxStale   string `json:"enforcement_max_stale,omitempty"`
	KeyPrefix             string `json:"key_prefix,omitempty"`
	KeySuffix             string `json:"key_suffix,omitempty"`
	IncludeRawIdentityKey bool   `json:"include_raw_identity_in_filename,omitempty"`
	Dir                   string `json:"dir,omitempty"`
}

// ACLVisibilityConfig controls the command surface when the ACL is unavailable.
type ACLVisibilityConfig struct {
	FailMode      string `json:"fail_mode,omitempty"`
	AnonymousMode string `json:"anonymous_mode,omitempty"`
	// Unmarked controls operations whose OpenAPI spec has no x-perm marker.
	// "allow" (default) keeps them visible to everyone; "deny" hides them
	// (deny-by-default).
	Unmarked string `json:"unmarked,omitempty"`
}

// ACLEnforcementConfig controls outbound-request gating.
type ACLEnforcementConfig struct {
	// Enabled turns on outbound-request gating. Defaults to true when the ACL
	// feature itself is enabled. Set false to keep visibility filtering but
	// disable request enforcement.
	Enabled       *bool  `json:"enabled,omitempty"`
	FailMode      string `json:"fail_mode,omitempty"`
	WriteFailMode string `json:"write_fail_mode,omitempty"`
	UnmatchedURLs string `json:"unmatched_urls,omitempty"`
}

// ACLEnforcementEnabled reports whether enforcement is active. It defaults to
// true when unset.
func (c ACLConfig) ACLEnforcementEnabled() bool {
	return boolDefault(c.Enforcement.Enabled, true)
}

// ACLManagementConfig controls management-command authorization.
type ACLManagementConfig struct {
	DenyByDefault     *bool    `json:"deny_by_default,omitempty"`
	BootstrapConnect  *bool    `json:"bootstrap_connect,omitempty"`
	Allow             []string `json:"allow,omitempty"`
	RequireCapability string   `json:"require_capability,omitempty"`
}

const (
	aclFailOpen   = "open"
	aclFailClosed = "closed"
	aclAllow      = "allow"
	aclDeny       = "deny"
	aclEmpty      = "empty"
	aclFail       = "fail"
)

// ACLOmitEmpty reports whether empty template values should be omitted from the
// outgoing request. The default is true.
func (c ACLConfig) ACLOmitEmpty() bool {
	return boolDefault(c.OmitEmpty, true)
}

// ACLUnmarkedAllowed reports whether operations without an x-perm marker are
// visible. The default is true (unmarked operations are visible).
func (c ACLConfig) ACLUnmarkedAllowed() bool {
	return c.Visibility.Unmarked != aclDeny
}

// EffectiveRequest returns the identity→role request config for the active
// profile, falling back to the top-level Request when the profile is empty,
// absent, or has no URL.
func (c ACLConfig) EffectiveRequest(profile string) ACLRequestConfig {
	if profile != "" {
		if p := c.Profiles[profile]; p != nil && strings.TrimSpace(p.Request.URL) != "" {
			return p.Request
		}
	}
	return c.Request
}

// EffectivePolicy returns the role→perms policy config for the active profile,
// falling back to the top-level Policy when the profile is empty, absent, or
// has no URL.
func (c ACLConfig) EffectivePolicy(profile string) ACLRequestConfig {
	if profile != "" {
		if p := c.Profiles[profile]; p != nil && strings.TrimSpace(p.Policy.URL) != "" {
			return p.Policy
		}
	}
	return c.Policy
}

// ACLDenyManagementByDefault reports the default management-command policy.
func (c ACLConfig) ACLDenyManagementByDefault() bool {
	return boolDefault(c.Management.DenyByDefault, true)
}

// ACLBootstrapConnect reports whether api connect is allowed while zero APIs
// are registered.
func (c ACLConfig) ACLBootstrapConnect() bool {
	return boolDefault(c.Management.BootstrapConnect, true)
}

func boolDefault(p *bool, def bool) bool {
	if p == nil {
		return def
	}
	return *p
}

// ValidateACL validates the acl config block. It returns nil when the feature
// is disabled or unconfigured.
func ValidateACL(acl *ACLConfig) error {
	if acl == nil || !acl.Enabled {
		return nil
	}
	if acl.Identity != "" && strings.Contains(acl.Identity, "${identity}") {
		return fmt.Errorf("acl.identity must not reference the reserved ${identity} placeholder")
	}
	if acl.MissingEnv != "" && acl.MissingEnv != aclEmpty && acl.MissingEnv != aclFail {
		return fmt.Errorf("acl.missing_env must be %q or %q", aclEmpty, aclFail)
	}
	if err := validateACLMode("acl.visibility.fail_mode", acl.Visibility.FailMode, true); err != nil {
		return err
	}
	if err := validateACLMode("acl.visibility.anonymous_mode", acl.Visibility.AnonymousMode, true); err != nil {
		return err
	}
	if acl.Visibility.Unmarked != "" && acl.Visibility.Unmarked != aclAllow && acl.Visibility.Unmarked != aclDeny {
		return fmt.Errorf("acl.visibility.unmarked must be %q or %q", aclAllow, aclDeny)
	}
	if err := validateACLMode("acl.enforcement.fail_mode", acl.Enforcement.FailMode, true); err != nil {
		return err
	}
	if err := validateACLMode("acl.enforcement.write_fail_mode", acl.Enforcement.WriteFailMode, true); err != nil {
		return err
	}
	if acl.Enforcement.UnmatchedURLs != "" && acl.Enforcement.UnmatchedURLs != aclAllow && acl.Enforcement.UnmatchedURLs != aclDeny {
		return fmt.Errorf("acl.enforcement.unmatched_urls must be %q or %q", aclAllow, aclDeny)
	}
	if err := validateACLDuration("acl.request.timeout", acl.Request.Timeout); err != nil {
		return err
	}
	if alg := strings.TrimSpace(acl.Signer.Algorithm); alg != "" {
		if !aclSignerAlgorithmValid(alg) {
			return fmt.Errorf("acl.signer.algorithm must be %q or one of hmac-sha256/hmac-sha1/hmac-sha512, got %q", "aksk-zeta", alg)
		}
	}
	if enc := strings.TrimSpace(acl.Signer.Encoding); enc != "" {
		switch strings.ToLower(enc) {
		case "base64", "base64url", "hex":
		default:
			return fmt.Errorf("acl.signer.encoding must be base64/base64url/hex, got %q", enc)
		}
	}
	if unit := strings.TrimSpace(acl.Signer.Timestamp.Unit); unit != "" {
		if unit != "s" && unit != "ms" {
			return fmt.Errorf("acl.signer.timestamp.unit must be %q or %q, got %q", "s", "ms", unit)
		}
	}
	if acl.Signer.Command != "" {
		if err := validateACLDuration("acl.signer.timeout", acl.Signer.Timeout); err != nil {
			return err
		}
	}
	for _, d := range []struct {
		name string
		raw  string
	}{
		{"acl.cache.ttl", acl.Cache.TTL},
		{"acl.cache.policy_ttl", acl.Cache.PolicyTTL},
		{"acl.cache.negative_ttl", acl.Cache.NegativeTTL},
		{"acl.cache.max_stale", acl.Cache.MaxStale},
		{"acl.cache.enforcement_max_stale", acl.Cache.EnforcementMaxStale},
	} {
		if err := validateACLDuration(d.name, d.raw); err != nil {
			return err
		}
	}
	if err := validateACLEndpoint("acl.request", acl.Request); err != nil {
		return err
	}
	if err := validateACLEndpoint("acl.policy", acl.Policy); err != nil {
		return err
	}
	for name, prof := range acl.Profiles {
		if prof == nil {
			continue
		}
		if err := validateACLEndpoint(fmt.Sprintf("acl.profiles.%s.request", name), prof.Request); err != nil {
			return err
		}
		if err := validateACLEndpoint(fmt.Sprintf("acl.profiles.%s.policy", name), prof.Policy); err != nil {
			return err
		}
	}
	return nil
}

func validateACLEndpoint(name string, req ACLRequestConfig) error {
	if req.URL == "" {
		return nil
	}
	// A URL containing ${VAR} placeholders (e.g. "${ACL_BASE}/roles") cannot
	// be checked for a host here — the placeholder is only resolved at request
	// time. Skip the static host check and let the runtime http client validate
	// the interpolated URL.
	if strings.Contains(req.URL, "${") {
		return nil
	}
	u, err := url.Parse(req.URL)
	if err != nil || u.Host == "" {
		return fmt.Errorf("%s.url must be an absolute URL with a host", name)
	}
	method := strings.ToUpper(strings.TrimSpace(req.Method))
	if method == "" {
		method = defaultACLMethod(req)
	}
	switch method {
	case "GET", "POST", "PUT", "PATCH":
	default:
		return fmt.Errorf("%s.method %q is not supported", name, method)
	}
	if method == "GET" && len(req.Body) > 0 {
		return fmt.Errorf("%s.body is not allowed with method GET", name)
	}
	return nil
}

func defaultACLMethod(req ACLRequestConfig) string {
	if len(req.Body) > 0 {
		return "POST"
	}
	return "GET"
}

func validateACLMode(name, value string, allowEmpty bool) error {
	if value == "" && allowEmpty {
		return nil
	}
	if value != aclFailOpen && value != aclFailClosed {
		return fmt.Errorf("%s must be %q or %q", name, aclFailOpen, aclFailClosed)
	}
	return nil
}

func validateACLDuration(name, raw string) error {
	if strings.TrimSpace(raw) == "" {
		return nil
	}
	if _, err := parseACLDuration(raw); err != nil {
		return fmt.Errorf("%s: %w", name, err)
	}
	return nil
}

// aclSignerAlgorithmValid accepts the legacy preset name or a generic HMAC
// algorithm name.
func aclSignerAlgorithmValid(alg string) bool {
	switch strings.ToLower(alg) {
	case "aksk-zeta", "hmac-sha256", "hmac-sha1", "hmac-sha512":
		return true
	}
	return false
}

// parseACLDuration parses a duration string such as "30s", "5m", "2h" or
// "1h30m". Bare integers are rejected to avoid second/millisecond ambiguity.
func parseACLDuration(raw string) (time.Duration, error) {
	s := strings.TrimSpace(raw)
	if s == "" {
		return 0, fmt.Errorf("must not be empty")
	}
	if allDigits(s) {
		return 0, fmt.Errorf("must include a unit (e.g. \"30s\", \"5m\", \"2h\"); bare integers are ambiguous")
	}
	d, err := time.ParseDuration(s)
	if err != nil {
		return 0, fmt.Errorf("invalid duration %q", raw)
	}
	if d <= 0 {
		return 0, fmt.Errorf("must be greater than 0")
	}
	return d, nil
}

func allDigits(s string) bool {
	if s == "" {
		return false
	}
	for _, r := range s {
		if r < '0' || r > '9' {
			return false
		}
	}
	return true
}
