package config

import "testing"

func TestValidateACLDisabledIsNoop(t *testing.T) {
	if err := ValidateACL(&ACLConfig{}); err != nil {
		t.Fatalf("disabled ACL should be valid: %v", err)
	}
	if err := ValidateACL(nil); err != nil {
		t.Fatalf("nil ACL should be valid: %v", err)
	}
}

func TestValidateACLDurations(t *testing.T) {
	ok := ACLConfig{
		Enabled: true,
		Request: ACLRequestConfig{URL: "https://policy.example.com/v"},
		Cache:   ACLCacheConfig{TTL: "60s", NegativeTTL: "30s", MaxStale: "5m"},
	}
	if err := ValidateACL(&ok); err != nil {
		t.Fatalf("valid durations should pass: %v", err)
	}
	bad := ok
	bad.Cache.TTL = "60"
	if err := ValidateACL(&bad); err == nil {
		t.Fatal("bare integer duration should be rejected")
	}
	bad = ok
	bad.Cache.TTL = "0s"
	if err := ValidateACL(&bad); err == nil {
		t.Fatal("zero duration should be rejected")
	}
}

func TestValidateACLIdentitySelfReference(t *testing.T) {
	bad := ACLConfig{
		Enabled:  true,
		Identity: "${identity}",
		Request:  ACLRequestConfig{URL: "https://policy.example.com/v"},
	}
	if err := ValidateACL(&bad); err == nil {
		t.Fatal("identity must not reference ${identity}")
	}
}

func TestValidateACLBodyWithGet(t *testing.T) {
	bad := ACLConfig{
		Enabled: true,
		Request: ACLRequestConfig{
			Method: "GET",
			URL:    "https://policy.example.com/v",
			Body:   map[string]any{"subject": "${identity}"},
		},
	}
	if err := ValidateACL(&bad); err == nil {
		t.Fatal("body must not be allowed with GET")
	}
}

func TestValidateACLBadURL(t *testing.T) {
	bad := ACLConfig{Enabled: true, Request: ACLRequestConfig{URL: "not-a-url"}}
	if err := ValidateACL(&bad); err == nil {
		t.Fatal("non-absolute URL should be rejected")
	}
}

func TestValidateACLEndpointWithTemplate(t *testing.T) {
	// A URL with a ${VAR} placeholder can't be validated for a host statically;
	// it is interpolated at runtime. It must pass validation.
	ok := ACLConfig{
		Enabled: true,
		Request: ACLRequestConfig{URL: "${ACL_BASE}/roles"},
		Policy:  ACLRequestConfig{URL: "${ACL_BASE}/policy"},
	}
	if err := ValidateACL(&ok); err != nil {
		t.Fatalf("templated endpoint URL should pass validation: %v", err)
	}
}

func TestValidateACLBadFailMode(t *testing.T) {
	bad := ACLConfig{
		Enabled:    true,
		Request:    ACLRequestConfig{URL: "https://policy.example.com/v"},
		Visibility: ACLVisibilityConfig{FailMode: "bogus"},
	}
	if err := ValidateACL(&bad); err == nil {
		t.Fatal("bad fail_mode should be rejected")
	}
}

func TestValidateACLBadUnmarked(t *testing.T) {
	bad := ACLConfig{
		Enabled:    true,
		Request:    ACLRequestConfig{URL: "https://policy.example.com/v"},
		Visibility: ACLVisibilityConfig{Unmarked: "bogus"},
	}
	if err := ValidateACL(&bad); err == nil {
		t.Fatal("bad unmarked should be rejected")
	}
	ok := bad
	ok.Visibility.Unmarked = "deny"
	if err := ValidateACL(&ok); err != nil {
		t.Fatalf("unmarked=deny should pass: %v", err)
	}
}

func TestValidateACLPolicyEndpoint(t *testing.T) {
	ok := ACLConfig{
		Enabled: true,
		Request: ACLRequestConfig{URL: "https://policy.example.com/roles"},
		Policy:  ACLRequestConfig{URL: "https://policy.example.com/policy"},
	}
	if err := ValidateACL(&ok); err != nil {
		t.Fatalf("valid endpoints should pass: %v", err)
	}
	bad := ok
	bad.Policy.URL = "not-a-url"
	if err := ValidateACL(&bad); err == nil {
		t.Fatal("non-absolute policy URL should be rejected")
	}
	bad = ok
	bad.Policy.Body = map[string]any{"x": "y"}
	bad.Policy.Method = "GET"
	if err := ValidateACL(&bad); err == nil {
		t.Fatal("policy body with GET should be rejected")
	}
	bad = ok
	bad.Cache.PolicyTTL = "5"
	if err := ValidateACL(&bad); err == nil {
		t.Fatal("bare-integer policy_ttl should be rejected")
	}
}

func TestACLDefaults(t *testing.T) {
	c := ACLConfig{}
	if !c.ACLOmitEmpty() {
		t.Fatal("omit_empty should default true")
	}
	if !c.ACLDenyManagementByDefault() {
		t.Fatal("deny_by_default should default true")
	}
	if !c.ACLBootstrapConnect() {
		t.Fatal("bootstrap_connect should default true")
	}
	if !c.ACLEnforcementEnabled() {
		t.Fatal("enforcement should default enabled")
	}
	if !c.ACLUnmarkedAllowed() {
		t.Fatal("unmarked should default allow")
	}
	c.Visibility.Unmarked = "deny"
	if c.ACLUnmarkedAllowed() {
		t.Fatal("unmarked=deny should flip ACLUnmarkedAllowed to false")
	}
	off := false
	c.Enforcement.Enabled = &off
	if c.ACLEnforcementEnabled() {
		t.Fatal("enforcement should honor explicit false")
	}
}

func TestACLEffectiveRequestProfile(t *testing.T) {
	global := ACLRequestConfig{URL: "https://iam.example.com/roles"}
	prod := ACLRequestConfig{URL: "https://iam.prod.example.com/roles"}
	c := ACLConfig{
		Request:  global,
		Profiles: map[string]*ACLProfileConfig{"prod": {Request: prod}},
	}
	if got := c.EffectiveRequest("prod").URL; got != prod.URL {
		t.Fatalf("prod profile should override, got %q", got)
	}
	if got := c.EffectiveRequest("staging").URL; got != global.URL {
		t.Fatalf("absent profile should fall back to global, got %q", got)
	}
	if got := c.EffectiveRequest("").URL; got != global.URL {
		t.Fatalf("empty profile should fall back to global, got %q", got)
	}
}

func TestACLEffectivePolicyProfileEmptyURL(t *testing.T) {
	global := ACLRequestConfig{URL: "https://iam.example.com/policy"}
	c := ACLConfig{
		Policy:   global,
		Profiles: map[string]*ACLProfileConfig{"prod": {}}, // empty URL
	}
	if got := c.EffectivePolicy("prod").URL; got != global.URL {
		t.Fatalf("empty profile URL should fall back to global, got %q", got)
	}
}

func TestValidateACLProfileEndpoint(t *testing.T) {
	ok := ACLConfig{
		Enabled: true,
		Request: ACLRequestConfig{URL: "https://iam.example.com/roles"},
		Policy:  ACLRequestConfig{URL: "https://iam.example.com/policy"},
		Profiles: map[string]*ACLProfileConfig{
			"prod": {Request: ACLRequestConfig{URL: "https://iam.prod.example.com/roles"}, Policy: ACLRequestConfig{URL: "https://iam.prod.example.com/policy"}},
		},
	}
	if err := ValidateACL(&ok); err != nil {
		t.Fatalf("valid profile endpoints should pass: %v", err)
	}
	bad := ok
	bad.Profiles["prod"] = &ACLProfileConfig{Request: ACLRequestConfig{URL: "not-a-url"}}
	if err := ValidateACL(&bad); err == nil {
		t.Fatal("bad profile URL should be rejected")
	}
}
