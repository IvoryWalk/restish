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
	off := false
	c.Enforcement.Enabled = &off
	if c.ACLEnforcementEnabled() {
		t.Fatal("enforcement should honor explicit false")
	}
}
