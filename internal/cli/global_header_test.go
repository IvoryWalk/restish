package cli_test

import (
	"testing"
)

// TestGlobalHeadersAppliedToEveryAPI verifies top-level "headers" are sent on
// requests to every registered API without per-profile configuration.
func TestGlobalHeadersAppliedToEveryAPI(t *testing.T) {
	cfg := `{
		"headers": ["X-Global: gvalue"],
		"apis": {
			"myapi": {"base_url": "https://api.example.com"},
			"other": {"base_url": "https://other.example.com"}
		}
	}`
	app, rr := newAPIRecorderApp(t, cfg)

	app.Run("get", "myapi/items")
	if got := rr.Last().Header.Get("X-Global"); got != "gvalue" {
		t.Errorf("myapi X-Global = %q, want gvalue", got)
	}
	app.Run("get", "other/items")
	if got := rr.Last().Header.Get("X-Global"); got != "gvalue" {
		t.Errorf("other X-Global = %q, want gvalue", got)
	}
}

// TestGlobalHeaderPrecedence verifies: profile header overrides global header,
// and an explicit -H flag overrides both.
func TestGlobalHeaderPrecedence(t *testing.T) {
	cfg := `{
		"headers": ["X-Tier: global", "X-GlobalOnly: keep"],
		"apis": {
			"myapi": {
				"base_url": "https://api.example.com",
				"profiles": {"default": {"headers": ["X-Tier: profile"]}}
			}
		}
	}`
	app, rr := newAPIRecorderApp(t, cfg)

	app.Run("get", "myapi/items")
	if got := rr.Last().Header.Get("X-Tier"); got != "profile" {
		t.Errorf("profile should override global: X-Tier = %q", got)
	}
	if got := rr.Last().Header.Get("X-GlobalOnly"); got != "keep" {
		t.Errorf("global-only header missing: %q", got)
	}

	app.Run("get", "myapi/items", "-H", "X-Tier: explicit")
	if got := rr.Last().Header.Get("X-Tier"); got != "explicit" {
		t.Errorf("flag should override profile+global: X-Tier = %q", got)
	}
}

// TestGlobalHeadersOnBareURL verifies global headers also apply to raw URLs
// that do not resolve to any registered API.
func TestGlobalHeadersOnBareURL(t *testing.T) {
	cfg := `{"headers": ["X-Global: gvalue"]}`
	app, rr := newAPIRecorderApp(t, cfg)

	app.Run("get", "https://api.example.com/items")
	if got := rr.Last().Header.Get("X-Global"); got != "gvalue" {
		t.Errorf("bare URL X-Global = %q, want gvalue", got)
	}
}
