package acl

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/rest-sh/restish/v2/config"
)

// hmacNewForTest computes hex(HMAC-SHA256(sk, canonical)) for assertions.
func hmacNewForTest(sk, canonical string) string {
	mac := hmac.New(sha256.New, []byte(sk))
	_, _ = mac.Write([]byte(canonical))
	return hex.EncodeToString(mac.Sum(nil))
}

// TestGenericSignerAlgorithmEncodingTimeUnit verifies algorithm, encoding and
// timestamp unit are all config-driven (decoupled from the header protocol).
func TestGenericSignerAlgorithmEncodingTimeUnit(t *testing.T) {
	cases := []struct {
		name   string
		alg    string
		enc    string
		unit   string
		tsMs   int64
		wantTs string
		wantSig string
	}{
		{"hmac-sha256 base64 ms", "hmac-sha256", "base64", "ms", 1700000000000, "1700000000000", "Oj2zRmLYbYurhSs90xFZfudmENlvRtLoKxpF+Qs3l98="},
		{"hmac-sha1 hex s", "hmac-sha1", "hex", "s", 1700000000000, "1700000000", "a1bb36e3dab19d836a31ecea89489cd922b76a29"},
		{"hmac-sha512 base64url ms", "hmac-sha512", "base64url", "ms", 1700000000123, "1700000000123", "ZGHfXvopZvhDaMW17H4MNWTUQRiEgL89j2X398lzGXmhYKiLBfx6v3qSND5IqAOFtkrtbI1lK_-eeCtK3cJgCQ"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			cfg := config.ACLConfig{Signer: config.ACLSignerConfig{
				Algorithm: c.alg,
				Encoding:  c.enc,
				Timestamp: config.ACLSignerTimestampConfig{Unit: c.unit},
				Canonical: "${ak}\n${timestamp}",
			}}
			l, _ := NewLoader(cfg, "")
			l.SetLookup(func(k string) (string, bool) {
				switch k {
				case "AK":
					return "ak-test", true
				case "SK":
					return "sk-test", true
				}
				return "", false
			})
			l.SetNow(func() time.Time { return time.UnixMilli(c.tsMs) })

			hdrs, err := l.runGenericSigner(signerInput{Path: "/v1/user/roles"})
			if err != nil {
				t.Fatalf("runGenericSigner: %v", err)
			}
			if got := deref(hdrs["X-AK"]); got != "ak-test" {
				t.Errorf("X-AK = %q", got)
			}
			if got := deref(hdrs["X-Timestamp"]); got != c.wantTs {
				t.Errorf("X-Timestamp = %q, want %q", got, c.wantTs)
			}
			if got := deref(hdrs["X-Signature"]); got != c.wantSig {
				t.Errorf("X-Signature = %q, want %q", got, c.wantSig)
			}
		})
	}
}

// TestGenericSignerCanonicalVariables exercises the full placeholder set and
// custom input sources, proving signed content is decoupled from the algorithm.
func TestGenericSignerCanonicalVariables(t *testing.T) {
	cfg := config.ACLConfig{Signer: config.ACLSignerConfig{
		Algorithm: "hmac-sha256",
		Encoding:  "base64",
		Canonical: "${ak}\n${timestamp}\n${path}\n${identity}\n${nonce}\n${body}",
		Inputs: map[string]config.ACLSignerValueSource{
			"nonce": {Builtin: "nonce"},
		},
		Output: map[string]string{
			"ak": "X-AK", "timestamp": "X-Timestamp", "signature": "X-Signature", "nonce": "X-Nonce",
		},
	}}
	l, _ := NewLoader(cfg, "")
	l.SetLookup(func(k string) (string, bool) {
		switch k {
		case "AK":
			return "ak-test", true
		case "SK":
			return "sk-test", true
		}
		return "", false
	})
	l.SetNow(func() time.Time { return time.UnixMilli(1700000000123) })

	// Force a deterministic nonce by overriding after generation is not
	// possible; instead verify the structure by recomputing from the emitted
	// header values through a second, direct render.
	hdrs, err := l.runGenericSigner(signerInput{
		Path: "/v1/user/roles", Identity: "u-9", Body: "BODY",
	})
	if err != nil {
		t.Fatalf("runGenericSigner: %v", err)
	}
	ts := deref(hdrs["X-Timestamp"])
	nonce := deref(hdrs["X-Nonce"])
	if ts != "1700000000123" {
		t.Errorf("timestamp = %q", ts)
	}
	if len(nonce) != 32 {
		t.Errorf("nonce length = %d, want 32 hex chars", len(nonce))
	}
	// Recompute the signature from the canonical string with a fixed nonce to
	// confirm the template ordering: ak, ts, path, identity, nonce, body.
	canonical := "ak-test\n" + ts + "\n/v1/user/roles\nu-9\n" + nonce + "\nBODY"
	v := signerValues{ak: "ak-test", timestamp: ts, path: "/v1/user/roles", identity: "u-9", nonce: nonce, body: "BODY", extra: map[string]string{}}
	rendered := renderCanonical(cfg.Signer.Canonical, v)
	if rendered != canonical {
		t.Errorf("canonical rendered incorrectly:\n got %q\nwant %q", rendered, canonical)
	}
	// Verify signature is base64(HMAC-SHA256) over the rendered canonical.
	mac := hmac.New(sha256.New, []byte("sk-test"))
	_, _ = mac.Write([]byte(rendered))
	wantSig := base64.StdEncoding.EncodeToString(mac.Sum(nil))
	if got := deref(hdrs["X-Signature"]); got != wantSig {
		t.Errorf("signature = %q, want %q (canonical %q)", got, wantSig, rendered)
	}
}

// TestGenericSignerOutputHeaderMapping proves header names are decoupled from
// the algorithm: custom logical→header mapping and explicit suppression work.
func TestGenericSignerOutputHeaderMapping(t *testing.T) {
	cfg := config.ACLConfig{Signer: config.ACLSignerConfig{
		Algorithm: "hmac-sha256",
		Canonical: "${ak}|${timestamp}",
		Output: map[string]string{
			"ak":        "X-Client-Id",
			"timestamp": "X-Clock",
			"signature": "X-Sign",
			"nonce":     "", // suppressed
		},
	}}
	l, _ := NewLoader(cfg, "")
	l.SetLookup(func(k string) (string, bool) {
		if k == "AK" {
			return "ak-test", true
		}
		if k == "SK" {
			return "sk-test", true
		}
		return "", false
	})
	l.SetNow(func() time.Time { return time.UnixMilli(1700000000123) })

	hdrs, err := l.runGenericSigner(signerInput{})
	if err != nil {
		t.Fatalf("runGenericSigner: %v", err)
	}
	if got := deref(hdrs["X-Client-Id"]); got != "ak-test" {
		t.Errorf("X-Client-Id = %q", got)
	}
	if got := deref(hdrs["X-Clock"]); got != "1700000000123" {
		t.Errorf("X-Clock = %q", got)
	}
	if got := deref(hdrs["X-Sign"]); got == "" {
		t.Errorf("X-Sign missing")
	}
	if _, exists := hdrs["X-Nonce"]; exists {
		t.Error("suppressed nonce header should not be present")
	}
	if _, exists := hdrs["X-AK"]; exists {
		t.Error("default X-AK should not be present with custom output mapping")
	}
}

// TestGenericSignerEndToEnd drives a real ACL request through a mock server
// with a fully custom signer config and verifies the emitted headers.
func TestGenericSignerEndToEnd(t *testing.T) {
	var got http.Header
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.Contains(r.URL.Path, "policy") {
			_, _ = w.Write([]byte(`{"roles":{"trader":["x"]}}`))
			return
		}
		got = r.Header.Clone()
		_, _ = w.Write([]byte(`{"roles":["trader"]}`))
	}))
	defer srv.Close()

	cfg := config.ACLConfig{
		Enabled:  true,
		Identity: "${UCID}",
		Signer: config.ACLSignerConfig{
			Algorithm: "hmac-sha256",
			Encoding:  "hex",
			Timestamp: config.ACLSignerTimestampConfig{Unit: "s"},
			Canonical: "${ak}\n${timestamp}\n${path}",
			Output: map[string]string{
				"ak": "X-AK", "timestamp": "X-Timestamp", "signature": "X-Signature",
			},
		},
		Request: config.ACLRequestConfig{URL: srv.URL + "/v1/user/roles"},
		Policy:  config.ACLRequestConfig{URL: srv.URL + "/v1/policy"},
		Cache:   config.ACLCacheConfig{TTL: "1m"},
	}
	l, _ := NewLoader(cfg, "")
	l.SetLookup(func(k string) (string, bool) {
		switch k {
		case "UCID":
			return "u-9", true
		case "AK":
			return "ak-test", true
		case "SK":
			return "sk-test", true
		}
		return "", false
	})
	l.SetNow(func() time.Time { return time.UnixMilli(1700000000123) })

	res := l.Load(context.Background(), "u-9")
	if res.Err != nil {
		t.Fatalf("Load: %v", res.Err)
	}
	if got.Get("X-AK") != "ak-test" {
		t.Errorf("sent X-AK = %q", got.Get("X-AK"))
	}
	if got.Get("X-Timestamp") != "1700000000" {
		t.Errorf("sent X-Timestamp = %q", got.Get("X-Timestamp"))
	}
	want := hmacNewForTest("sk-test", "ak-test\n1700000000\n/v1/user/roles")
	if got.Get("X-Signature") != want {
		t.Errorf("sent X-Signature = %q, want %q", got.Get("X-Signature"), want)
	}
}
