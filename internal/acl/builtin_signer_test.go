package acl

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/rest-sh/restish/v2/config"
)

// TestSignAKSKZetaVector reproduces Spec Gateway AkSkVerifier.sign with a
// fixed timestamp so the output can be compared against a known vector.
func TestSignAKSKZetaVector(t *testing.T) {
	cases := []struct {
		ak, sk, ts, want string
	}{
		{"ak-test", "sk-test", "1700000000000", "Oj2zRmLYbYurhSs90xFZfudmENlvRtLoKxpF+Qs3l98="},
		{"AK123", "SKxyz", "1796000000123", "YJvkJ1SKyddmgO1GcuWQB/WYsSpx4/W48Ig4GOT3OEo="},
	}
	for _, c := range cases {
		tsMs, err := strconv.ParseInt(c.ts, 10, 64)
		if err != nil {
			t.Fatal(err)
		}
		sig, ts := signAKSKZeta(c.ak, c.sk, tsMs)
		if ts != c.ts {
			t.Errorf("timestamp = %q, want %q", ts, c.ts)
		}
		if sig != c.want {
			t.Errorf("sign(%q,%q,%q) = %q, want %q", c.ak, c.sk, c.ts, sig, c.want)
		}
		// Independently recompute with the standard library to guard against
		// canonical-string drift (must be exactly AK + "\n" + timestamp).
		mac := hmac.New(sha256.New, []byte(c.sk))
		_, _ = mac.Write([]byte(c.ak + "\n" + c.ts))
		if want := base64.StdEncoding.EncodeToString(mac.Sum(nil)); sig != want {
			t.Errorf("signature does not match independent HMAC: got %q want %q", sig, want)
		}
	}
}

// TestBuiltinSignerEnvRead verifies AK/SK come from the process environment
// (via the lookup resolver) and missing credentials produce a clear error.
func TestBuiltinSignerEnvRead(t *testing.T) {
	cfg := config.ACLConfig{
		Signer: config.ACLSignerConfig{Algorithm: "aksk-zeta"},
	}
	l, _ := NewLoader(cfg, "")
	l.SetLookup(func(k string) (string, bool) {
		switch k {
		case "AK":
			return "my-ak", true
		case "SK":
			return "my-sk", true
		default:
			return "", false
		}
	})
	l.SetNow(func() time.Time { return time.UnixMilli(1700000000000) })

	updates, err := l.runBuiltinSigner(signerInput{})
	if err != nil {
		t.Fatalf("runBuiltinSigner: %v", err)
	}
	if got := deref(updates["X-AK"]); got != "my-ak" {
		t.Errorf("X-AK = %q", got)
	}
	if got := deref(updates["X-Timestamp"]); got != "1700000000000" {
		t.Errorf("X-Timestamp = %q (want millis)", got)
	}
	if got := deref(updates["X-Signature"]); got != "FIqb8xd/U0Ji442hq8kfmj8HckiC6yG3EUBx362fDNo=" {
		t.Errorf("X-Signature = %q", got)
	}

	// Missing SK must fail loudly rather than send an unsigned request.
	l.SetLookup(func(k string) (string, bool) {
		if k == "AK" {
			return "my-ak", true
		}
		return "", false
	})
	if _, err := l.runBuiltinSigner(signerInput{}); err == nil || !strings.Contains(err.Error(), "SK") {
		t.Fatalf("expected SK env error, got %v", err)
	}

	// Custom env names are honored.
	cfg2 := config.ACLConfig{Signer: config.ACLSignerConfig{Algorithm: "aksk-zeta", AKEnv: "AGENT_AK", SKEnv: "AGENT_SK"}}
	l2, _ := NewLoader(cfg2, "")
	l2.SetLookup(func(k string) (string, bool) {
		if k == "AGENT_AK" {
			return "a", true
		}
		if k == "AGENT_SK" {
			return "s", true
		}
		return "", false
	})
	if _, err := l2.runBuiltinSigner(signerInput{}); err != nil {
		t.Fatalf("custom env names: %v", err)
	}
}

// TestBuiltinSignerEndToEnd drives a real ACL request through a mock server
// and verifies the exact headers the gateway would receive.
func TestBuiltinSignerEndToEnd(t *testing.T) {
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
		Signer:   config.ACLSignerConfig{Algorithm: "aksk-zeta"},
		Request: config.ACLRequestConfig{
			URL:     srv.URL + "/v1/user/roles",
			Headers: map[string]string{"X-Ucid": "${identity}"},
		},
		Policy: config.ACLRequestConfig{URL: srv.URL + "/v1/policy"},
		Cache:  config.ACLCacheConfig{TTL: "1m"},
	}
	l, _ := NewLoader(cfg, "")
	l.SetLookup(func(k string) (string, bool) {
		switch k {
		case "UCID":
			return "1000000023110629", true
		case "AK":
			return "ak-live", true
		case "SK":
			return "sk-live", true
		}
		return "", false
	})
	fixed := time.UnixMilli(1796000000123)
	l.SetNow(func() time.Time { return fixed })

	res := l.Load(context.Background(), "1000000023110629")
	if res.Err != nil {
		t.Fatalf("Load: %v", res.Err)
	}
	if got.Get("X-AK") != "ak-live" {
		t.Errorf("sent X-AK = %q", got.Get("X-AK"))
	}
	if got.Get("X-Timestamp") != "1796000000123" {
		t.Errorf("sent X-Timestamp = %q", got.Get("X-Timestamp"))
	}
	mac := hmac.New(sha256.New, []byte("sk-live"))
	_, _ = mac.Write([]byte("ak-live\n1796000000123"))
	wantSig := base64.StdEncoding.EncodeToString(mac.Sum(nil))
	if got.Get("X-Signature") != wantSig {
		t.Errorf("sent X-Signature = %q, want %q", got.Get("X-Signature"), wantSig)
	}
	if got.Get("X-Ucid") != "1000000023110629" {
		t.Errorf("sent X-Ucid = %q", got.Get("X-Ucid"))
	}
	if got.Get("X-Nonce") != "" {
		t.Errorf("X-Nonce must be absent (去 nonce 版), got %q", got.Get("X-Nonce"))
	}
}

func deref(p *string) string {
	if p == nil {
		return ""
	}
	return *p
}
