package acl

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha1"
	"crypto/sha256"
	"crypto/sha512"
	"encoding/base64"
	"encoding/hex"
	"fmt"
	"hash"
	"strconv"
	"strings"

	"github.com/rest-sh/restish/v2/config"
)

// signAKSKZeta reproduces Spec Gateway AkSkVerifier.sign() byte-for-byte.
//
// Java source (spec-gateway-service/.../AkSkVerifier.java):
//
//	String canonical = accessKey + "\n" + timestamp;
//	Mac mac = Mac.getInstance("HmacSHA256");
//	mac.init(new SecretKeySpec(secretKey.getBytes(UTF_8), "HmacSHA256"));
//	byte[] raw = mac.doFinal(canonical.getBytes(UTF_8));
//	return Base64.getEncoder().encodeToString(raw);
//
// The gateway verifies with AK + "\n" + timestamp, where timestamp is Unix
// milliseconds (System.currentTimeMillis()) and the skew window defaults to
// ±600s. There is NO nonce in this build ("去 nonce 版").
func signAKSKZeta(ak, sk string, timestampMillis int64) (signature string, timestamp string) {
	timestamp = strconv.FormatInt(timestampMillis, 10)
	canonical := ak + "\n" + timestamp
	mac := hmac.New(sha256.New, []byte(sk))
	_, _ = mac.Write([]byte(canonical))
	signature = base64.StdEncoding.EncodeToString(mac.Sum(nil))
	return signature, timestamp
}

// newHMAC returns the hash constructor for a generic algorithm name.
func newHMAC(alg string) (func() hash.Hash, error) {
	switch strings.ToLower(strings.TrimSpace(alg)) {
	case "", "hmac-sha256":
		return sha256.New, nil
	case "hmac-sha1":
		return sha1.New, nil
	case "hmac-sha512":
		return sha512.New, nil
	}
	return nil, fmt.Errorf("unsupported hmac algorithm %q", alg)
}

// encodeSignature applies the configured encoding to raw HMAC bytes.
func encodeSignature(raw []byte, enc string) string {
	switch strings.ToLower(strings.TrimSpace(enc)) {
	case "", "base64":
		return base64.StdEncoding.EncodeToString(raw)
	case "base64url":
		return base64.RawURLEncoding.EncodeToString(raw)
	case "hex":
		return hex.EncodeToString(raw)
	}
	return base64.StdEncoding.EncodeToString(raw)
}

// signerValues holds the resolved placeholders available to the canonical
// template and the output header mapping.
type signerValues struct {
	ak        string
	timestamp string
	body      string
	path      string
	identity  string
	nonce     string
	extra     map[string]string
}

// resolvePlaceholder returns the value for a ${name} placeholder. Built-ins
// are checked first, then custom inputs, then the raw name (env var lookup is
// handled by the input source, not here).
func (v signerValues) resolvePlaceholder(name string) string {
	switch name {
	case "ak":
		return v.ak
	case "timestamp":
		return v.timestamp
	case "body":
		return v.body
	case "path":
		return v.path
	case "identity":
		return v.identity
	case "nonce":
		return v.nonce
	}
	if val, ok := v.extra[name]; ok {
		return val
	}
	return ""
}

// renderCanonical replaces ${name} placeholders in tmpl with resolved values.
// Unknown placeholders become empty strings (fail-open on template typos).
func renderCanonical(tmpl string, v signerValues) string {
	var b strings.Builder
	for i := 0; i < len(tmpl); {
		if strings.HasPrefix(tmpl[i:], "${") {
			if end := strings.IndexByte(tmpl[i+2:], '}'); end >= 0 {
				name := tmpl[i+2 : i+2+end]
				b.WriteString(v.resolvePlaceholder(name))
				i += end + 3
				continue
			}
		}
		b.WriteByte(tmpl[i])
		i++
	}
	return b.String()
}

// resolveSource resolves one ACLSignerValueSource. It returns the value and
// whether it was found. Env values support ${VAR} interpolation via l.lookup.
func (l *Loader) resolveSource(src config.ACLSignerValueSource, identity string) (string, bool) {
	if env := strings.TrimSpace(src.Env); env != "" {
		val, ok := l.lookup(env)
		if !ok {
			// Also allow the env NAME itself to be a ${VAR} template.
			if expanded, err := Expand(env, l.lookup, identity, l.cfg.MissingEnv); err == nil {
				val, ok = l.lookup(expanded)
			}
		}
		return val, ok
	}
	if src.Builtin != "" {
		return "", false // built-ins are resolved by the caller (needs context)
	}
	if src.Literal != "" {
		val, err := Expand(src.Literal, l.lookup, identity, l.cfg.MissingEnv)
		if err != nil {
			return "", false
		}
		return val, true
	}
	return "", false
}

// runBuiltinSigner computes the dynamic signature headers in-process. It
// supports two modes:
//   - preset "aksk-zeta": byte-for-byte Spec Gateway algorithm (no nonce),
//     reading AK/SK from env. Legacy fields AKEnv/SKEnv apply.
//   - generic: algorithm/encoding/timestamp-unit/canonical/inputs/secret/output
//     are all config-driven, decoupling the header names and signed content
//     from the algorithm and from downstream delivery.
func (l *Loader) runBuiltinSigner(in signerInput) (map[string]*string, error) {
	sc := l.cfg.Signer
	if sc.IsPreset() {
		return l.runPresetSigner(in)
	}
	return l.runGenericSigner(in)
}

// runPresetSigner keeps the original fixed aksk-zeta behavior.
func (l *Loader) runPresetSigner(in signerInput) (map[string]*string, error) {
	sc := l.cfg.Signer
	akName, skName := sc.AKEnvName(), sc.SKEnvName()
	ak, okAK := l.lookup(akName)
	sk, okSK := l.lookup(skName)
	if !okAK || ak == "" {
		return nil, fmt.Errorf("signer: AK env %q is unset or empty", akName)
	}
	if !okSK || sk == "" {
		return nil, fmt.Errorf("signer: SK env %q is unset or empty", skName)
	}
	sig, ts := signAKSKZeta(ak, sk, l.now().UnixMilli())
	return map[string]*string{
		"X-AK":        strPtr(ak),
		"X-Timestamp": strPtr(ts),
		"X-Signature": strPtr(sig),
	}, nil
}

// runGenericSigner implements the fully config-driven signer.
func (l *Loader) runGenericSigner(in signerInput) (map[string]*string, error) {
	sc := l.cfg.Signer

	// 1. Decide HMAC algorithm + encoding + timestamp unit.
	alg := strings.TrimSpace(sc.Algorithm)
	if alg == "" {
		alg = "hmac-sha256"
	}
	hashCtor, err := newHMAC(alg)
	if err != nil {
		return nil, err
	}
	enc := strings.TrimSpace(sc.Encoding)
	if enc == "" {
		enc = "base64"
	}
	unit := strings.ToLower(strings.TrimSpace(sc.Timestamp.Unit))
	if unit == "" {
		unit = "ms"
	}

	// 2. Generate built-in values.
	var ts string
	if unit == "s" {
		ts = strconv.FormatInt(l.now().Unix(), 10)
	} else {
		ts = strconv.FormatInt(l.now().UnixMilli(), 10)
	}
	nonceBytes := make([]byte, 16)
	if _, err := rand.Read(nonceBytes); err != nil {
		return nil, fmt.Errorf("signer: generate nonce: %w", err)
	}
	nonce := hex.EncodeToString(nonceBytes)

	vals := signerValues{
		timestamp: ts,
		body:      in.Body,
		path:      in.Path,
		identity:  in.Identity,
		nonce:     nonce,
		extra:     make(map[string]string),
	}
	// Default ak comes from AKEnv.
	vals.ak, _ = l.lookup(sc.AKEnvName())

	// 3. Resolve custom inputs (can override built-ins via the extra/builtin map).
	for name, src := range sc.Inputs {
		switch src.Builtin {
		case "now", "timestamp":
			if unit == "s" {
				vals.extra[name] = strconv.FormatInt(l.now().Unix(), 10)
			} else {
				vals.extra[name] = ts
			}
		case "nonce":
			vals.extra[name] = nonce
		case "body":
			vals.extra[name] = in.Body
		case "path":
			vals.extra[name] = in.Path
		case "identity":
			vals.extra[name] = in.Identity
		default:
			if val, ok := l.resolveSource(src, in.Identity); ok {
				vals.extra[name] = val
			}
		}
	}
	// Override built-ins that were explicitly listed as inputs.
	if src, ok := sc.Inputs["ak"]; ok {
		if val, found := l.resolveSource(src, in.Identity); found {
			vals.ak = val
		}
	}
	if src, ok := sc.Inputs["timestamp"]; ok && src.Builtin == "" {
		if val, found := l.resolveSource(src, in.Identity); found {
			vals.timestamp = val
		}
	}

	// 4. Resolve secret. Defaults to SKEnv.
	secretSrc := sc.Secret
	if strings.TrimSpace(secretSrc.Env)+strings.TrimSpace(secretSrc.Builtin)+strings.TrimSpace(secretSrc.Literal) == "" {
		secretSrc = config.ACLSignerValueSource{Env: sc.SKEnvName()}
	}
	secret, ok := l.resolveSource(secretSrc, in.Identity)
	if !ok || secret == "" {
		return nil, fmt.Errorf("signer: secret source did not resolve")
	}
	if vals.ak == "" {
		return nil, fmt.Errorf("signer: AK env %q is unset or empty", sc.AKEnvName())
	}

	// 5. Render canonical template.
	tmpl := strings.TrimSpace(sc.Canonical)
	if tmpl == "" {
		tmpl = "${ak}\n${timestamp}"
	}
	canonical := renderCanonical(tmpl, vals)

	// 6. Compute signature.
	mac := hmac.New(hashCtor, []byte(secret))
	_, _ = mac.Write([]byte(canonical))
	signature := encodeSignature(mac.Sum(nil), enc)

	// 7. Map logical names to output headers.
	//    Default mapping matches the preset when using the default canonical.
	output := sc.Output
	if output == nil {
		output = map[string]string{
			"ak":        "X-AK",
			"timestamp": "X-Timestamp",
			"signature": "X-Signature",
		}
	}
	headers := make(map[string]*string)
	add := func(logical, value string) {
		name, configured := output[logical]
		if !configured {
			return
		}
		if name == "" {
			headers[logical] = nil // explicit suppression
			return
		}
		headers[name] = strPtr(value)
	}
	add("ak", vals.ak)
	add("timestamp", vals.timestamp)
	add("signature", signature)
	add("nonce", vals.nonce)
	for name, val := range vals.extra {
		add(name, val)
	}
	return headers, nil
}

func strPtr(s string) *string { return &s }
