package acl

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"fmt"
	"strconv"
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

// runBuiltinSigner computes the dynamic AK/SK headers in-process, reading the
// access key and secret key from the process environment via l.lookup. It
// returns header updates in the same shape as runSigner so the caller applies
// them identically. A nil map value means "delete this header".
func (l *Loader) runBuiltinSigner(in signerInput) (map[string]*string, error) {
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

	// Timestamp is generated at request time, exactly as the gateway expects.
	sig, ts := signAKSKZeta(ak, sk, l.now().UnixMilli())
	return map[string]*string{
		"X-AK":        strPtr(ak),
		"X-Timestamp": strPtr(ts),
		"X-Signature": strPtr(sig),
	}, nil
}

func strPtr(s string) *string { return &s }
