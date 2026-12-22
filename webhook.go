package signet

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"strconv"
	"strings"
	"time"
)

// VerifyWebhook checks a webhook's X-Signet-Signature header ("t=<unix>,v1=<hex>") against the raw request body, exactly as received:
// parse the JSON only after this passes. Signatures more than five minutes old are rejected, to stop replays.
func VerifyWebhook(rawBody []byte, signatureHeader, secret string) bool {
	return VerifyWebhookAt(rawBody, signatureHeader, secret, 300*time.Second, time.Now())
}

// VerifyWebhookAt is VerifyWebhook with your own tolerance and clock.
func VerifyWebhookAt(rawBody []byte, signatureHeader, secret string, tolerance time.Duration, now time.Time) bool {
	if signatureHeader == "" || secret == "" {
		return false
	}
	var t int64
	haveT := false
	var sigs []string
	for _, part := range strings.Split(signatureHeader, ",") {
		k, v, ok := strings.Cut(part, "=")
		if !ok {
			continue
		}
		switch strings.TrimSpace(k) {
		case "t":
			n, err := strconv.ParseInt(strings.TrimSpace(v), 10, 64)
			if err != nil {
				return false
			}
			t, haveT = n, true
		case "v1":
			sigs = append(sigs, strings.TrimSpace(v))
		}
	}
	seconds := int64(tolerance / time.Second)
	if !haveT || len(sigs) == 0 || t < now.Unix()-seconds || t > now.Unix()+seconds {
		return false
	}
	mac := hmac.New(sha256.New, []byte(secret))
	mac.Write([]byte(strconv.FormatInt(t, 10) + "."))
	mac.Write(rawBody)
	expected := mac.Sum(nil)
	for _, s := range sigs {
		if len(s) != 64 {
			continue
		}
		if got, err := hex.DecodeString(s); err == nil && hmac.Equal(got, expected) {
			return true
		}
	}
	return false
}
