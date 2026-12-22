package signet

import (
	"bytes"
	"compress/flate"
	"crypto/aes"
	"crypto/cipher"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"io"
	"strings"
	"time"
)

// maxOpened bounds what a sealed result may inflate to; the text is authenticated before it is inflated, so only Signet's own can reach it.
const maxOpened = 8 << 20

// OpenResult opens what Signet.getResult() returned on the page: the session's assessment, as Assess answers it. keys are your result
// key ("rk_live_..." or "rk_test_..."), or several while a rotated one still counts. It returns nil unless the text was sealed with one
// of them, for sessionID, at most two minutes ago. Accept each session id once on your side.
func OpenResult(sealed string, keys []string, sessionID string) map[string]any {
	return OpenResultAt(sealed, keys, sessionID, 120*time.Second, time.Now())
}

// OpenResultAt is OpenResult with your own maximum age and clock.
func OpenResultAt(sealed string, keys []string, sessionID string, maxAge time.Duration, now time.Time) map[string]any {
	raw, err := decodeURL64(sealed)
	if err != nil || len(raw) < 34 || raw[0] != 1 {
		return nil
	}
	for _, k := range keys {
		k = strings.TrimPrefix(strings.TrimPrefix(k, "rk_live_"), "rk_test_")
		key, err := decodeURL64(k)
		if err != nil || len(key) != 32 {
			continue
		}
		if id := sha256.Sum256(key); !bytes.Equal(id[:4], raw[1:5]) {
			continue
		}
		block, err := aes.NewCipher(key)
		if err != nil {
			return nil
		}
		gcm, err := cipher.NewGCM(block)
		if err != nil {
			return nil
		}
		// The text after the 17-byte header is the ciphertext followed by its 16-byte tag, which is how Open takes it.
		packed, err := gcm.Open(nil, raw[5:17], raw[17:], raw[:17])
		if err != nil {
			return nil
		}
		text, err := io.ReadAll(io.LimitReader(flate.NewReader(bytes.NewReader(packed)), maxOpened))
		if err != nil {
			return nil
		}
		var body struct {
			SessionID string         `json:"session_id"`
			SealedAt  int64          `json:"sealed_at"`
			Result    map[string]any `json:"result"`
		}
		if json.Unmarshal(text, &body) != nil {
			return nil
		}
		age := now.Unix() - body.SealedAt
		if body.SessionID != sessionID || age > int64(maxAge/time.Second) || age < -30 {
			return nil
		}
		return body.Result
	}
	return nil
}

func decodeURL64(s string) ([]byte, error) {
	return base64.RawURLEncoding.DecodeString(strings.TrimRight(s, "="))
}
