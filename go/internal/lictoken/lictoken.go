// Package lictoken is the wire format shared by the client (internal/license)
// and the backend (internal/backend): Ed25519-signed license tokens and the
// exact byte strings that server responses are signed over.
//
// It holds no key material. The private key lives only in the server
// (internal/backend); the client embeds only the public key. Unlike the old
// HMAC demo, reversing the client therefore yields nothing that can mint a
// token or forge a server response.
package lictoken

import (
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"strconv"
	"strings"
	"time"
)

// Claims is the signed token payload.
type Claims struct {
	Sub      string   `json:"sub"`
	Features []string `json:"features"`
	Exp      int64    `json:"exp"` // unix seconds; 0 = no expiry
}

// Has reports whether the claims carry feature f.
func (c *Claims) Has(f string) bool {
	for _, x := range c.Features {
		if x == f {
			return true
		}
	}
	return false
}

var b64 = base64.RawURLEncoding

// Mint returns "<base64url(payload)>.<base64url(ed25519 sig)>".
func Mint(priv ed25519.PrivateKey, c Claims) string {
	payload, _ := json.Marshal(c)
	return b64.EncodeToString(payload) + "." + b64.EncodeToString(ed25519.Sign(priv, payload))
}

// Parse verifies the signature with pub and rejects expired tokens.
func Parse(pub ed25519.PublicKey, token string, now time.Time) (*Claims, bool) {
	if len(pub) != ed25519.PublicKeySize {
		return nil, false
	}
	dot := strings.LastIndexByte(token, '.')
	if dot <= 0 || dot >= len(token)-1 {
		return nil, false
	}
	payload, err := b64.DecodeString(token[:dot])
	if err != nil {
		return nil, false
	}
	sig, err := b64.DecodeString(token[dot+1:])
	if err != nil || !ed25519.Verify(pub, payload, sig) {
		return nil, false
	}
	var c Claims
	if json.Unmarshal(payload, &c) != nil {
		return nil, false
	}
	if c.Exp != 0 && now.Unix() > c.Exp {
		return nil, false
	}
	return &c, true
}

// Sign signs msg and encodes the signature as base64url.
func Sign(priv ed25519.PrivateKey, msg []byte) string {
	return b64.EncodeToString(ed25519.Sign(priv, msg))
}

// Verify checks a base64url signature produced by Sign.
func Verify(pub ed25519.PublicKey, msg []byte, sig string) bool {
	if len(pub) != ed25519.PublicKeySize {
		return false
	}
	raw, err := b64.DecodeString(sig)
	return err == nil && ed25519.Verify(pub, msg, raw)
}

// LicenseCanonical is what a /license/verify response is signed over. It binds
// the grant to the request nonce and device fingerprint, and carries the
// server-chosen offline-grace deadline so the client cannot extend it.
func LicenseCanonical(nonce, fp string, features []string, exp, until int64) []byte {
	return []byte("license|" + nonce + "|" + fp + "|" + strings.Join(features, ",") + "|" +
		strconv.FormatInt(exp, 10) + "|" + strconv.FormatInt(until, 10))
}

// ComputeCanonical is what a /signal/compute response is signed over.
func ComputeCanonical(nonce, fp, value string) []byte {
	return []byte("compute|" + nonce + "|" + fp + "|" + value)
}
