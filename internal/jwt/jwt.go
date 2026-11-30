// Package jwt signs and verifies the compact JWS tokens agentbox-identity uses: EdDSA (Ed25519) only, one audience,
// and a fixed claim set. It accepts only what it issues, so it rejects anything else instead of trying to be general.
package jwt

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"
)

// MaxLen bounds a token before any decoding work.
const MaxLen = 4096

// Strict: non-canonical encodings would give one token many spellings. Strict still skips '\r' and '\n', so Verify
// refuses those first.
var b64 = base64.RawURLEncoding.Strict()

// Claims is the full claim set. Scope is space-separated, as in RFC 8693 and RFC 9068.
type Claims struct {
	Iss   string `json:"iss"`
	Sub   string `json:"sub"`
	Aud   string `json:"aud"`
	Exp   int64  `json:"exp"`
	Nbf   int64  `json:"nbf"`
	Iat   int64  `json:"iat"`
	Jti   string `json:"jti"`
	Task  string `json:"task"`
	Scope string `json:"scope,omitempty"`
	Act   *Actor `json:"act,omitempty"` // RFC 8693 actor: who exchanged the token
}

// Actor names the party acting on the subject's behalf.
type Actor struct {
	Sub string `json:"sub"`
}

// Scopes splits Scope.
func (c Claims) Scopes() []string { return strings.Fields(c.Scope) }

// HasScope reports whether s is one of the token's scopes.
func (c Claims) HasScope(s string) bool {
	for _, x := range c.Scopes() {
		if x == s {
			return true
		}
	}
	return false
}

type header struct {
	Alg string `json:"alg"`
	Typ string `json:"typ"`
	Kid string `json:"kid"`
}

// Signer holds one Ed25519 key. Keys live only in memory.
type Signer struct {
	kid string
	key ed25519.PrivateKey
}

// NewSigner makes a fresh key.
func NewSigner() (*Signer, error) {
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return nil, err
	}
	return &Signer{kid: hex.EncodeToString(pub[:8]), key: priv}, nil
}

// Kid is the key id written in every token header.
func (s *Signer) Kid() string { return s.kid }

// Public is the verification key.
func (s *Signer) Public() ed25519.PublicKey { return s.key.Public().(ed25519.PublicKey) }

// KeySet returns a set holding only this signer's key.
func (s *Signer) KeySet() KeySet { return KeySet{s.kid: s.Public()} }

// Sign encodes and signs c.
func (s *Signer) Sign(c Claims) (string, error) {
	h, err := json.Marshal(header{Alg: "EdDSA", Typ: "JWT", Kid: s.kid})
	if err != nil {
		return "", err
	}
	p, err := json.Marshal(c)
	if err != nil {
		return "", err
	}
	in := b64.EncodeToString(h) + "." + b64.EncodeToString(p)
	return in + "." + b64.EncodeToString(ed25519.Sign(s.key, []byte(in))), nil
}

// KeySet maps kid to public key.
type KeySet map[string]ed25519.PublicKey

// Expect is what Verify checks beyond the signature.
type Expect struct {
	Iss    string
	Aud    string
	Now    time.Time
	Leeway time.Duration // clock skew allowed on exp and nbf
}

// Verification errors. Callers log these as the deny reason.
var (
	ErrMalformed = errors.New("malformed")
	ErrAlg       = errors.New("bad_alg")
	ErrKid       = errors.New("unknown_kid")
	ErrSig       = errors.New("bad_signature")
	ErrIss       = errors.New("wrong_issuer")
	ErrAud       = errors.New("wrong_audience")
	ErrExpired   = errors.New("expired")
	ErrNotYet    = errors.New("not_yet_valid")
	ErrClaims    = errors.New("missing_claims")
)

// Verify checks the signature first, then the claims. Only a nil error makes the claims safe to act on. Once the
// signature holds and the claims parse, a failed claim check returns them too, so a caller can log whose token it was.
func Verify(tok string, keys KeySet, e Expect) (Claims, error) {
	var c Claims
	if len(tok) > MaxLen || strings.ContainsAny(tok, "\r\n") {
		return c, ErrMalformed
	}
	parts := strings.Split(tok, ".")
	if len(parts) != 3 {
		return c, ErrMalformed
	}
	hb, err := b64.DecodeString(parts[0])
	if err != nil {
		return c, ErrMalformed
	}
	var h header
	if err := strictUnmarshal(hb, &h); err != nil {
		return c, ErrMalformed
	}
	if h.Alg != "EdDSA" || h.Typ != "JWT" {
		return c, ErrAlg
	}
	key, ok := keys[h.Kid]
	if !ok {
		return c, ErrKid
	}
	sig, err := b64.DecodeString(parts[2])
	if err != nil || len(sig) != ed25519.SignatureSize {
		return c, ErrMalformed
	}
	if !ed25519.Verify(key, []byte(parts[0]+"."+parts[1]), sig) {
		return c, ErrSig
	}
	pb, err := b64.DecodeString(parts[1])
	if err != nil {
		return c, ErrMalformed
	}
	if err := strictUnmarshal(pb, &c); err != nil {
		return Claims{}, ErrMalformed
	}
	if c.Jti == "" || c.Task == "" || c.Exp == 0 || c.Sub == "" {
		return c, ErrClaims
	}
	if c.Iss != e.Iss {
		return c, ErrIss
	}
	if c.Aud != e.Aud {
		return c, ErrAud
	}
	now := e.Now.Unix()
	lw := int64(e.Leeway / time.Second)
	if now >= c.Exp+lw {
		return c, ErrExpired
	}
	if c.Nbf != 0 && now+lw < c.Nbf {
		return c, ErrNotYet
	}
	return c, nil
}

// strictUnmarshal accepts only the exact JSON that Sign writes for v, so a token can't smuggle claims we ignore.
// encoding/json alone matches names in any case and keeps the last of a repeated name.
func strictUnmarshal(b []byte, v any) error {
	if err := json.Unmarshal(b, v); err != nil {
		return err
	}
	if out, err := json.Marshal(v); err != nil || !bytes.Equal(out, b) {
		return errors.New("not the JSON we write")
	}
	return nil
}

// JWK is one OKP public key (RFC 8037).
type JWK struct {
	Kty string `json:"kty"`
	Crv string `json:"crv"`
	X   string `json:"x"`
	Kid string `json:"kid"`
	Alg string `json:"alg"`
	Use string `json:"use"`
}

// JWKS is the document served at jwks_uri.
type JWKS struct {
	Keys []JWK `json:"keys"`
}

// JWKS renders the set for publishing.
func (ks KeySet) JWKS() JWKS {
	out := JWKS{Keys: []JWK{}}
	for kid, k := range ks {
		out.Keys = append(out.Keys, JWK{Kty: "OKP", Crv: "Ed25519", X: b64.EncodeToString(k), Kid: kid, Alg: "EdDSA", Use: "sig"})
	}
	return out
}

// ParseJWKS reads a published set, skipping keys that aren't Ed25519 signing keys.
func ParseJWKS(b []byte) (KeySet, error) {
	var j JWKS
	if err := json.Unmarshal(b, &j); err != nil {
		return nil, err
	}
	ks := KeySet{}
	for _, k := range j.Keys {
		if k.Kty != "OKP" || k.Crv != "Ed25519" || k.Kid == "" {
			continue
		}
		x, err := b64.DecodeString(k.X)
		if err != nil || len(x) != ed25519.PublicKeySize {
			return nil, fmt.Errorf("key %q: bad x", k.Kid)
		}
		ks[k.Kid] = ed25519.PublicKey(x)
	}
	if len(ks) == 0 {
		return nil, errors.New("no usable keys")
	}
	return ks, nil
}
