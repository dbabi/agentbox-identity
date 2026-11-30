package jwt

import (
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"strings"
	"testing"
	"time"
)

var t0 = time.Unix(1_800_000_000, 0)

func claims() Claims {
	return Claims{Iss: "iss", Sub: "task:t1", Aud: "aud", Iat: t0.Unix(), Nbf: t0.Unix(), Exp: t0.Add(time.Minute).Unix(), Jti: "j1", Task: "t1", Scope: "a:read b:write"}
}

func expect(now time.Time) Expect {
	return Expect{Iss: "iss", Aud: "aud", Now: now, Leeway: 2 * time.Second}
}

func mustSigner(t *testing.T) *Signer {
	t.Helper()
	s, err := NewSigner()
	if err != nil {
		t.Fatal(err)
	}
	return s
}

func TestRoundTrip(t *testing.T) {
	s := mustSigner(t)
	tok, err := s.Sign(claims())
	if err != nil {
		t.Fatal(err)
	}
	c, err := Verify(tok, s.KeySet(), expect(t0))
	if err != nil {
		t.Fatal(err)
	}
	if c != claims() || !c.HasScope("b:write") || c.HasScope("b") {
		t.Fatalf("got %+v", c)
	}
}

func TestRejects(t *testing.T) {
	s := mustSigner(t)
	other := mustSigner(t)
	good, _ := s.Sign(claims())
	parts := strings.Split(good, ".")
	enc := func(v any) string { b, _ := json.Marshal(v); return b64.EncodeToString(b) }
	resign := func(h, p string) string {
		in := h + "." + p
		return in + "." + b64.EncodeToString(ed25519.Sign(s.key, []byte(in)))
	}
	mod := func(f func(*Claims)) string { c := claims(); f(&c); tok, _ := s.Sign(c); return tok }
	foreign, _ := other.Sign(claims())
	// Same kid, other key: the signature check must catch it, not the kid lookup.
	other.kid = s.kid
	forged, _ := other.Sign(claims())
	raw := func(j string) string { return b64.EncodeToString([]byte(j)) }
	hj := `{"alg":"EdDSA","typ":"JWT","kid":"` + s.kid + `"}`
	pb, _ := json.Marshal(claims())
	pj := string(pb)
	n := len(good) - 10 // inside the signature segment

	cases := []struct {
		name string
		tok  string
		now  time.Time
		want error
	}{
		{"empty", "", t0, ErrMalformed},
		{"two parts", parts[0] + "." + parts[1], t0, ErrMalformed},
		{"too long", strings.Repeat("a", MaxLen+1), t0, ErrMalformed},
		{"alg none", enc(header{Alg: "none", Typ: "JWT", Kid: s.kid}) + "." + parts[1] + ".", t0, ErrAlg},
		{"alg HS256", enc(header{Alg: "HS256", Typ: "JWT", Kid: s.kid}) + "." + parts[1] + "." + parts[2], t0, ErrAlg},
		{"extra header field", resign(enc(map[string]string{"alg": "EdDSA", "typ": "JWT", "kid": s.kid, "jku": "x"}), parts[1]), t0, ErrMalformed},
		{"unknown kid", foreign, t0, ErrKid},
		{"forged same kid", forged, t0, ErrSig},
		{"tampered payload", parts[0] + "." + enc(map[string]any{"iss": "iss"}) + "." + parts[2], t0, ErrSig},
		{"unknown claim", resign(parts[0], enc(map[string]any{"iss": "iss", "sub": "s", "aud": "aud", "exp": t0.Unix() + 60, "jti": "j", "task": "t", "admin": true})), t0, ErrMalformed},
		{"array aud", resign(parts[0], enc(map[string]any{"iss": "iss", "sub": "s", "aud": []string{"aud"}, "exp": t0.Unix() + 60, "jti": "j", "task": "t"})), t0, ErrMalformed},
		{"trailing json", resign(parts[0], b64.EncodeToString([]byte(`{"iss":"iss"} {}`))), t0, ErrMalformed},
		// Other spellings of a token we signed: the decoder skips CR and LF, even in strict mode.
		{"LF in signature", good[:n] + "\n" + good[n:], t0, ErrMalformed},
		{"CR in signature", good[:n] + "\r" + good[n:], t0, ErrMalformed},
		{"CRLF in signature", good[:n] + "\r\n" + good[n:], t0, ErrMalformed},
		{"trailing LF", good + "\n", t0, ErrMalformed},
		{"LF in header", parts[0][:5] + "\n" + parts[0][5:] + "." + parts[1] + "." + parts[2], t0, ErrMalformed},
		// Signed, but not the JSON we write: encoding/json matches names in any case and keeps the last of a repeat.
		{"header names in upper case", resign(raw(`{"ALG":"EdDSA","TYP":"JWT","KID":"`+s.kid+`"}`), parts[1]), t0, ErrMalformed},
		{"claim name in upper case", resign(parts[0], raw(strings.Replace(pj, `"iss"`, `"ISS"`, 1))), t0, ErrMalformed},
		{"repeated claim", resign(parts[0], raw(strings.Replace(pj, `"aud":"aud"`, `"aud":"svc:x","aud":"aud"`, 1))), t0, ErrMalformed},
		{"trailing brace in header", resign(raw(hj+"}"), parts[1]), t0, ErrMalformed},
		{"trailing bracket in claims", resign(parts[0], raw(pj+"]")), t0, ErrMalformed},
		{"no jti", mod(func(c *Claims) { c.Jti = "" }), t0, ErrClaims},
		{"no task", mod(func(c *Claims) { c.Task = "" }), t0, ErrClaims},
		{"wrong iss", mod(func(c *Claims) { c.Iss = "evil" }), t0, ErrIss},
		{"wrong aud", mod(func(c *Claims) { c.Aud = "svc" }), t0, ErrAud},
		{"expired", good, t0.Add(time.Minute + 2*time.Second), ErrExpired},
		{"not yet", good, t0.Add(-3 * time.Second), ErrNotYet},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			c, err := Verify(tc.tok, s.KeySet(), expect(tc.now))
			if !errors.Is(err, tc.want) {
				t.Fatalf("got %v, want %v", err, tc.want)
			}
			// Claims come back with the error once the signature holds and they parse, and never before.
			signed := errors.Is(err, ErrClaims) || errors.Is(err, ErrIss) || errors.Is(err, ErrAud) ||
				errors.Is(err, ErrExpired) || errors.Is(err, ErrNotYet)
			if signed == (c == Claims{}) {
				t.Fatalf("claims %+v with %v", c, err)
			}
		})
	}
}

func TestLeewayEdges(t *testing.T) {
	s := mustSigner(t)
	tok, _ := s.Sign(claims())
	// exp is t0+60; with 2 s leeway the last good second is t0+61.
	if _, err := Verify(tok, s.KeySet(), expect(t0.Add(61*time.Second))); err != nil {
		t.Fatalf("inside leeway: %v", err)
	}
	if _, err := Verify(tok, s.KeySet(), expect(t0.Add(-2*time.Second))); err != nil {
		t.Fatalf("nbf inside leeway: %v", err)
	}
}

func TestJWKSRoundTrip(t *testing.T) {
	s := mustSigner(t)
	b, err := json.Marshal(s.KeySet().JWKS())
	if err != nil {
		t.Fatal(err)
	}
	ks, err := ParseJWKS(b)
	if err != nil {
		t.Fatal(err)
	}
	tok, _ := s.Sign(claims())
	if _, err := Verify(tok, ks, expect(t0)); err != nil {
		t.Fatal(err)
	}
	if _, err := ParseJWKS([]byte(`{"keys":[{"kty":"RSA","kid":"r"}]}`)); err == nil {
		t.Fatal("RSA-only set accepted")
	}
	if _, err := ParseJWKS([]byte(`{"keys":[{"kty":"OKP","crv":"Ed25519","kid":"k","x":"AAAA"}]}`)); err == nil {
		t.Fatal("short key accepted")
	}
}

func FuzzVerify(f *testing.F) {
	// A fixed key, so every fuzz process, and every rerun of an input the fuzzer saved, edits the same token.
	s := &Signer{kid: "fuzz", key: ed25519.NewKeyFromSeed(make([]byte, ed25519.SeedSize))}
	tok, _ := s.Sign(claims())
	f.Add(uint16(len(tok)), uint16(0), "") // start at the end, by the signature segment, where a second spelling would be
	f.Fuzz(func(t *testing.T, pos, del uint16, ins string) {
		// Replace one span of tok with ins, not whole strings: a second spelling is an edit of a valid token (bytes
		// added, removed or changed), and mutated whole strings almost never get past the signature check.
		if len(ins) > 16 {
			return // a long one stalls the fuzzer: it minimizes each new input, in time quadratic in its length
		}
		p := int(pos) % (len(tok) + 1)
		q := p + int(del)%(len(tok)-p+1)
		in := tok[:p] + ins + tok[q:]
		c, err := Verify(in, s.KeySet(), expect(t0))
		if err == nil && in != tok {
			t.Fatalf("accepted a token we did not sign: %q %+v", in, c)
		}
	})
}

func BenchmarkSign(b *testing.B) {
	s, _ := NewSigner()
	for b.Loop() {
		_, _ = s.Sign(claims())
	}
}

func BenchmarkVerify(b *testing.B) {
	s, _ := NewSigner()
	tok, _ := s.Sign(claims())
	ks, e := s.KeySet(), expect(t0)
	for b.Loop() {
		if _, err := Verify(tok, ks, e); err != nil {
			b.Fatal(err)
		}
	}
}
