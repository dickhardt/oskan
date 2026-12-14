package main

import (
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"math/big"
	"os"
	"path/filepath"
	"time"
)

var b64 = base64.RawURLEncoding

func rnd(n int) string { b := make([]byte, n); rand.Read(b); return b64.EncodeToString(b) }

func main() {
	out := os.Args[1]
	k, _ := rsa.GenerateKey(rand.Reader, 2048)
	rsaJWK := map[string]any{"kty": "RSA", "kid": "rsa-1", "alg": "RS256", "use": "sig",
		"n": b64.EncodeToString(k.N.Bytes()), "e": b64.EncodeToString(big.NewInt(int64(k.E)).Bytes())}
	now := time.Now().Unix()
	claims := map[string]any{"iss": "https://issuer.example", "aud": "client-1", "sub": "user-1",
		"iat": now, "exp": now + 10*365*24*3600, "nonce": "n-0S6_WzA2Mj"}
	mk := func(hdr map[string]any) string {
		h, _ := json.Marshal(hdr); c, _ := json.Marshal(claims)
		si := b64.EncodeToString(h) + "." + b64.EncodeToString(c)
		d := sha256.Sum256([]byte(si))
		s, _ := rsa.SignPKCS1v15(rand.Reader, k, crypto.SHA256, d[:])
		return si + "." + b64.EncodeToString(s)
	}
	os.WriteFile(filepath.Join(out, "id_token.jwt"), []byte(mk(map[string]any{"alg": "RS256", "kid": "rsa-1", "typ": "JWT"})), 0644)
	os.WriteFile(filepath.Join(out, "id_token_nokid.jwt"), []byte(mk(map[string]any{"alg": "RS256", "typ": "JWT"})), 0644)
	extra := map[string]map[string]any{
		"S1": {"kty": "AKP", "alg": "ML-DSA-65", "kid": "pq-1", "use": "sig", "pub": rnd(1952)},
		"S2": {"kty": "urn:openid:params:oskan:grease:4c7e", "kid": "grease-1", "alg": "urn:openid:params:oskan:grease:a05d", "x": "q83vEjRWeJA"},
		"S3": {"kty": "RSA", "kid": "grease-2", "alg": "urn:openid:params:oskan:grease:77f1", "n": rnd(256), "e": "AQAB"},
		"S4": {"kty": "EC", "kid": "grease-3", "crv": "urn:openid:params:oskan:grease:19c3", "x": rnd(32), "y": rnd(32)},
	}
	write := func(name string, keys []any) {
		b, _ := json.MarshalIndent(map[string]any{"keys": keys}, "", "  ")
		os.WriteFile(filepath.Join(out, name+".json"), b, 0644)
	}
	write("S0", []any{rsaJWK})
	for _, s := range []string{"S1", "S2", "S3", "S4"} {
		write(s, []any{extra[s], rsaJWK}) // unsupported key placed FIRST
		write(s+"-last", []any{rsaJWK, extra[s]})
	}
	// property variants of the RSA key
	variant := func(name string, mod func(m map[string]any)) {
		m := map[string]any{}
		for kk, v := range rsaJWK { m[kk] = v }
		mod(m)
		write(name, []any{m})
	}
	variant("P-use-enc", func(m map[string]any) { m["use"] = "enc" })
	variant("P-no-use", func(m map[string]any) { delete(m, "use") })
	variant("P-keyops-verify-only", func(m map[string]any) { delete(m, "use"); m["key_ops"] = []string{"verify"} })
	variant("P-keyops-encrypt-only", func(m map[string]any) { delete(m, "use"); m["key_ops"] = []string{"encrypt"} })
	variant("P-use-sig-keyops-encrypt", func(m map[string]any) { m["key_ops"] = []string{"encrypt"} })
	variant("P-alg-PS256", func(m map[string]any) { m["alg"] = "PS256" })
	variant("P-no-alg", func(m map[string]any) { delete(m, "alg") })
	variant("P-no-kid", func(m map[string]any) { delete(m, "kid") })
	variant("P-kid-other", func(m map[string]any) { m["kid"] = "other" })
	variant("P-unregistered-member", func(m map[string]any) { m["foo"] = "bar" })
	fmt.Println("ok")
}
