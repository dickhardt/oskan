package main

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/json"
	"math/big"
	"os"
	"path/filepath"
	"time"
)

var b64 = base64.RawURLEncoding

func rnd(n int) string { b := make([]byte, n); rand.Read(b); return b64.EncodeToString(b) }

func main() {
	in, out := os.Args[1], os.Args[2]
	var s0 struct{ Keys []map[string]any }
	b, _ := os.ReadFile(filepath.Join(in, "S0.json"))
	json.Unmarshal(b, &s0)
	rsaJWK := s0.Keys[0]
	cp := func() map[string]any { m := map[string]any{}; for k, v := range rsaJWK { m[k] = v }; return m }
	for _, f := range []string{"id_token.jwt", "id_token_nokid.jwt"} {
		d, _ := os.ReadFile(filepath.Join(in, f)); os.WriteFile(filepath.Join(out, f), d, 0644)
	}
	write := func(name string, keys ...any) {
		b, _ := json.MarshalIndent(map[string]any{"keys": keys}, "", "  ")
		os.WriteFile(filepath.Join(out, name+".json"), b, 0644)
	}
	write("X-S2-noalg", map[string]any{"kty": "urn:openid:params:oskan:grease:4c7e", "kid": "grease-1", "x": "q83vEjRWeJA"}, rsaJWK)
	write("X-S4-alg-ES256", map[string]any{"kty": "EC", "kid": "grease-3", "alg": "ES256", "crv": "urn:openid:params:oskan:grease:19c3", "x": rnd(32), "y": rnd(32)}, rsaJWK)
	write("X-S1-badlen", map[string]any{"kty": "AKP", "alg": "ML-DSA-65", "kid": "pq-1", "use": "sig", "pub": rnd(100)}, rsaJWK)
	write("X-S1-noalg", map[string]any{"kty": "AKP", "kid": "pq-1", "use": "sig", "pub": rnd(1952)}, rsaJWK)
	write("X-S3-noalg-badn", map[string]any{"kty": "RSA", "kid": "grease-2", "n": "", "e": "AQAB"}, rsaJWK)
	write("X-OKP-Ed448", map[string]any{"kty": "OKP", "kid": "ed448", "crv": "Ed448", "x": rnd(57)}, rsaJWK)
	bad := map[string]any{"kty": "RSA", "kid": "rsa-1", "alg": "RS256", "use": "sig", "n": rnd(256), "e": "AQAB"}
	write("X-dup-kid-badfirst", bad, rsaJWK)
	nk1 := cp(); delete(nk1, "kid"); bad2 := map[string]any{"kty": "RSA", "n": rnd(256), "e": "AQAB"}
	write("X-two-nokid-badfirst", bad2, nk1)
	// x5c
	other, _ := rsa.GenerateKey(rand.Reader, 2048)
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "x"}, NotBefore: time.Now(), NotAfter: time.Now().Add(time.Hour)}
	der, _ := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &other.PublicKey, other)
	mm := cp(); mm["x5c"] = []string{base64.StdEncoding.EncodeToString(der)}
	write("X-x5c-mismatch-on-signing-key", mm)
	ec, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	_ = ec
	other2 := map[string]any{"kty": "RSA", "kid": "other", "n": b64.EncodeToString(rsaPubN(other)), "e": "AQAB", "x5c": []string{base64.StdEncoding.EncodeToString(der)}}
	other3 := map[string]any{"kty": "RSA", "kid": "other-bad", "n": rnd(256), "e": "AQAB", "x5c": []string{base64.StdEncoding.EncodeToString(der)}}
	write("X-x5c-match-other", other2, rsaJWK)
	write("X-x5c-mismatch-other", other3, rsaJWK)
	ko := cp(); ko["key_ops"] = "verify" // wrong JSON type
	write("X-keyops-string", ko)
}

func rsaPubN(k *rsa.PrivateKey) []byte { return k.N.Bytes() }
