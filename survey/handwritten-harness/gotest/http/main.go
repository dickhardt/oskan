package main

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"time"

	"github.com/MicahParks/keyfunc/v3"
	"github.com/coreos/go-oidc/v3/oidc"
	jwxjwk "github.com/lestrrat-go/jwx/v3/jwk"
)

func main() {
	dir := os.Args[1]
	for _, n := range []string{"rsa_only", "akp_first", "grease_kty_last", "grease_crv_last"} {
		b, _ := os.ReadFile(dir + "/" + n + ".json")
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.Header().Set("Content-Type", "application/json"); w.Write(b) }))
		fmt.Println("\n##", n)
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		kf, err := keyfunc.NewDefaultCtx(ctx, []string{srv.URL})
		if err != nil {
			fmt.Println(" keyfunc v3 NewDefaultCtx (HTTP):", "ERR", err)
		} else {
			all, err := kf.Storage().KeyReadAll(ctx)
			fmt.Println(" keyfunc v3 NewDefaultCtx (HTTP): stored", len(all), err)
		}
		// go-oidc RemoteKeySet: verify a junk JWS with kid=rsa1 to force a fetch; we only care whether the fetch/parse fails
		ks := oidc.NewRemoteKeySet(ctx, srv.URL)
		_, err = ks.VerifySignature(ctx, "eyJhbGciOiJSUzI1NiIsImtpZCI6InJzYTEifQ.e30.AAAA")
		fmt.Println(" go-oidc RemoteKeySet.VerifySignature:", trunc(err))
		s, err := jwxjwk.Parse(b, jwxjwk.WithIgnoreParseError(true))
		if err != nil { fmt.Println(" jwx v3 Parse(WithIgnoreParseError):", "ERR", trunc(err)) } else { fmt.Println(" jwx v3 Parse(WithIgnoreParseError): OK len", s.Len()) }
		cancel(); srv.Close()
	}
}
func trunc(e error) string { if e == nil { return "nil" }; s := e.Error(); if len(s) > 120 { s = s[:120] }; return s }
