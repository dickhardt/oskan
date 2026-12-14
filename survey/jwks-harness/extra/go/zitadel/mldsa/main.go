// ML-DSA-44 signed ID Token against zitadel/oidc rp.NewRemoteKeySet + rp.VerifyIDToken.
// Usage: go run ./mldsa <dir>. Runs with WithSupportedSigningAlgorithms("RS256"), ("RS256","ML-DSA-44"), and the default (no option).
package main

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"runtime/debug"
	"sort"
	"strings"

	"github.com/zitadel/oidc/v3/pkg/client/rp"
	"github.com/zitadel/oidc/v3/pkg/oidc"
)

func main() {
	if bi, ok := debug.ReadBuildInfo(); ok {
		for _, d := range bi.Deps { if strings.Contains(d.Path, "zitadel/oidc") || strings.Contains(d.Path, "go-jose") { fmt.Printf("# dep %s %s %s\n", d.Path, d.Version, runtime.Version()) } }
	}
	dir := os.Args[1]
	files, _ := filepath.Glob(filepath.Join(dir, "M-*.json"))
	sort.Strings(files)
	for _, algs := range [][]string{{"RS256"}, {"RS256", "ML-DSA-44"}, nil} {
		label := strings.Join(algs, ",")
		if algs == nil { label = "(default)" }
		for _, f := range files {
			body, _ := os.ReadFile(f)
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				w.Header().Set("Content-Type", "application/json"); w.Write(body)
			}))
			for _, tn := range []string{"id_token.jwt", "id_token_badsig.jwt", "id_token_nokid.jwt"} {
				tok, _ := os.ReadFile(filepath.Join(dir, tn))
				opts := []rp.VerifierOption{rp.WithNonce(func(context.Context) string { return "n-0S6_WzA2Mj" })}
				if algs != nil { opts = append(opts, rp.WithSupportedSigningAlgorithms(algs...)) }
				v := rp.NewIDTokenVerifier("https://issuer.example", "client-1", rp.NewRemoteKeySet(http.DefaultClient, srv.URL), opts...)
				_, err := rp.VerifyIDToken[*oidc.IDTokenClaims](context.Background(), strings.TrimSpace(string(tok)), v)
				res := "PASS"
				if err != nil { res = "FAIL: " + err.Error() }
				fmt.Printf("algs=%-18s %-18s %-20s %s\n", label, filepath.Base(f), tn, res)
			}
			srv.Close()
		}
	}
}
