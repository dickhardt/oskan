// ML-DSA-44 signed ID Token against coreos/go-oidc RemoteKeySet + IDTokenVerifier.
// Usage: go run ./mldsa <dir>   (dir: M-*.json sets, id_token.jwt, id_token_badsig.jwt, id_token_nokid.jwt)
// Runs each set x token with SupportedSigningAlgs [RS256] and [RS256, ML-DSA-44].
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

	"github.com/coreos/go-oidc/v3/oidc"
)

func main() {
	if bi, ok := debug.ReadBuildInfo(); ok {
		for _, d := range bi.Deps {
			if strings.Contains(d.Path, "go-oidc") || strings.Contains(d.Path, "go-jose") {
				fmt.Printf("# dep %s %s %s\n", d.Path, d.Version, runtime.Version())
			}
		}
	}
	dir := os.Args[1]
	files, _ := filepath.Glob(filepath.Join(dir, "M-*.json"))
	sort.Strings(files)
	for _, algs := range [][]string{{"RS256"}, {"RS256", "ML-DSA-44"}} {
		for _, f := range files {
			body, _ := os.ReadFile(f)
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				w.Header().Set("Content-Type", "application/json")
				w.Write(body)
			}))
			for _, tn := range []string{"id_token.jwt", "id_token_badsig.jwt", "id_token_nokid.jwt"} {
				tok, _ := os.ReadFile(filepath.Join(dir, tn))
				ks := oidc.NewRemoteKeySet(context.Background(), srv.URL)
				v := oidc.NewVerifier("https://issuer.example", ks, &oidc.Config{ClientID: "client-1", SupportedSigningAlgs: algs})
				_, err := v.Verify(context.Background(), strings.TrimSpace(string(tok)))
				res := "PASS"
				if err != nil { res = "FAIL: " + strings.ReplaceAll(err.Error(), "\n", " ") }
				if len(res) > 260 { res = res[:260] + "..." }
				fmt.Printf("algs=%-18s %-18s %-20s %s\n", strings.Join(algs, ","), filepath.Base(f), tn, res)
			}
			srv.Close()
		}
	}
}
