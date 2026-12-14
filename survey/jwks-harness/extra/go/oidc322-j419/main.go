// coreos/go-oidc RemoteKeySet + IDTokenVerifier against each JWK Set in each fixture directory.
// Usage: go run . <fixture-dir>...   (dir holds *.json sets, id_token.jwt, id_token_nokid.jwt)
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
	for _, dir := range os.Args[1:] {
		tok, _ := os.ReadFile(filepath.Join(dir, "id_token.jwt"))
		tokNoKid, _ := os.ReadFile(filepath.Join(dir, "id_token_nokid.jwt"))
		files, _ := filepath.Glob(filepath.Join(dir, "*.json"))
		sort.Strings(files)
		for _, f := range files {
			if strings.HasSuffix(f, "tokens.json") || strings.HasSuffix(f, "fixtures.json") { continue }
			body, _ := os.ReadFile(f)
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				w.Header().Set("Content-Type", "application/json")
				w.Write(body)
			}))
			for _, t := range []struct{ n string; v []byte }{{"kid", tok}, {"nokid", tokNoKid}} {
				ks := oidc.NewRemoteKeySet(context.Background(), srv.URL)
				v := oidc.NewVerifier("https://issuer.example", ks, &oidc.Config{ClientID: "client-1", SupportedSigningAlgs: []string{"RS256"}})
				_, err := v.Verify(context.Background(), strings.TrimSpace(string(t.v)))
				res := "PASS"
				if err != nil { res = "FAIL: " + err.Error() }
				if len(res) > 200 { res = res[:200] + "..." }
				fmt.Printf("%-12s %-28s %-5s %s\n", filepath.Base(dir), filepath.Base(f), t.n, strings.ReplaceAll(res, "\n", " "))
			}
			srv.Close()
		}
	}
}
