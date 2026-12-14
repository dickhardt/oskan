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
	for _, dir := range os.Args[1:] {
		tok, _ := os.ReadFile(filepath.Join(dir, "id_token.jwt"))
		tokNoKid, _ := os.ReadFile(filepath.Join(dir, "id_token_nokid.jwt"))
		files, _ := filepath.Glob(filepath.Join(dir, "*.json"))
		sort.Strings(files)
		for _, f := range files {
			if strings.HasSuffix(f, "tokens.json") || strings.HasSuffix(f, "fixtures.json") { continue }
			body, _ := os.ReadFile(f)
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				w.Header().Set("Content-Type", "application/json"); w.Write(body)
			}))
			for _, t := range []struct{ n string; v []byte }{{"kid", tok}, {"nokid", tokNoKid}} {
				ks := rp.NewRemoteKeySet(http.DefaultClient, srv.URL)
				v := rp.NewIDTokenVerifier("https://issuer.example", "client-1", ks,
					rp.WithNonce(func(context.Context) string { return "n-0S6_WzA2Mj" }),
					rp.WithSupportedSigningAlgorithms("RS256"))
				_, err := rp.VerifyIDToken[*oidc.IDTokenClaims](context.Background(), string(t.v), v)
				res := "PASS"
				if err != nil { res = "FAIL: " + err.Error() }
				if len(res) > 170 { res = res[:170] + "..." }
				fmt.Printf("%-36s %-5s %s\n", filepath.Base(f), t.n, res)
			}
			srv.Close()
		}
	}
}
