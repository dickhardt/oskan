package main

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime/debug"
	"sort"
	"strings"

	"github.com/coreos/go-oidc/v3/oidc"
)

func main() {
	dir := os.Args[1]
	tok, _ := os.ReadFile(filepath.Join(dir, "id_token.jwt"))
	tokNoKid, _ := os.ReadFile(filepath.Join(dir, "id_token_nokid.jwt"))
	if bi, ok := debug.ReadBuildInfo(); ok {
		for _, d := range bi.Deps {
			if strings.Contains(d.Path, "go-oidc") || strings.Contains(d.Path, "go-jose") {
				fmt.Printf("# dep %s %s\n", d.Path, d.Version)
			}
		}
	}
	files, _ := filepath.Glob(filepath.Join(dir, "*.json"))
	sort.Strings(files)
	for _, f := range files {
		body, _ := os.ReadFile(f)
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Type", "application/json")
			w.Write(body)
		}))
		for _, t := range []struct{ n string; v []byte }{{"kid", tok}, {"nokid", tokNoKid}} {
			ks := oidc.NewRemoteKeySet(context.Background(), srv.URL)
			v := oidc.NewVerifier("https://issuer.example", ks, &oidc.Config{ClientID: "client-1", SupportedSigningAlgs: []string{"RS256"}})
			_, err := v.Verify(context.Background(), string(t.v))
			res := "PASS"
			if err != nil { res = "FAIL: " + err.Error() }
			if len(res) > 200 { res = res[:200] + "..." }
			fmt.Printf("%-28s %-5s %s\n", filepath.Base(f), t.n, res)
		}
		srv.Close()
	}
}
