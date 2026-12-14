// go-jose v4 JSONWebKeySet: json.Unmarshal of each set, then JSONWebSignature.Verify(set).
// Usage: go run . <fixture-dir>...   (each dir's own id_token.jwt and id_token_nokid.jwt)
package main

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"runtime/debug"
	"sort"
	"strings"

	jose "github.com/go-jose/go-jose/v4"
)

func trunc(s string) string { if len(s) > 110 { return s[:110] + "..." }; return s }

func main() {
	if bi, ok := debug.ReadBuildInfo(); ok {
		for _, d := range bi.Deps { if strings.Contains(d.Path, "go-jose") { fmt.Printf("# dep %s %s %s\n", d.Path, d.Version, runtime.Version()) } }
	}
	for _, dir := range os.Args[1:] {
		files, _ := filepath.Glob(filepath.Join(dir, "*.json"))
		sort.Strings(files)
		for _, f := range files {
			if strings.HasSuffix(f, "tokens.json") || strings.HasSuffix(f, "fixtures.json") { continue }
			body, _ := os.ReadFile(f)
			var set jose.JSONWebKeySet
			err := json.Unmarshal(body, &set)
			if err != nil {
				fmt.Printf("%-12s %-28s FAIL (set): %s\n", filepath.Base(dir), filepath.Base(f), trunc(err.Error()))
			} else {
				for _, tn := range []string{"id_token.jwt", "id_token_nokid.jwt"} {
					tok, _ := os.ReadFile(filepath.Join(dir, tn))
					res := "PASS"
					jws, err := jose.ParseSignedCompact(strings.TrimSpace(string(tok)), []jose.SignatureAlgorithm{jose.RS256})
					if err != nil { panic(err) }
					if _, err := jws.Verify(set); err != nil { res = "FAIL (token): " + err.Error() }
					fmt.Printf("%-12s %-28s %-18s %s\n", filepath.Base(dir), filepath.Base(f), tn, res)
				}
			}
			var raw struct{ Keys []json.RawMessage }
			json.Unmarshal(body, &raw)
			var per []string
			for _, k := range raw.Keys {
				var jk jose.JSONWebKey
				if err := json.Unmarshal(k, &jk); err != nil { per = append(per, "ERR("+trunc(err.Error())+")") } else { per = append(per, fmt.Sprintf("ok(%T,kid=%q)", jk.Key, jk.KeyID)) }
			}
			fmt.Printf("    keys: %s\n", strings.Join(per, " ; "))
		}
	}
}
