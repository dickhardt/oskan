// ML-DSA-44 signed JWS against go-jose JSONWebKeySet: json.Unmarshal(set), ParseSignedCompact(tok, algs), Verify(set).
// Usage: go run ./mldsa <dir>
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

func main() {
	if bi, ok := debug.ReadBuildInfo(); ok {
		for _, d := range bi.Deps { if strings.Contains(d.Path, "go-jose") { fmt.Printf("# dep %s %s %s\n", d.Path, d.Version, runtime.Version()) } }
	}
	dir := os.Args[1]
	files, _ := filepath.Glob(filepath.Join(dir, "M-*.json"))
	sort.Strings(files)
	for _, algs := range [][]jose.SignatureAlgorithm{{jose.RS256}, {jose.RS256, jose.MLDSA44}} {
		var an []string
		for _, a := range algs { an = append(an, string(a)) }
		for _, f := range files {
			body, _ := os.ReadFile(f)
			var set jose.JSONWebKeySet
			if err := json.Unmarshal(body, &set); err != nil {
				fmt.Printf("algs=%-18s %-18s %-20s FAIL (set): %s\n", strings.Join(an, ","), filepath.Base(f), "*", err)
				continue
			}
			for _, tn := range []string{"id_token.jwt", "id_token_badsig.jwt", "id_token_nokid.jwt"} {
				tok, _ := os.ReadFile(filepath.Join(dir, tn))
				res := "PASS"
				jws, err := jose.ParseSignedCompact(strings.TrimSpace(string(tok)), algs)
				if err != nil {
					res = "FAIL (parse): " + err.Error()
				} else if _, err := jws.Verify(set); err != nil {
					res = "FAIL (verify): " + err.Error()
				}
				fmt.Printf("algs=%-18s %-18s %-20s %s\n", strings.Join(an, ","), filepath.Base(f), tn, res)
			}
		}
	}
}
