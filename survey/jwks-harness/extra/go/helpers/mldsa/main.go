// ML-DSA-44 signed JWS against jwx v4 (jwk.Parse + jws.Verify(WithKeySet)) and keyfunc v3 NewJWKSetJSON + golang-jwt v5.
// Usage: go run ./mldsa <dir>
package main

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"sort"
	"strings"

	"github.com/MicahParks/keyfunc/v3"
	gjwt "github.com/golang-jwt/jwt/v5"
	jwk4 "github.com/lestrrat-go/jwx/v4/jwk"
	jws4 "github.com/lestrrat-go/jwx/v4/jws"
)

func main() {
	fmt.Println("# runtime", runtime.Version())
	dir := os.Args[1]
	files, _ := filepath.Glob(filepath.Join(dir, "M-*.json"))
	sort.Strings(files)
	for _, f := range files {
		b, _ := os.ReadFile(f)
		for _, tn := range []string{"id_token.jwt", "id_token_badsig.jwt", "id_token_nokid.jwt"} {
			tb, _ := os.ReadFile(filepath.Join(dir, tn))
			tok := strings.TrimSpace(string(tb))
			r := "PASS"
			if s, err := jwk4.Parse(b); err != nil {
				r = "FAIL (set): " + err.Error()
			} else if _, err := jws4.Verify([]byte(tok), jws4.WithKeySet(s)); err != nil {
				r = "FAIL: " + err.Error()
			}
			fmt.Printf("%-18s %-20s %-24s %s\n", filepath.Base(f), tn, "jwx v4.7.2", r)
			r = "PASS"
			if kf, err := keyfunc.NewJWKSetJSON(json.RawMessage(b)); err != nil {
				r = "FAIL (set): " + err.Error()
			} else if _, err := gjwt.Parse(tok, kf.Keyfunc); err != nil {
				r = "FAIL: " + err.Error()
			}
			fmt.Printf("%-18s %-20s %-24s %s\n", filepath.Base(f), tn, "keyfunc NewJWKSetJSON", r)
		}
	}
}
