// Go helper libraries from handwritten-survey.md: lestrrat-go/jwx v1, v2, v3, v4 jwk.Parse (default options),
// MicahParks/keyfunc v3 NewJWKSetJSON and NewDefaultCtx (HTTP). Each set is parsed, then the dir's
// RS256 token (kid rsa-1) is verified with the parsed set.
// Usage: go run . <fixture-dir>...   (dir holds sets/*.json and id_token.jwt), or a dir of bare sets
// (hr/fixtures) with a token-less run: only the parse result is printed.
package main

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"runtime/debug"
	"sort"
	"strings"
	"time"

	"github.com/MicahParks/keyfunc/v3"
	gjwt "github.com/golang-jwt/jwt/v5"
	jwk1 "github.com/lestrrat-go/jwx/jwk"
	jws1 "github.com/lestrrat-go/jwx/jws"
	jwk2 "github.com/lestrrat-go/jwx/v2/jwk"
	jws2 "github.com/lestrrat-go/jwx/v2/jws"
	jwk3 "github.com/lestrrat-go/jwx/v3/jwk"
	jws3 "github.com/lestrrat-go/jwx/v3/jws"
	jwk4 "github.com/lestrrat-go/jwx/v4/jwk"
	jws4 "github.com/lestrrat-go/jwx/v4/jws"
)

func t(e error) string { s := strings.ReplaceAll(e.Error(), "\n", " "); if len(s) > 150 { s = s[:150] + "..." }; return s }

func res(parseErr error, n int, tok []byte, verify func() error) string {
	if parseErr != nil { return "FAIL (set): " + t(parseErr) }
	if tok == nil { return fmt.Sprintf("OK (%d keys)", n) }
	if err := verify(); err != nil { return fmt.Sprintf("FAIL (token) [%d keys]: %s", n, t(err)) }
	return fmt.Sprintf("PASS [%d keys]", n)
}

func main() {
	if bi, ok := debug.ReadBuildInfo(); ok {
		for _, d := range bi.Deps {
			if strings.Contains(d.Path, "jwx") || strings.Contains(d.Path, "keyfunc") || strings.Contains(d.Path, "jwkset") || strings.Contains(d.Path, "golang-jwt") {
				fmt.Printf("# dep %s %s %s\n", d.Path, d.Version, runtime.Version())
			}
		}
	}
	for _, dir := range os.Args[1:] {
		var tok []byte
		if b, err := os.ReadFile(filepath.Join(dir, "id_token.jwt")); err == nil { tok = []byte(strings.TrimSpace(string(b))) }
		files, _ := filepath.Glob(filepath.Join(dir, "sets", "*.json"))
		if len(files) == 0 { files, _ = filepath.Glob(filepath.Join(dir, "*.json")) }
		sort.Strings(files)
		for _, f := range files {
			b, _ := os.ReadFile(f)
			name := filepath.Base(dir) + "/" + filepath.Base(f)
			out := func(lib, r string) { fmt.Printf("%-34s %-28s %s\n", name, lib, r) }

			s1, err := jwk1.Parse(b)
			n := 0; if err == nil { n = s1.Len() }
			out("jwx v1 jwk.Parse", res(err, n, tok, func() error { _, e := jws1.VerifySet(tok, s1); return e }))

			s2, err := jwk2.Parse(b)
			n = 0; if err == nil { n = s2.Len() }
			out("jwx v2 jwk.Parse", res(err, n, tok, func() error { _, e := jws2.Verify(tok, jws2.WithKeySet(s2)); return e }))

			s3, err := jwk3.Parse(b)
			n = 0; if err == nil { n = s3.Len() }
			out("jwx v3 jwk.Parse", res(err, n, tok, func() error { _, e := jws3.Verify(tok, jws3.WithKeySet(s3)); return e }))

			s4, err := jwk4.Parse(b)
			n = 0
			if err == nil {
				n = s4.Len()
				var ph []string
				for i := 0; i < s4.Len(); i++ { k, _ := s4.Key(i); if jwk4.IsUnsupportedKey(k) { kid, _ := k.KeyID(); ph = append(ph, kid) } }
				if len(ph) > 0 { fmt.Printf("%-34s %-28s UnsupportedKey placeholders: %v\n", name, "jwx v4 jwk.Parse", ph) }
			}
			out("jwx v4 jwk.Parse", res(err, n, tok, func() error { _, e := jws4.Verify(tok, jws4.WithKeySet(s4)); return e }))

			kf, err := keyfunc.NewJWKSetJSON(json.RawMessage(b))
			n = 0
			if err == nil { all, _ := kf.Storage().KeyReadAll(context.Background()); n = len(all) }
			out("keyfunc NewJWKSetJSON", res(err, n, tok, func() error { _, e := gjwt.Parse(string(tok), kf.Keyfunc); return e }))

			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.Header().Set("Content-Type", "application/json"); w.Write(b) }))
			ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			kh, err := keyfunc.NewDefaultCtx(ctx, []string{srv.URL})
			n = 0
			if err == nil { all, _ := kh.Storage().KeyReadAll(ctx); n = len(all) }
			out("keyfunc NewDefaultCtx (HTTP)", res(err, n, tok, func() error { _, e := gjwt.Parse(string(tok), kh.Keyfunc); return e }))
			cancel(); srv.Close()
		}
	}
}
