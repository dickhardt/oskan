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
	tok, _ := os.ReadFile(filepath.Join(os.Args[1], "id_token.jwt"))
	var files []string
	for _, d := range os.Args[1:] { g, _ := filepath.Glob(filepath.Join(d, "*.json")); files = append(files, g...) }
	sort.Strings(files)
	for _, f := range files {
		body, _ := os.ReadFile(f)
		var set jose.JSONWebKeySet
		err := json.Unmarshal(body, &set)
		setRes := "set-unmarshal OK"
		verRes := "-"
		if err != nil {
			setRes = "set-unmarshal FAIL: " + trunc(err.Error())
		} else {
			jws, err := jose.ParseSignedCompact(string(tok), []jose.SignatureAlgorithm{jose.RS256})
			if err != nil { panic(err) }
			if _, err := jws.Verify(set); err != nil { verRes = "Verify(JSONWebKeySet) FAIL: " + err.Error() } else { verRes = "Verify(JSONWebKeySet) PASS" }
		}
		// per-key
		var raw struct{ Keys []json.RawMessage }
		json.Unmarshal(body, &raw)
		var per []string
		for _, k := range raw.Keys {
			var jk jose.JSONWebKey
			if err := json.Unmarshal(k, &jk); err != nil { per = append(per, "ERR("+trunc(err.Error())+")") } else { per = append(per, fmt.Sprintf("ok(%T,kid=%q,alg=%q,use=%q)", jk.Key, jk.KeyID, jk.Algorithm, jk.Use)) }
		}
		fmt.Printf("%-36s %s | %s\n    keys: %s\n", filepath.Base(f), setRes, verRes, strings.Join(per, " ; "))
	}
}
