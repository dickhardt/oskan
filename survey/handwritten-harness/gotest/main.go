package main

import (
	"context"
	"encoding/json"
	"fmt"
	"os"

	jose "github.com/go-jose/go-jose/v4"
	"github.com/MicahParks/keyfunc/v3"
	jwxjwk "github.com/lestrrat-go/jwx/v3/jwk"
	jwx2jwk "github.com/lestrrat-go/jwx/v2/jwk"
)

func main() {
	dir := os.Args[1]
	for _, n := range []string{"rsa_only", "akp_first", "akp_last", "grease_kty_last", "grease_crv_last"} {
		b, _ := os.ReadFile(dir + "/" + n + ".json")
		fmt.Println("\n##", n)
		if s, err := jwxjwk.Parse(b); err != nil {
			fmt.Println(" jwx v3 jwk.Parse        : ERR", trunc(err))
		} else {
			fmt.Println(" jwx v3 jwk.Parse        : OK len", s.Len())
		}
		if s, err := jwx2jwk.Parse(b); err != nil {
			fmt.Println(" jwx v2 jwk.Parse        : ERR", trunc(err))
		} else {
			fmt.Println(" jwx v2 jwk.Parse        : OK len", s.Len())
		}
		var ks jose.JSONWebKeySet
		if err := json.Unmarshal(b, &ks); err != nil {
			fmt.Println(" go-jose v4 Unmarshal    : ERR", trunc(err))
		} else {
			fmt.Println(" go-jose v4 Unmarshal    : OK len", len(ks.Keys))
		}
		kf, err := keyfunc.NewJWKSetJSON(json.RawMessage(b))
		if err != nil {
			fmt.Println(" keyfunc v3 NewJWKSetJSON: ERR", trunc(err))
		} else {
			all, _ := kf.Storage().KeyReadAll(context.Background())
			fmt.Println(" keyfunc v3 NewJWKSetJSON: OK stored", len(all))
		}
	}
}

func trunc(e error) string { s := e.Error(); if len(s) > 110 { s = s[:110] }; return s }
