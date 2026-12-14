package main

import (
	"fmt"
	"os"

	jwk1 "github.com/lestrrat-go/jwx/jwk"
)

func main() {
	for _, n := range []string{"rsa_only", "akp_first", "akp_last", "grease_kty_last", "grease_crv_last"} {
		b, _ := os.ReadFile(os.Args[1] + "/" + n + ".json")
		s, err := jwk1.Parse(b)
		if err != nil { e := err.Error(); if len(e) > 110 { e = e[:110] }; fmt.Println(n, "jwx v1 jwk.Parse: ERR", e) } else { fmt.Println(n, "jwx v1 jwk.Parse: OK len", s.Len()) }
	}
}
