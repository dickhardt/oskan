# JWK Set Handling in OpenID Connect Client Libraries

Snapshot of 11 December 2026.

## Purpose

An OpenID Provider (OP) that publishes a post-quantum key at its `jwks_uri` changes a document that every deployed Client that verifies ID Tokens reads. This survey records what 26 Client and JOSE libraries, several in more than one version, do when the JWK Set they read contains:

- an ML-DSA key ([RFC 9964](https://www.rfc-editor.org/rfc/rfc9964.html)), as an OP migrating to post-quantum signatures would publish it
- a GREASE entry of each kind the [OSKAN](https://dickhardt.github.io/oskan/main.html) Key Set uses: an unregistered `kty`, a registered `kty` with an unregistered `alg`, and a registered `kty` with an unregistered `crv`

It also records, for each library, which JWK members it reads when it selects a key, and which it enforces.

The ID Token in every test is signed with RS256 by a key that is also in the set. Nothing about the token changes. Any failure is caused only by the other key.

The companion [Client library survey](library-survey.md) records whether each library verifies the ID Token signature at all. The [OP survey](op-survey.md) records what OPs publish. [Hand-written Clients](handwritten-survey.md) covers Clients that convert keys themselves. [JWK Set incidents](jwks-incidents.md) records deployments that broke when an OP added a key.

## Method

Each JWK Set contains the RSA key that signed the token, `{"kty":"RSA","kid":"rsa-1","alg":"RS256","use":"sig",...}`, and one other key, placed first and, separately, last:

| Set | Extra key |
|---|---|
| S1 ML-DSA | `{"kty":"AKP","alg":"ML-DSA-65","kid":"pq-1","use":"sig","pub":"<1952 bytes>"}` |
| S2 unknown `kty` | `{"kty":"urn:openid:params:grease:4c7e","kid":"grease-1","alg":"urn:openid:params:grease:a05d","x":"q83vEjRWeJA"}` |
| S3 unknown `alg` | `{"kty":"RSA","kid":"grease-2","alg":"urn:openid:params:grease:77f1","n":"<256 random bytes>","e":"AQAB"}` |
| S4 unknown `crv` | `{"kty":"EC","kid":"grease-3","crv":"urn:openid:params:grease:19c3","x":"<32 bytes>","y":"<32 bytes>"}` |
| GREASE unknown `use` | `{"kty":"RSA","kid":"grease-4","use":"urn:openid:params:grease:5b21","n":"...","e":"AQAB"}` |
| GREASE no `alg` | `{"kty":"RSA","kid":"grease-5","use":"sig","n":"...","e":"AQAB"}` |
| GREASE `key_ops` | `{"kty":"RSA","kid":"grease-6","alg":"RS256","key_ops":["verify"],"n":"...","e":"AQAB"}` |

The harness vectors and raw results in [`survey/jwks-harness/`](survey/jwks-harness/) were run with the earlier prefix `urn:openid:params:oskan:grease:`, before the draft changed it to `urn:openid:params:grease:`.

About 25 further sets vary one member of the RSA key: `use`, `key_ops`, `alg`, `kid`, `x5c`, duplicate `kid`, and unregistered members. Each set was tested with an ID Token that has `kid` `rsa-1` and with one that has no `kid`.

Each result is marked:

- **tested**: the library's own verification entry point was run against the set, with only the `jwks_uri` fetch replaced.
- **replica**: the library's selection code was ported line by line and run on the same runtime (Node 24 WebCrypto, jsrsasign 11.1.5), because the library needs a browser or framework.
- **read**: from reading source. "(inferred)" means no test in the library exercises that path.

The harnesses, test vectors and raw results are in [`survey/jwks-harness/`](survey/jwks-harness/). The RSA size, GREASE `use`, no `alg` and `key_ops`, full Key Set, Go toolchain and ML-DSA-44 cases are in [`survey/jwks-harness/extra/`](survey/jwks-harness/extra/). Runtimes: Node 24.22.0, Python 3.12, Temurin 27.0.1.1, Go 1.26.12 and 1.27.5, Ruby 4.0.10.

## Summary

- **An ML-DSA key in `jwks_uri` makes every ID Token fail** in Authlib 1.6 (the last release of the `authlib.jose` line, which Authlib will not fix), Authlib 1.10 with joserfc before 1.7.5, coreos/go-oidc before v3.20.0, and go-jose's `JSONWebKeySet` except 4.1.8 and later built with Go 1.27. The library loads none of the keys, so the RS256 key that signed the token is never reached.
- **GREASE with an unknown `crv` makes every ID Token fail in current releases.** Spring Security 7.2.0 ships with Nimbus JOSE+JWT 10.9.1, which fails the set. coreos/go-oidc v3.22.0 requires go-jose 4.1.8, which fails it. oauth2-proxy v7.15.6 inherits that. joserfc 1.8.0, used by Authlib 1.10, fails it. Each has a fix upstream (Nimbus 10.11, go-jose 4.1.9) or an open issue (joserfc #117). None has reached the release users install by default.
- **GREASE with an unknown `kty`** fails in the same libraries as ML-DSA, and in every version of go-jose's `JSONWebKeySet`. **GREASE with an unknown `alg` on an RSA key** fails in none.
- **openid-client 5.7.1, and NextAuth 4 through it, fails every ID Token when the set contains a key of an unknown `kty` that has no `alg`.** An OP that publishes an ML-DSA key without `alg` breaks them. With `alg`, they pass.
- **`use` is read by 19 of the 26 library lines; `key_ops` is used to select a key by 4.** Several libraries read only `use`. None reads only `key_ops`.
- **A key with both `use` and `key_ops` fails the whole set in cryptojwt** (idpyoidc), even when they agree. Nimbus and joserfc fail the whole set when they disagree, or when `key_ops` or `use` has an unregistered value.
- **No library validates an `x5c` chain.** Nimbus and cryptojwt fail the whole set if `x5c` does not parse or does not match `n` and `e`. Microsoft.IdentityModel builds a key from `x5c` and prefers it to `n` and `e` without comparing them (inferred).
- **Duplicate `kid` and missing `kid` are handled at least five different ways.** Some libraries reject, some take the first, some the last, some try every match.

## Counts

### Current releases

The tables below have 28 rows at the current release of each library, counting a row that covers several products once:

- JavaScript (7): jose 6.3.1; openid-client 5.7.1 (NextAuth 4.24.15); oauth4webapi 3.8.9 (openid-client 6.9.1, express-openid-connect 3.4.0); angular-auth-oidc-client 22.0.3; okta-auth-js 8.0.1; angular-oauth2-oidc-jwks 22.0.2; jwks-rsa 4.1.0.
- Python (6): Authlib with joserfc 1.8.0; pyoidc 1.8.1; mozilla-django-oidc 5.0.2; social-core 7.3.0; PyJWT 2.15.1; cryptojwt 1.11.0.
- Java and .NET (6): Nimbus JOSE+JWT 10.11.1; Spring Security 7.2.0; Nimbus OAuth 2.0 SDK 11.39.1 and pac4j-oidc 6.7.1; Quarkus OIDC 4.0.2; Microsoft.IdentityModel 8.25.0; Keycloak 26.8.2.
- Go, Ruby, PHP, Rust, C and Lua (9): coreos/go-oidc v3.22.0; go-jose v4.1.9; oauth2-proxy v7.15.6; zitadel/oidc v3.54.0; json-jwt 1.17.2 (openid_connect, omniauth_openid_connect); OpenID-Connect-PHP; openidconnect-rs 4.1.0; mod_auth_openidc 2.4.20.6; lua-resty-openidc 1.9.4.

zitadel/oidc v3.55.1, released on 8 December 2026, was not tested; v3.54.0 was. Authlib was tested as 1.10.0b1. The current stable release, 1.9.11, uses the same joserfc code (read). Duende IdentityModel.OidcClient is not counted: it ships no signature validator.

| Extra key in the set | Current releases that reject every ID Token |
|---|---|
| S1 ML-DSA | **0 of 28** built with Go 1.27. **1 of 28** built with Go 1.26, which is still supported: go-jose's `JSONWebKeySet` (go-oidc skips the key on either) |
| S2 unknown `kty` | **1 of 28**: go-jose |
| S3 unknown `alg` on an RSA key | **0 of 28** |
| S4 unknown `crv` on an EC key | **5 of 28**: Authlib with joserfc 1.8.0, Spring Security 7.2.0, coreos/go-oidc v3.22.0, go-jose v4.1.9, oauth2-proxy v7.15.6 |
| GREASE unknown `use` on an RSA key | **2 of 28**: Authlib with joserfc 1.8.0 (`'use' must be one of ['sig', 'enc']`), cryptojwt 1.11.0 (a `TypeError` bug) |
| GREASE RSA key with no `alg` | **0 of 28** |
| GREASE RSA key with `key_ops` and no `use` | **0 of 28** |
| Any of S1 to S4 | **5 of 28** |
| The full OSKAN Key Set: the six GREASE entries and an ML-DSA key, plus rsa-1 to verify the test token | **6 of 28**: the five S4 failures and cryptojwt 1.11.0 |

The no-`alg`, `key_ops` and six-entry sets were run on 13 December 2026. Microsoft.IdentityModel, OpenID-Connect-PHP, mod_auth_openidc and lua-resty-openidc were read, not run. These libraries pass because they load or skip the two new keys. Most load them: a token signed with one would verify (inferred), so these entries do not show that a library ignores the key.

openid-client 5.7.1, and so NextAuth 4, also rejects every ID Token when the ML-DSA key, or any key of an unknown `kty`, has no `alg`. That case was not run against every library.

### Earlier releases

These earlier releases reject every ID Token when the set has an ML-DSA key:

| Library | Also fails on | Fixed in |
|---|---|---|
| coreos/go-oidc v3.19.0 and earlier | unknown `kty`, unknown `crv` | v3.20.0, 8 July 2026 (ML-DSA); v3.21.0, 1 September 2026 (`kty` without `alg`); `crv` only with go-jose 4.1.9 |
| joserfc 1.7.4 and earlier (Authlib's OpenID Connect client) | unknown `kty`, unknown `crv` | 1.7.5, August 2026 (ML-DSA, `kty`); `crv` open |
| Authlib 1.6.12 (`authlib.jose`) | unknown `kty` | will not be fixed |
| go-jose 4.1.4 | unknown `kty`, unknown `crv` | ML-DSA in 4.1.8 with Go 1.27; `kty` and `crv` not fixed |

### RSA key size

All 28 rows verify an RS256 token signed with a 3072-bit or a 4096-bit key, alone or next to a 2048-bit key. None warns.

Limits found in source:

- Minimum 2048 bits on verify: jose, oauth4webapi, jose4j (turned off by Quarkus 4.0.2), cjose (mod_auth_openidc). PyJWT and joserfc warn. Go `crypto/rsa` and Microsoft.IdentityModel require 1024.
- Maximum 4096 bits: openidconnect-rs 4.1.0 (`rsa` 0.9.10 `MAX_SIZE`), go-jose 4.1.6 and later. joserfc 1.8.0 caps the signature at 1024 bytes, about 6144 bits.
- An 8192-bit probe: openidconnect-rs and joserfc fail the token; coreos/go-oidc v3.22.0 with go-jose 4.1.8, and oauth2-proxy, fail the whole set when an 8192-bit key is anywhere in it.

### A token signed with ML-DSA-44

The key set held rsa-1 and an ML-DSA-44 key. Each row was also run with a token whose signature was wrong.

| Result | Rows |
|---|---|
| Verifies, once ML-DSA-44 is allowed | jose 6.3.1; oauth4webapi 3.8.9 and openid-client 6.9.1 with `id_token_signed_response_alg` (Node 24.22 WebCrypto); coreos/go-oidc v3.22.0 and go-jose 4.1.9 built with Go 1.27 (go-oidc with no configuration when the OP lists ML-DSA-44); Microsoft.IdentityModel 8.25.0 where the platform has ML-DSA (read) |
| **Accepts without verifying** | lua-resty-openidc 1.9.4, by default, when the OP's discovery lists ML-DSA-44 or lists no algorithms. Its own test asserts that a fake signature is accepted for an unsupported `alg` (`tests/spec/id_token_validation_spec.lua:276-293`). Read, with its tests. |
| Fails the token | Every other row: no ML-DSA verifier |

## S1 to S4 by Library

PASS means the RS256 ID Token with `kid` `rsa-1` verified. "FAIL (set)" means the library rejected the whole JWK Set. Position (first or last) changed no result for a token with a `kid`.

### JavaScript and TypeScript

| Library and version | S1 ML-DSA | S2 `kty` | S3 `alg` | S4 `crv` | Basis | Evidence |
|---|---|---|---|---|---|---|
| jose 4.15.9 and 6.3.1 (`createLocalJWKSet`, `createRemoteJWKSet`) | PASS | PASS | PASS | PASS | tested | `src/jwks/local.ts`: `isJWKSLike`, `getKey` |
| openid-client 5.7.1; NextAuth 4.24.15 through it | PASS; **FAIL if the key has no `alg`** | PASS; **FAIL if the key has no `alg`** | PASS | PASS | tested; NextAuth read | `lib/helpers/keystore.js`: `all`, `getAlgorithms` throws `Error('unreachable')` |
| oauth4webapi 3.8.9, openid-client 6.9.1, express-openid-connect 3.4.0 | PASS | PASS | PASS | PASS | tested | `src/index.ts`: `getPublicSigKeyFromIssuerJwksUri` |
| angular-auth-oidc-client 22.0.3 | PASS | PASS | PASS | PASS | replica | `token-validation.service.ts` |
| okta-auth-js 8.0.1 | PASS | PASS | PASS | PASS | replica | `lib/oidc/util/validateToken.ts`, `lib/crypto/node.ts` |
| angular-oauth2-oidc-jwks 22.0.2 (jsrsasign) | PASS | PASS | PASS | PASS | replica | `jwks-validation-handler.ts`: `calcHash`, `validateSignature` |
| jwks-rsa 4.1.0 with jsonwebtoken 9.0.3 | PASS | PASS | PASS | PASS | tested | `src/utils.js`: `retrieveSigningKeys` |

okta-auth-js 8.1.0 is not published; 8.0.1 is the latest. express-openid-connect checks the signature only when an ID Token comes from the Authorization Endpoint (its default `response_type` is `id_token`).

### Python

| Library and version | S1 ML-DSA | S2 `kty` | S3 `alg` | S4 `crv` | Basis | Evidence |
|---|---|---|---|---|---|---|
| Authlib 1.6.12 (`authlib.jose`) | **FAIL (set)** | **FAIL (set)** | PASS | PASS | tested | `authlib/jose/rfc7517/jwk.py`: `JWK_KEY_CLS[kty]` raises `KeyError` |
| Authlib 1.10.0b1 with joserfc 1.7.4 | **FAIL (set)** | **FAIL (set)** | PASS | **FAIL (set)** | tested | joserfc `src/joserfc/_keys.py`: `KeySet.import_key_set` |
| Authlib 1.10.0b1 with joserfc 1.7.5 or 1.8.0 | PASS | PASS | PASS | **FAIL (set)** | tested | as above; unknown `crv` raises `KeyError` (joserfc issue 117) |
| pyoidc 1.8.1 (pyjwkest 1.4.4) | PASS | PASS | PASS | PASS | tested | `jwkest/jwk.py`: `KEYS.load_jwks` |
| mozilla-django-oidc 5.0.2 (josepy) | PASS | PASS | PASS | PASS | tested | `mozilla_django_oidc/auth.py`: `retrieve_matching_jwk` |
| social-core 7.3.0 (PyJWT) | PASS | PASS | PASS | PASS | tested | `social_core/backends/open_id_connect.py`: `find_valid_key` |
| PyJWT 2.15.1 (`PyJWKClient`, `PyJWKSet`) | PASS | PASS | PASS | PASS | tested | `jwt/api_jwk.py`: `PyJWKSet.__init__` |
| cryptojwt 1.11.0 (idpyoidc 5.0.0) | PASS | PASS | PASS | PASS | tested | `src/cryptojwt/key_bundle.py`: `jwk_dicts_as_keys` |

### Java and .NET

| Library and version | S1 ML-DSA | S2 `kty` | S3 `alg` | S4 `crv` | Basis | Evidence |
|---|---|---|---|---|---|---|
| Nimbus JOSE+JWT 10.11.1 | PASS | PASS | PASS | PASS | tested | `JWKSet.parse` |
| Nimbus JOSE+JWT 10.4 to 10.10 | PASS | PASS | PASS | **FAIL (set)** | tested | `ECKey.ensurePublicCoordinatesOnCurve`: "Unknown / unsupported curve" |
| Spring Security 7.2.0 (declares Nimbus 10.9.1) | PASS | PASS | PASS | **FAIL (set)**: "Malformed Jwk set" | tested | `OidcIdTokenDecoderFactory`, `NimbusJwtDecoder` |
| Nimbus OAuth 2.0 SDK 11.39.1; pac4j-oidc 6.7.1 (Nimbus 10.11) | PASS | PASS | PASS | PASS | tested | `IDTokenValidator` |
| Quarkus OIDC 4.0.2 (jose4j 0.9.7) and main | PASS | PASS | PASS | PASS | tested parse; replica selection | `JsonWebKeySet.initKeys` |
| Microsoft.IdentityModel 8.25.0; ASP.NET Core (8.19.2) | PASS | PASS | PASS | PASS | read | `JsonWebKeySet.GetSigningKeys` |
| Duende IdentityModel.OidcClient 7.1.1 | not applicable: no validator ships | | | | read | `Policy.cs` |
| Keycloak 26.8.2 identity brokering | PASS | PASS | PASS | PASS | tested | `JWKSUtils.getKeyWrappersForUse` |

### Go, Ruby, PHP, Rust, C and Lua

| Library and version | S1 ML-DSA | S2 `kty` | S3 `alg` | S4 `crv` | Basis | Evidence |
|---|---|---|---|---|---|---|
| coreos/go-oidc v3.19.0 and earlier | **FAIL (set)** | **FAIL (set)** | PASS | **FAIL (set)** | tested | `oidc/jwks.go` |
| coreos/go-oidc v3.20.0 | PASS | PASS | PASS | **FAIL (set)** | tested | `oidc/jwks.go` |
| coreos/go-oidc v3.21.0 and v3.22.0 with go-jose 4.1.8 (their `go.mod`) | PASS | PASS | PASS | **FAIL (set)** | tested | go-jose returns a plain error for an unknown curve |
| coreos/go-oidc v3.21.0 and v3.22.0 with go-jose 4.1.9 | PASS | PASS | PASS | PASS | tested | go-jose PR 327 |
| go-jose v4 `JSONWebKeySet` (4.1.4, 4.1.8, 4.1.9) | **FAIL (set)** on 4.1.4; PASS on 4.1.8+ with Go 1.27 | **FAIL (set)** | PASS | **FAIL (set)** | tested | `jwk.go`: `JSONWebKey.UnmarshalJSON` |
| oauth2-proxy v7.15.6 (go-oidc 3.21.0, go-jose 4.1.8) | PASS | PASS | PASS | **FAIL (set)** | tested | `pkg/providers/oidc/provider_verifier.go` |
| zitadel/oidc v3.54.0 (go-jose 4.1.9) | PASS | PASS | PASS | PASS | tested | `pkg/client/rp/jwks.go` |
| openid_connect 2.5.0, omniauth_openid_connect 0.8.2 (json-jwt 1.17.2) | PASS | PASS | PASS | PASS | tested | `JSON::JWK::Set` |
| jumbojett/OpenID-Connect-PHP (master 3ae42d8) | PASS | PASS | PASS | PASS | read | `src/OpenIDConnectClient.php`: `getKeyForHeader` |
| openidconnect-rs 4.1.0 | PASS | PASS | PASS | PASS | tested | `src/types/jwks.rs` |
| mod_auth_openidc (master 54bfaa3, 2.4.20.6) | PASS | PASS | PASS | PASS | read | `src/proto/jwks.c` |
| lua-resty-openidc 1.9.4 | PASS | PASS | PASS | PASS | read, with its tests | `lib/resty/openidc.lua` |

go-oidc v3.22.0 on Go 1.27 parses ML-DSA keys. An AKP key with a malformed `pub` then fails the whole set, where on Go 1.25 the same key is skipped (tested).

## Members Each Library Reads

"Selects" means the member decides which key is used. "Ignored" means it is never read.

| Library | `kid` | Key `alg` vs JWS `alg` | `use` | `key_ops` | Rejects the whole set when |
|---|---|---|---|---|---|
| jose 4 and 6 | Selects. Several matches: error | Must match if present | Must be `sig` or absent | Must contain `verify` if present. jose 6 passes it to WebCrypto, so `["verify","sign"]` fails | the set is not an object, or a member is not an object |
| openid-client 5.7.1 | Selects. Several matches: tries each | Must match if present | Must be `sig` or absent | Ignored | a key lacks `kty`; an unknown `kty` lacks `alg` |
| oauth4webapi 3.8.9 | Selects. Exactly one match required | Must match if present | Must be `sig` or absent | Must contain `verify` if present | the set is not an object |
| angular-auth-oidc-client 22.0.3 | Selects. First match | Enforced only by WebCrypto import | Prefers `sig` | Enforced only by WebCrypto import | never |
| okta-auth-js 8.0.1 | Selects. Last match. JWS without `kid` fails | Ignored; RS256 hard-coded | Deleted before import, so `enc` is accepted | Enforced only by WebCrypto import | never |
| angular-oauth2-oidc-jwks 22.0.2 | Selects. First match | Ignored | Read only when the JWS has no `kid` | Ignored | never |
| jwks-rsa 4.1.0 | Selects. First match | **Ignored**: an RS384 key verifies an RS256 token | Must be `sig` or absent | Enforced only at import (jose 6) | never |
| Authlib 1.6.12 | Selects. First match | Must match if present, except for a single key with no `kid` | Must be `sig` or absent | Must contain `verify` if present | unknown `kty` |
| joserfc 1.8.0 (Authlib 1.10) | Selects. First match | Must match if present | Must be a registered value; must agree with `key_ops` | Must be registered values | unknown `crv`; unregistered `use` or `key_ops`; `use` and `key_ops` disagree; off-curve point |
| pyoidc 1.8.1 | Selects. First match | Must match if present | Read only when the JWS has no `kid`: a `use: enc` key with the right `kid` verifies | Ignored | never |
| mozilla-django-oidc 5.0.2 | Selects. **Last** match. JWS without `kid`: crash | Must match if present | Ignored | Ignored | any key lacks `kid` (uncaught `KeyError`) |
| social-core 7.3.0 | Tries each match | Uses the key's `alg` | Ignored | Ignored | never with a `kid`; order-dependent without |
| PyJWT 2.15.1 | Selects. First match. `PyJWKClient` cannot verify a JWS without `kid` | Bound to the key; derived from `kty` if absent | `PyJWKClient`: must be `sig` or absent. `PyJWKSet`: ignored | Ignored | never |
| cryptojwt 1.11.0 | Selects. First match | Must match if present | Must be `sig` or absent | Ignored | **a key has both `use` and `key_ops`**; unregistered `use`; bad `x5c`; unknown OKP `crv` |
| Nimbus JOSE+JWT 10.11.1 (Spring, Nimbus SDK, pac4j) | Selects. Tries each match | Must match if present | Must be `sig` or absent | Not used to select | unregistered `key_ops`; `use` and `key_ops` disagree; bad `x5c`; unknown `crv` before 10.11 |
| Quarkus OIDC | Selects. Last match. JWS without `kid` fails by default | Ignored | Must be `sig` or absent | Ignored | never |
| Microsoft.IdentityModel 8.25.0 | Selects. First match. No match: tries every key | Ignored for RSA and EC | Must be `sig` or absent | Ignored | the JSON is malformed |
| Keycloak 26.8.2 | Selects. First match | Must match if present | Required as `sig` for a pasted key set, and for a JWKS URL up to 25.x; `sig` or absent since 26.0 | Ignored | never (since 25.0) |
| coreos/go-oidc v3.22.0 | Tries each match | Used only to skip an unknown value | Ignored | Ignored | unknown `crv` (with go-jose 4.1.8) |
| go-jose v4 | First match | Ignored | Ignored | Not modelled | unknown `kty` or `crv` |
| zitadel/oidc v3.54.0 | Exact match, else exactly one candidate | Ignored | Must be `sig` or absent | Ignored | a per-key error other than an unsupported type |
| json-jwt 1.17.2 (Ruby) | First match | Ignored | Ignored | Ignored | never |
| OpenID-Connect-PHP | First match | Ignored for RSA | Ignored | Ignored | never |
| openidconnect-rs 4.1.0 | Exactly one eligible key; duplicate `kid` is an error | Must match if present | Must be `sig` or absent | Not modelled | never |
| mod_auth_openidc | First match | Ignored | Read only when the JWS has no `kid` | Ignored | never |
| lua-resty-openidc 1.9.4 | Selects among RSA keys | Ignored | Must be `sig` or absent | Ignored | never |

Every library ignores unregistered members such as Microsoft's `issuer` and LINE's `xvalue`.

## Observations

### `use` is the member libraries read

Nineteen of the 26 library lines read `use`, and most reject `enc`. Four use `key_ops` to select a key: jose, oauth4webapi, Authlib 1.6, and joserfc. Several more meet `key_ops` only when they pass the whole JWK to WebCrypto's `importKey`, which rejects a usage it does not allow. That is how jose 6 and jwks-rsa fail a public key with `key_ops` `["verify","sign"]`.

Libraries that read only `use`: openid-client 5, angular-oauth2-oidc-jwks, pyoidc, PyJWT, cryptojwt, Nimbus (and Spring, pac4j, the Nimbus SDK), Quarkus, Microsoft.IdentityModel, Keycloak, zitadel/oidc, openidconnect-rs, mod_auth_openidc, lua-resty-openidc. No library reads only `key_ops`.

[Section 4.3 of RFC 7517](https://www.rfc-editor.org/rfc/rfc7517.html#section-4.3) says `use` and `key_ops` SHOULD NOT be used together. Libraries treat a key that has both in three ways. Most ignore `key_ops`. Nimbus and joserfc require the two to agree. cryptojwt rejects the whole set, even when they agree. cryptojwt 1.11.0 fails to load a deployed OP's set that has both on every key ("Not allowed to specify use and key_ops"), and loads all nine keys once `key_ops` is removed (tested on 11 December 2026).

### Fixed upstream is not fixed in deployment

Three of the S4 failures are in the current release of a widely used library, with the fix in a dependency the release does not yet require:

- Spring Security 7.2.0 declares Nimbus 10.9.1. Nimbus fixed unknown curves in 10.11 (27 November 2026).
- coreos/go-oidc v3.22.0 requires go-jose 4.1.8. go-jose 4.1.9 fixed it.
- Authlib 1.10 uses joserfc, whose 1.7.5 fix covers unknown `kty` and not unknown `crv`.

An application gets the fix only when it overrides the dependency version itself. Applications built on earlier releases of these libraries fail S1 and S2 as well.

### A key without `alg` is a separate hazard

openid-client 5.7.1 fails every ID Token when a key of a type it does not know has no `alg`. coreos/go-oidc v3.20.0 skips unknown keys only by their `alg`, so an unknown `kty` without `alg` still failed the set until v3.21.0. Microsoft Entra ID publishes no `alg` on any key ([OP survey](op-survey.md)). Nimbus 11 rejects the whole set when an AKP key has no `alg`.

### `kid` handling diverges

With duplicate `kid` values, jose, oauth4webapi and openidconnect-rs reject the token; openid-client 5, Nimbus, social-core and go-oidc try each match; most others take the first; okta-auth-js, mozilla-django-oidc and Quarkus take the last. With no `kid` in the JWS, okta-auth-js, Quarkus, mozilla-django-oidc and `PyJWKClient` cannot verify at all, Microsoft.IdentityModel tries every key, and others require exactly one candidate. A wrong `kid` still verifies in Microsoft.IdentityModel, which then tries every key (inferred).

### `x5c` is never validated

No library validates an `x5c` certificate chain when it selects a key from a JWK Set. Nimbus and cryptojwt require the first certificate's key to equal `n` and `e`, and fail the whole set if it does not parse. Microsoft.IdentityModel builds a key from `x5c[0]` and adds it before the `n`/`e` key, without comparing them (inferred).

### Some defaults skip the signature

These are outside the S1 to S4 question, but bear on what an OP can assume:

- lua-resty-openidc accepts an ID Token without checking its signature when the `alg` is not in the RS or HS family, including ES256, EdDSA and ML-DSA, unless the OP's discovery list excludes that `alg` (`accept_unsupported_alg` defaults to true).
- Keycloak brokering checks the upstream signature only when `validateSignature` is set.
- Duende IdentityModel.OidcClient checks it only when `RequireIdentityTokenSignature` is set and the application supplies a validator.

## Limits

- The libraries are the maintained ones from the [Client library survey](library-survey.md), plus jose, jwks-rsa, PyJWT, cryptojwt and go-jose because Clients use them directly. Code written by hand, and older versions still deployed, are not covered.
- Microsoft.IdentityModel, Duende, mod_auth_openidc, OpenID-Connect-PHP and lua-resty-openidc were read, not run.
- Browser libraries were run as replicas on Node, not in a browser.
- Tokens were RS256, except the ML-DSA-44 case above.

## Corrections

Open an issue or a pull request at [github.com/dickhardt/oskan](https://github.com/dickhardt/oskan) with the library, version, test set and source location. The harness in [`survey/jwks-harness/`](survey/jwks-harness/) reproduces each tested result.
