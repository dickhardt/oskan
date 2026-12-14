# JWK Set Incidents

Collected 11 December 2026.

## Purpose

This document records deployments where a JWK Set contained or gained a key of a type, curve, algorithm or use that a relying party did not support, and the relying party then failed to verify tokens signed with the *other* keys in the set. It is the field evidence for the [OSKAN FAQ](faq.md). The [JWK Set library survey](jwks-library-survey.md) tests the same failure in current libraries.

Every item was checked against the linked source. "Fixed" means fixed in the consumer. In no case below did a provider fix the problem in its JWK Set, except Rauthy's opt-out parameter (A3).

## Summary

- One key a relying party does not support has stopped it from verifying tokens signed with keys it does support. Telegram launched OpenID Connect in 2026 with a secp256k1 key in its shared key set. Supabase Auth users could not sign in with Telegram for more than two months, and Dex, Ory Kratos and ZITADEL still cannot. These were new integrations that never worked, not regressions.
- Keycloak 16 (A2), Rauthy (A3), ZITADEL (A4) and Apple (A6) are cases where a key was added to, or published in, a set relying parties already used.
- The failures came from libraries that maintainers had used for years against single-algorithm key sets. Each fix was "skip keys you do not understand", the rule [RFC 7517 Section 5](https://www.rfc-editor.org/rfc/rfc7517.html#section-5) already recommends.
- Fixes reach deployments slowly. Istio 1.4 reached end of life before its fix shipped. Several reports are still open.
- The provider usually learns of the failure from the relying party's issue tracker, if at all.
- An ML-DSA key has already caused one such failure, in a pre-production federation (B1).

## A. Incidents with a Named Provider

### A1. Telegram: an ES256K key in a new provider's key set (2026)

Telegram's OpenID Connect service was new in 2026, and its key set held the secp256k1 key from the start. The relying parties below were integrating with it, so this is not a regression. It shows the failure: one unsupported key stops verification of the RS256 ID Tokens the relying party does support.


Telegram publishes one JWK Set for all bots, at `https://oauth.telegram.org/.well-known/jwks.json`. On 11 December 2026 it held an RSA RS256 key, an EC P-256 ES256 key, an OKP Ed25519 key, and an EC secp256k1 ES256K key. ID Tokens are RS256 by default. Choosing another algorithm in BotFather does not remove the secp256k1 key ([zitadel/zitadel#12640](https://github.com/zitadel/zitadel/issues/12640)).

go-jose rejects the whole set: `go-jose/go-jose: unsupported elliptic curve 'secp256k1'`.

| Relying party | Report | Opened | Status |
|---|---|---|---|
| Supabase Auth | [supabase/auth#2534](https://github.com/supabase/auth/issues/2534) | 2026-05-15 | Fixed by [#2696](https://github.com/supabase/auth/pull/2696), merged 2026-08-11. The reporter wrote on 2026-07-30: "It's been more than 2 month my app can't oidc login with telegram." |
| Dex | [dexidp/dex#4813](https://github.com/dexidp/dex/issues/4813) | 2026-06-02 | Open |
| Ory Kratos | [ory/kratos#4572](https://github.com/ory/kratos/issues/4572) | 2026-06-12 | Open. "All Telegram OIDC logins are broken as a result." |
| zitadel/oidc | [zitadel/oidc#908](https://github.com/zitadel/oidc/issues/908) | 2026-07-03 | Open |
| coreos/go-oidc | [coreos/go-oidc#490](https://github.com/coreos/go-oidc/issues/490) | 2026-07-07 | Fixed in v3.20.0 (2026-07-08) |
| ZITADEL | [zitadel/zitadel#12640](https://github.com/zitadel/zitadel/issues/12640) | 2026-08-25 | Open |

### A2. Keycloak 16: a default encryption key in the realm key set (2021–2022)

Keycloak 16.0.0 (17 December 2021) created a second RSA key in each new realm, `rsa-enc-generated`, with `use` `enc` and `alg` `RSA-OAEP` ([commit 1baab67f3b](https://github.com/keycloak/keycloak/commit/1baab67f3b), [commit 10c3e149d3](https://github.com/keycloak/keycloak/commit/10c3e149d3)). It appears in the realm's `certs` key set next to the RS256 signing key.

| Relying party | Report | Error | Fix |
|---|---|---|---|
| PyJWT | [jpadilla/pyjwt#722](https://github.com/jpadilla/pyjwt/issues/722), 2022-01-11 | `PyJWKError: Unable to find a algorithm for key`. A commenter: "Downgrading keycloak to version 15.0.1 solves this issue." | PyJWT 2.5.0 (2022-09-17) |
| Open Policy Agent | [open-policy-agent/opa#4699](https://github.com/open-policy-agent/opa/issues/4699), 2022-05-17 | Verification fails on the encryption key | OPA v0.41.0 (2022-06-02) |
| Vert.x auth | [eclipse-vertx/vertx-auth#567](https://github.com/eclipse-vertx/vertx-auth/issues/567), 2022-06-24 | `NoSuchAlgorithmException: RSA-OAEP` | [PR #569](https://github.com/eclipse-vertx/vertx-auth/pull/569), 2022-06-27 |
| OpenSearch Security 2.12+ | [opensearch-project/security#4618](https://github.com/opensearch-project/security/issues/4618), 2024-08-02 | `Algorithm of JWT does not match algorithm of JWK (RSA-OAEP != RS256)` | Open |
| omniauth-keycloak | [ccrockett/omniauth-keycloak#42](https://github.com/ccrockett/omniauth-keycloak/issues/42), 2023-07-11 | Fails when the `enc` key is listed first | Closed by reporter |
| codex-k8s/kodex | [codex-k8s/kodex#972](https://github.com/codex-k8s/kodex/issues/972), 2026-08-26 | Production `503` after a successful login | Fixed the same day |

The workaround in several reports was to disable the encryption key in Keycloak.

### A3. Rauthy: an Ed25519 key next to RSA keys (2025–2026)

Rauthy publishes an OKP Ed25519 key in its key set, next to its RSA keys.

- **Cloudflare Zero Trust** failed with `Failed to verify oidc token with fresh keys`, even with the client set to RS256 ([sebadob/rauthy#1229](https://github.com/sebadob/rauthy/issues/1229), 2025-10-23). The reporter relayed Cloudflare support's diagnosis: the backend "stumbles over the unsupported key type ... and crashes/aborts the authentication flow." Rauthy v0.33.0 (2025-12-09) added `?skip_okp=true` to its JWKS URI, which strips its own OKP keys, "as a workaround for some buggy OIDC client implementations like e.g. Cloudflare Zero Trust" ([changelog](https://github.com/sebadob/rauthy/blob/main/CHANGELOG.md)).
- **VictoriaMetrics vmauth** failed with `unsupported jwk.KTY: OKP; want RSA or EC` in the reporter's own test against Rauthy; "Every request with a valid RS256 token from that issuer gets 401" ([VictoriaMetrics#11748](https://github.com/VictoriaMetrics/VictoriaMetrics/issues/11748), 2026-10-13). Fixed in v1.155.0 and v1.148.8.

### A4. ZITADEL: SAML keys in the OIDC key set (2025–2026)

ZITADEL publishes its SAML keys in its OIDC key set, with `use` values `saml_ca`, `saml_response_sig` and `saml_metadata_sig`.

- **mlflow-oidc-auth**: after an upgrade to Authlib 1.8 or later, which loads the whole set through joserfc, every browser login failed with `'use' must be one of ['sig', 'enc']` ([mlflow-oidc/mlflow-oidc-auth#446](https://github.com/mlflow-oidc/mlflow-oidc-auth/issues/446), 2026-10-06). Fixed in [PR #447](https://github.com/mlflow-oidc/mlflow-oidc-auth/pull/447).

### A5. Gluu oxAuth and ForgeRock AM: RSA keys with `alg` PS256 (2020)

- **Istio 1.4.6 (Envoy)** rejected the whole configuration when PS256, PS384 and PS512 keys were added to a working key set: `[alg] is not started with [RS] for a RSA key` ([istio/istio#22597](https://github.com/istio/istio/issues/22597), 2020-03-30). The reporter's workaround was a proxy that strips those keys. The key's certificate names "oxAuth CA Certificates", a Gluu server; the reporter does not name the product.
- **ForgeRock AM** keys with `alg` PS512 caused the same error on Istio 1.4.8 ([google/jwt_verify_lib#49](https://github.com/google/jwt_verify_lib/issues/49), 2020-06-02). In the same thread an Envoy contributor wrote: "envoy just failed when it saw my JWKS with ed25519 keys."
- Fixed in [jwt_verify_lib PR #51](https://github.com/google/jwt_verify_lib/pull/51) (2020-06-03), shipped in Istio 1.7. Istio 1.4 reached end of life first.

### A6. Apple: a second and third key (2020)

When Apple's Sign in with Apple JWK Set grew from one key to three, parse-server's Apple adapter, which used the first key in the set, began failing intermittently with `invalid signature` ([parse-community/parse-server#6408](https://github.com/parse-community/parse-server/issues/6408), 2020-02-14). Fixed by [PR #6416](https://github.com/parse-community/parse-server/pull/6416), 2020-03-11: "The current apple auth adapter implementation always selects the first key." The new keys were the same type. [Hand-written Clients](handwritten-survey.md) lists code that still takes the first key.

### A7. JetBrains Hub: a DSA key (2025)

JetBrains Hub's key set held an RS256 key and a key with `kty` `DSA`. oauth2-proxy 7.8.1 failed with `go-jose/go-jose: unknown json web key type 'DSA'` ([oauth2-proxy#3022](https://github.com/oauth2-proxy/oauth2-proxy/issues/3022), 2025-04-04). The issue is open. On 11 December 2026, Hub's key set holds only the RSA key.

## B. Incidents Where the Provider Is Not Named

| What the key set gained | What broke | Report | Fix |
|---|---|---|---|
| ML-DSA (`AKP`) keys; tokens were PS256 | A consumer on lestrrat-go/jwx v3 "started rejecting every request JWT ... taking down federated login in that environment". Pre-production, 22 July 2026, reported by Raidiam | [lestrrat-go/jwx#2263](https://github.com/lestrrat-go/jwx/issues/2263); timeline in [openid/connect#2153](https://github.com/openid/connect/issues/2153) | jwx v3 opt-in; v4 by default |
| An Ed448 key, listed last | keyfunc 3.6.1 stored no keys at all | [MicahParks/jwkset#60](https://github.com/MicahParks/jwkset/issues/60), 2025-09-19 | keyfunc v3.6.2 |
| OKP Ed448 and X448 keys | coreos/go-oidc: `unsupported key type/format` | [coreos/go-oidc#498](https://github.com/coreos/go-oidc/issues/498) | go-oidc v3.21.0 (2026-09-01) |
| An X25519 key | PyJWT 2.6.0 | [jpadilla/pyjwt#862](https://github.com/jpadilla/pyjwt/issues/862), 2023-03-01 | PyJWT 2.7.0 |
| A key with `use` `saml_ca` (the value ZITADEL uses, A4) | Hasura GraphQL Engine 2.48.1 failed to start | [hasura/graphql-engine#10733](https://github.com/hasura/graphql-engine/issues/10733), 2025-05-26 | v2.48.4 |
| EC P-256, P-384 and P-521 keys next to RSA | Spring Security OAuth 2.0 to 2.2.0 threw on the first non-RSA key | [spring-security-oauth#1213](https://github.com/spring-attic/spring-security-oauth/issues/1213), 2017-11-15 | 2.2.1 |

## C. Library Fixes

Each of these changes made a library skip a key it does not understand. Each implies the library failed the whole set before.

Most of the 2026 fixes followed reports filed on 21–24 July 2026 by one Raidiam engineer, as part of the disclosure described in [D](#d-related-work), not after a provider broke a deployment. Maintainers responded quickly: lestrrat-go/jwx the next day (opt-in in v3, the default in v4), jwcrypto in 19 days, joserfc in 21 days. Keats/jsonwebtoken deferred its fix to v11.

| Library | Fix | Date |
|---|---|---|
| Spring Security OAuth | 2.2.1 | 2017-11 |
| google/jwt_verify_lib (Envoy, Istio) | [PR #51](https://github.com/google/jwt_verify_lib/pull/51) | 2020-06 |
| Nimbus JOSE+JWT | 9.0.1: "JWKSet.parse must ignore unknown key types"; 10.11: unknown EC curves | 2020-09, 2026-11 |
| PyJWT | 2.5.0, 2.7.0, and 2.15: "A single bad entry no longer fails an otherwise usable JWK Set" | 2022-09 to 2026 |
| Open Policy Agent | v0.41.0 | 2022-06 |
| Vert.x auth | PR #569 | 2022-06 |
| keyfunc | v3.6.2 | 2025-09 |
| Hasura | v2.48.4 | 2025-08 |
| coreos/go-oidc | v3.20.0 (unknown `alg`), v3.21.0 (unknown `kty`) | 2026-07, 2026-09 |
| lestrrat-go/jwx | v3 opt-in, v4 default | 2026-07 |
| jwcrypto | [PR #388](https://github.com/latchset/jwcrypto/pull/388) | 2026-08 |
| joserfc | 1.7.5: unknown `kty` only ([#104](https://github.com/authlib/joserfc/issues/104)); unknown `crv` still open ([#117](https://github.com/authlib/joserfc/issues/117)) | 2026-08 |
| VictoriaMetrics vmauth | v1.155.0 | 2026-10 |
| go-jose | v4.1.9: unsupported curves reported as an unsupported key type | 2026-11 |
| go-spiffe | AKP key in a SPIFFE bundle ([#443](https://github.com/spiffe/go-spiffe/issues/443)) | 2026-11 |
| ruby-jwt | 3.3.1 ([#743](https://github.com/jwt/ruby-jwt/issues/743)) | 2026-11 |

Authlib will not fix `authlib.jose` and has moved the fix to joserfc ([authlib/authlib#913](https://github.com/authlib/authlib/issues/913)). Keats/jsonwebtoken (Rust) has deferred its fix to v11 ([#529](https://github.com/Keats/jsonwebtoken/issues/529)).

Still open: go-jose [#276](https://github.com/go-jose/go-jose/issues/276), FusionAuth [fusionauth-jwt#80](https://github.com/FusionAuth/fusionauth-jwt/issues/80), JOSESwift [#494](https://github.com/airsidemobile/JOSESwift/issues/494), vapor/jwt-kit [#246](https://github.com/vapor/jwt-kit/issues/246), Azure.Security.CodeTransparency [azure-sdk-for-net#63857](https://github.com/Azure/azure-sdk-for-net/issues/63857).

## D. Related Work

- **Raidiam's survey.** Raidiam ran a key set with one ML-DSA key next to RSA and EC keys against the 110 libraries listed on jwt.io, in 37 languages. 46 have a JWK Set parser, and 19 of those 46 reject the whole set: "Every Rust crate fails. Both Ruby set parsers fail, including the official gem. Every Go set parser fails except kataras/jwt." ([openid/connect#2153](https://github.com/openid/connect/issues/2153), 13 August 2026; harness at [raidiam-oss/PQdos](https://github.com/raidiam-oss/PQdos)).
- **OpenID Foundation conformance tests.** Since September 2026 the conformance suite adds an unusable `AKP` key and a key with `kty` `OIDF-CONFORMANCE-UNSUPPORTED` to the OP key set it serves when testing a relying party ([openid/connect#2147](https://github.com/openid/connect/issues/2147)). Certified relying parties must ignore them.
- **Keys without `alg`.** Microsoft Entra ID publishes keys without `alg`. firebase/php-jwt 6.0 made `alg` required and then failed on Entra ID's key set: `JWK must contain an "alg" parameter` ([googleapis/php-jwt#498](https://github.com/googleapis/php-jwt/issues/498)). PyJWT's `PyJWKClient` did the same in 2021 ([jpadilla/pyjwt#603](https://github.com/jpadilla/pyjwt/issues/603)). This is the consumer side of the same problem: a library tightened its rules, and an OP's long-standing key set broke.

## Corrections

Open an issue or a pull request at [github.com/dickhardt/oskan](https://github.com/dickhardt/oskan) with the incident and a source.
