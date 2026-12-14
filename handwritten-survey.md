# JWK Set Handling Outside OpenID Connect Libraries

Snapshot of 11 December 2026.

## Purpose

Many Clients do not verify ID Tokens with an OpenID Connect library. They fetch the OP's JWK Set themselves and convert keys with a JOSE or PEM helper, often following a sample or a tutorial. No library survey covers them, and the OP cannot see them.

This document records what that code does with a JWK Set that gains a key it does not recognize. It complements the [JWK Set library survey](jwks-library-survey.md), which covers OpenID Connect libraries, and [JWK Set incidents](jwks-incidents.md).

## Method

- **Helpers.** Each helper was run against a JWK Set holding a valid RSA key and one of: an ML-DSA-44 key (`kty` `AKP`), a key with an unregistered `kty` and `alg` (GREASE), or an EC key with an unregistered `crv`; and against the full OSKAN Key Set. Two were read, not run, as marked. The later runs are in [`survey/jwks-harness/extra/`](survey/jwks-harness/extra/).
- **Code.** GitHub code search was used to find relying party code that fetches a JWK Set and converts keys itself. Search hit counts are not reported: they count files that contain the query terms, not uses of a pattern. Every example below was opened and read at the commit linked.
- **Effect** is what an added key does:
  - **fails set**: every token fails, including RSA-signed tokens.
  - **fails if first**: tokens fail when the OP lists the new key first.
  - **fails if selected**: tokens fail only when their `kid` names the new key.

The scripts, test JWK Sets and raw results are in [`survey/handwritten-harness/`](survey/handwritten-harness/).

## Summary

- Two patterns fail when an OP adds a key. One converts every key in the set as RSA before selecting one. The other takes the first key in the set.
- The first pattern appears in AWS's own Cognito samples, in a 2017 PyJWT issue that posted it as a "full flow" against Google's certificates, and in projects with thousands of stars. A single non-RSA key fails every login.
- The second pattern broke parse-server's Sign in with Apple support in 2020, when Apple's JWK Set grew from one key to three.
- The helpers this code uses fail on an unknown key: jwk-to-pem, rsa-pem-from-mod-exp, and PyJWT's `RSAAlgorithm.from_jwk` throw on any non-RSA key. node-jose, lestrrat-go/jwx before v4, keyfunc's static constructor, go-jose built with Go 1.26, and Google's own Java `TokenVerifier` reject the whole set over one ML-DSA key ([Counts](#counts)).
- Code that selects by `kid` first, then converts, fails only if the new key is selected. The most-viewed Stack Overflow answer found teaches that.

## Counts

The helper table below has 18 APIs that load a whole key set, and 6 that convert one key at a time.

| Extra key in the set | Key set APIs that reject the whole set | Per-key converters that throw |
|---|---|---|
| ML-DSA (`AKP`) | **7 of 18** with Go 1.27, **8 of 18** with Go 1.26: node-jose, PyJWT 2.4.0 `PyJWKSet`, Authlib `import_key_set`, lestrrat-go/jwx v1/v2, lestrrat-go/jwx v3, keyfunc `NewJWKSetJSON`, Google `TokenVerifier`, and go-jose on Go 1.26 | **6 of 6** |
| Unknown `kty` | **8 of 18**: the seven above and go-jose | **6 of 6** |
| Unknown `crv` | **7 of 18**: PyJWT 2.4.0, joserfc, lestrrat-go/jwx v3, keyfunc `NewJWKSetJSON`, go-jose, Google `TokenVerifier`, firebase/php-jwt | **6 of 6** |
| RSA key with no `alg` | **2 of 18**: Google `TokenVerifier`, firebase/php-jwt unless given a default (read) | **1 of 6**: python-jose |
| RSA key with `key_ops` and no `use` | None of those run. firebase/php-jwt, auth0 jwks-rsa-java and Microsoft.IdentityModel were not run | None of the 5 run |
| The full OSKAN Key Set | **11 of 17 run**: the above, plus joserfc and keyfunc `NewDefaultCtx` on the GREASE `use` entry | **6 of 6** |

Current releases of current, non-deprecated APIs that reject the whole set over one ML-DSA key: node-jose 2.2.0, Google `TokenVerifier` 1.59.0, go-jose 4.1.9 built with Go 1.26, and keyfunc `NewJWKSetJSON`, which loads a key set the application supplies rather than fetching `jwks_uri`. lestrrat-go/jwx v4 skips unknown keys by default. Its earlier majors are still in use: markbates/goth pins v1.2.29.

A per-key converter that throws on a non-RSA key is doing what it is for. It fails every token only when the calling code converts every key ([Code That Converts Every Key](#code-that-converts-every-key)), and fails when the new key is first when the code takes the first key ([Code That Takes the First Key](#code-that-takes-the-first-key)).

## Helpers

Weekly downloads are for the whole package, not the API: npm (4 to 10 December 2026) and PyPI (pypistats, last week). "Full Key Set" is rsa-1, the six OSKAN GREASE entries and an ML-DSA key.

| Helper and version | API | ML-DSA (`AKP`) | Unknown `kty` | Unknown `crv` | Full Key Set | Weekly downloads |
|---|---|---|---|---|---|---|
| jwk-to-pem 2.0.7 | `jwkToPem` on each key | throws | throws | throws | throws | 1.84M |
| rsa-pem-from-mod-exp 0.8.6 | `getPem(n, e)` | throws (no `n`) | throws | throws | throws | 1.35M |
| node-jose 2.2.0 | `JWK.asKeyStore` | **fails set** | **fails set** | OK | **fails set** | 1.64M |
| jwks-rsa 4.1.0 | `getSigningKey` | skips | skips | skips | OK | 25.7M |
| PyJWT 2.15.1 | `RSAAlgorithm.from_jwk` | throws | throws | throws | throws | 192M |
| PyJWT 2.15.1 | `PyJWKSet` | skips | skips | skips | OK | |
| PyJWT 2.4.0 | `PyJWKSet` | **fails set** | **fails set** | **fails set** | **fails set** | |
| python-jose 3.5.0 | `jwk.construct` | throws | throws | throws | throws | 6.87M |
| Authlib 1.9.11 | `JsonWebKey.import_key_set` (deprecated) | **fails set** | **fails set** | OK | **fails set** | 45.6M |
| joserfc 1.8.0 | `KeySet.import_key_set` | skips | skips | **fails set** | **fails set** | 48.2M |
| jwcrypto 1.6.3 | `JWKSet.from_json` | OK | skips | OK | OK | 4.69M |
| lestrrat-go/jwx v1.2.31, v2.1.7 | `jwk.Parse` | **fails set** | **fails set** | OK | **fails set** | |
| lestrrat-go/jwx v3.5.1 | `jwk.Parse`, default options | **fails set** | **fails set** | **fails set** | **fails set** | |
| lestrrat-go/jwx v4.7.2 | `jwk.Parse`, default options | skips | skips | skips | OK | |
| MicahParks/keyfunc v3.9.2 | `NewDefaultCtx` (HTTP) | skips | skips | skips | **fails set** (unregistered `use`) | |
| MicahParks/keyfunc v3.9.2 | `NewJWKSetJSON` (static JSON) | **fails set** | **fails set** | **fails set** | **fails set** | |
| go-jose v4.1.9 | unmarshal `JSONWebKeySet` | OK with Go 1.27; **fails set** with Go 1.26 | **fails set** | **fails set** | **fails set** | |
| google-auth-library-oauth2-http 1.48.0 and 1.59.0 (Java) | `TokenVerifier` | **fails set** | **fails set** | **fails set** | **fails set** | |
| auth0 jwks-rsa-java 0.22.2 | `get(kid)` | OK | OK | OK | OK | |
| auth0 jwks-rsa-java 0.22.2 | `getPublicKey()` on each key from `getAll()` | throws | throws | throws | throws | |
| firebase/php-jwt v7.3.0 (read) | `JWK::parseKeySet` | skips | skips | **fails set** | **fails set** | |
| ruby-jwt 3.4.0 | `JWK::Set.new` | skips | skips | OK | OK | |
| ruby-jwt 3.4.0 | `JWK.import` on each key | throws | throws | throws | throws | |
| Microsoft.IdentityModel.Tokens (read) | `JsonWebKeySet.GetSigningKeys` | skips | skips | skips | not run | |

"Throws" means the helper fails on that key. Whether the whole set fails depends on whether the calling code converts every key or only the selected one.

Notes:

- Google's `TokenVerifier` builds a map of every key. A key whose `alg` is not RS256 or ES256 produces a null entry, and Guava's `ImmutableMap.Builder.put` throws a `NullPointerException`. google-oauth-java-client's `IdTokenVerifier` has the same loader (read).
- Google's `TokenVerifier` reads `https://www.googleapis.com/oauth2/v3/certs`, Google's own JWK Set, by default. Google's more common verifiers read the PEM certificates at `oauth2/v1/certs` instead.
- lestrrat-go/jwx kept fail-fast as the v3 default after [jwx#2263](https://github.com/lestrrat-go/jwx/issues/2263), with skipping opt-in, and made skipping the default in v4 (`jwk/jwk.go`, `strictKeySetParsing`).
- keyfunc's `NewDefaultCtx` fails every token when any key has an unregistered `use`: jwkset v0.11.4 rejects the key, and the refresh aborts on any error other than an unsupported key, leaving no keys.
- go-jose parses `AKP` keys only when built with Go 1.27 or later. Go 1.26 is still a supported release.
- firebase/php-jwt also fails the whole set when a key has no `alg` ([incidents](jwks-incidents.md#d-related-work)).

## Code That Converts Every Key

Each of these loops over every key in the set and converts it as RSA before choosing one. One non-RSA key fails every token.

| Project | OP | Code | Effect |
|---|---|---|---|
| [alerta/alerta](https://github.com/alerta/alerta/blob/4ac0106300cd428b26ad4b373cf4a78f55f6b542/alerta/auth/oidc.py#L49-L54) | any | `{k['kid']: RSAAlgorithm.from_jwk(json.dumps(k)) for k in r.json()['keys']}`, then HTTP 503 on error. Runs only when `OIDC_VERIFY_TOKEN` is set; the default is `False` | fails set |
| [Agenta-AI/agenta](https://github.com/Agenta-AI/agenta/blob/d6b1b149b27b9146ded5497623cc9236a9473be9/api/oss/src/core/auth/supertokens/overrides.py#L470-L472) | any | `[RSAAlgorithm.from_jwk(key) for key in key_payload["keys"]]` | fails set |
| [socfortress/CoPilot](https://github.com/socfortress/CoPilot/blob/63aa42f8589828559e7f0488ebb02c867a3c0a4a/backend/app/auth/services/sso.py#L245) | Microsoft Entra ID, Google | `RSAAlgorithm.from_jwk(k) for k in jwks.get("keys", [])` | fails set |
| [CERT-Polska/n6](https://github.com/CERT-Polska/n6/blob/d285ef6131298611cd0ecb4c187421b18a11a552/N6Lib/n6lib/oidc_provider_api.py#L710-L718) | any | `RSAAlgorithm.from_jwk` per key, catching `KeyError`, `TypeError`, `ValueError`. PyJWT raises `InvalidKeyError`, which is none of them | fails set |
| [MIT-LCP/physionet-build](https://github.com/MIT-LCP/physionet-build/blob/72a147ff6a0a50cbbd44be0f5ca8aebb6b831f0e/physionet-django/user/validators.py#L235-L238) | ORCID | `RSAAlgorithm.from_jwk` per key | fails set |
| [FAForever/server](https://github.com/FAForever/server/blob/6cceeca6d94f3abf44b99a95d716d6e3bdca4cdd/server/oauth_service.py#L64-L74) | its own | `RSAAlgorithm.from_jwk` per key; on error "token login will be unavailable!" | fails set |
| [BlueOakJS/blueoak-server](https://github.com/BlueOakJS/blueoak-server/blob/61385d91c0da1be4e86025a2956f3c232202dee7/auth/google-jwt.js#L45-L50) | Google | `getPem(key.n, key.e)` per key | fails set |
| [99x/azure-jwt-verify](https://github.com/99x/azure-jwt-verify/blob/3f25d004b2e6aee775bc911c027101036879e426/index.js#L45-L48) (npm package) | Azure AD B2C | `getPem(value.n, value.e)` per key | fails set |
| [PhilipSkinner/elemental-lowcode](https://github.com/PhilipSkinner/elemental-lowcode/blob/257c3f52f444a5eac37767d98afe093093b5b794/src/support.lib/tokenHandler.js#L48-L51) | any | `jwkToPem(key)` per key | fails set |
| [aws-samples/authorization-lambda-at-edge](https://github.com/aws-samples/authorization-lambda-at-edge/blob/ea8a4254e08fc52bede2817cddd735815cb5596d/node/lambda-edge-function/index.js#L26-L33) | Amazon Cognito | `jwkToPem({kty, n, e})` per key. Last updated December 2022 | fails set |
| [aws-samples/serverless-samples](https://github.com/aws-samples/serverless-samples/blob/e60f113be300e9c97a5e322817d116375b35a232/serverless-rest-api/javascript-http-sam/src/api/authorizer.js#L419-L423) | Amazon Cognito | same | fails set |
| [tmobile/jazz](https://github.com/tmobile/jazz/blob/a419c34ce3c7271550da3f69b25582580cf60284/core/jazz_token-authorizer/index.js#L54-L60) | Amazon Cognito | same | fails set |
| [firespring/givesource](https://github.com/firespring/givesource/blob/34bf5eccce15d6ecc82c1247b81990ceb27ced6c/packages/lambda/src/auth/user.js#L57-L59) | Amazon Cognito | same | fails set |
| [markbates/goth](https://github.com/markbates/goth/blob/9c7a2826a6e2a481a2947b6746ab454d0f82a565/providers/apple/session.go#L98) | Apple | `jwk.Fetch` with lestrrat-go/jwx v1.2.29 | fails set |
| [laravel/socialite](https://github.com/laravel/socialite/blob/c6fea80b6dce985719d14034b9c9eb63a9af7fa1/src/Two/GoogleProvider.php#L127) | Google | `JWK::parseKeySet` (firebase/php-jwt) | fails set on an unknown `crv` or a key without `alg`; skips AKP |

The Cognito form, `var jwk = { kty: key_type, n: modulus, e: exponent}; var pem = jwkToPem(jwk);` inside a loop over every key, appears in four AWS-owned sample repositories: the two above, [aws-samples/aws-serverless-security-workshop](https://github.com/aws-samples/aws-serverless-security-workshop) and [aws-samples/personalization-apis](https://github.com/aws-samples/personalization-apis). They verify tokens from Amazon Cognito, an OP that AWS runs. The Python form was posted as a "full flow" against Google's certificates in [jpadilla/pyjwt#291](https://github.com/jpadilla/pyjwt/issues/291) in 2017.

## Code That Takes the First Key

| Project | Code | Effect |
|---|---|---|
| [liferay/liferay-portal](https://github.com/liferay/liferay-portal/blob/e8fb2a39be90c69b40b1dfa5b95a0627e86c57a1/workspaces/liferay-sample-workspace/client-extensions/liferay-sample-etc-node/util/liferay-oauth2-resource-server.js#L64), official sample | `jwktopem(jwks.keys[0])` | fails if first |
| [DEFRA/epr-laps-backend](https://github.com/DEFRA/epr-laps-backend/blob/24fb6f743d310463d3c79f9b662bd4bd429ef7aa/src/plugins/auth.js#L25-L31) | `jwkToPem(keys[0])` | fails if first |
| [vimalloc/flask-jwt-extended](https://github.com/vimalloc/flask-jwt-extended/blob/353551c2334f785b3e4ed4e0950094c1d9e4a5e5/examples/oidc.py#L100-L105), shipped example | `# retrieve first jwk entry from jwks_uri endpoint`, `from_jwk(...["keys"][0])` | fails if first |
| [swan-cern/jupyterhub-extensions](https://github.com/swan-cern/jupyterhub-extensions/blob/4a13233fdeed94030c541ec0b6e3d1cda5575e09/KeyCloakAuthenticator/keycloakauthenticator/auth.py#L175-L179) | first key with `use` `sig`, converted as RSA at startup | fails if first |
| [gpustack/gpustack](https://github.com/gpustack/gpustack/blob/6a16225e655fb3d5e514041f14e7da2da89ebdde/gpustack/routes/auth.py#L69-L75) | `keys[0]` when the token has no `kid` | fails if first |
| [darthnorse/dockmon](https://github.com/darthnorse/dockmon/blob/cc6cc13dfe8d1bba18c94927f2aa8f0321b8126a/backend/auth/oidc_auth_routes.py#L413-L422) | `jwk_keys[0]` when the token has no `kid` | fails if first |
| Cognito templates in [phodal/serverless](https://github.com/phodal/serverless/blob/00edf69ba1017f56f7577a47010975a3128f1a52/cognito/auth.js#L47) and [serverless-guru/templates](https://github.com/serverless-guru/templates/blob/375b4b878af73efd243e682ad75493c60b5b2098/custom-lambda-authorizer/cognito-id-token/authorizer.js#L51) | `keys.keys[0]` | fails if first |

### Apple, 2020

When Apple's JWK Set grew to three keys, parse-server's Sign in with Apple adapter, which used `data.keys[0]`, began failing intermittently with `invalid signature` ([parse-community/parse-server#6408](https://github.com/parse-community/parse-server/issues/6408), 14 February 2020). The fix ([PR #6416](https://github.com/parse-community/parse-server/pull/6416), 11 March 2020) says: "The current apple auth adapter implementation always selects the first key." Apple's documentation now tells relying parties that the number of keys "can vary over time" and to select by `kid`.

## Code That Selects by kid First

Code that matches `kid` before converting fails only when a token's `kid` names the new key. Examples read: OfficeDev/outlook-actionable-messages-node-token-validation, auth0-samples/auth0-python-api-samples, microsoft/OpenAIWorkshop, baserow, langflow-ai/openrag. The most-viewed relevant Stack Overflow answer found, [How to verify JWT produced by Azure Ad?](https://stackoverflow.com/questions/70953357) (13,863 views), selects by `kid` first.

## Limits

- GitHub code search reaches public repositories only. Most relying party code is private.
- The examples show that each pattern exists in maintained, used code. They do not measure how common it is.
- microsoft.IdentityModel and firebase/php-jwt were read, not run.

## Corrections

Open an issue or a pull request at [github.com/dickhardt/oskan](https://github.com/dickhardt/oskan) with the project, commit and file.
