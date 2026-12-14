# ID Token Signature Verification in OpenID Connect Client Libraries

Snapshot of 8 December 2026.

## Purpose

[Section 3.1.3.7 of OpenID Connect Core 1.0](https://openid.net/specs/openid-connect-core-1_0.html#IDTokenValidation) permits a Client that receives an ID Token directly from the Token Endpoint to rely on TLS server validation in place of checking the token signature. Whether deployed Clients use that allowance decides what happens when an OpenID Provider (OP) changes its ID Token signing algorithm, for example to ML-DSA ([RFC 9964](https://www.rfc-editor.org/rfc/rfc9964.html)):

- A Client that verifies the signature fails if it does not implement, or does not expect, the new algorithm.
- A Client that does not verify is unaffected.

This survey records what 47 widely used OpenID Connect client libraries do in the Authorization Code Flow. It also records, where evidence was found, what a library does with a JWK Set that contains a key it does not recognize.

The survey was made for the work on [OpenID Signing Key and Algorithm Negotiation (OSKAN)](https://dickhardt.github.io/oskan/main.html). It can be read without that specification.

## Questions

1. For an ID Token received from the Token Endpoint in the Authorization Code Flow, does the library verify the JWS signature by default?
2. What does the library do when the ID Token `alg` is one it does not implement or does not expect?
3. What does the library do when the OP's JWK Set contains a key with an unrecognized `kty`, `crv`, or `alg`?

## Method

- The source of each library was read on 8 December 2026, at its default branch or latest release. The version or commit is given per row. Nothing was executed.
- Paths are relative to the root of each library's repository.
- "(inferred)" marks a cell that comes from reading a code path without a test that exercises it.
- Question 3 is answered only where source, an issue, or a changelog gave evidence.

## Summary

Of 47 libraries, 22 verify the signature by default, 22 do not, and 3 leave it to configuration.

Verify by default (22):

- JavaScript: openid-client v5, NextAuth v4, angular-auth-oidc-client, okta-auth-js
- Python: Authlib, pyoidc, mozilla-django-oidc, social-core
- Java: Spring Security OAuth2 Client, Nimbus OAuth 2.0 SDK, pac4j, Quarkus OIDC
- .NET: ASP.NET Core OpenID Connect handler
- Go: coreos/go-oidc, zitadel/oidc
- Ruby: omniauth_openid_connect, openid_connect
- PHP: jumbojett/OpenID-Connect-PHP
- Rust: openidconnect-rs
- Proxies: mod_auth_openidc, oauth2-proxy, lua-resty-openidc

Do not verify, and do not read the `alg` header (16):

- AppAuth for iOS, Android and JavaScript, react-native-app-auth, flutter_appauth, Expo AuthSession
- MSAL for JavaScript, iOS, Android, .NET and Python
- oidc-client-ts, keycloak-js, passport-openidconnect, django-allauth, Laravel Socialite

Do not verify, but check the `alg` header against the registered or advertised algorithms (6):

- openid-client v6, oauth4webapi, Auth.js, nextjs-auth0, express-openid-connect v3, auth0-spa-js

Configurable (3):

- angular-oauth2-oidc and Duende IdentityModel.OidcClient, off by default
- Keycloak identity brokering, on when configured from a discovery document

Observations:

- Verification is the usual case in server-side frameworks and proxies, and the exception in native and single-page application libraries.
- The answer changes between versions of one library. openid-client v5 verifies and v6 does not.
- Several verifying libraries accept only RS256 unless the deployer configures another algorithm, including Spring Security, social-core, openidconnect-rs and openid-client v5.
- Six libraries that do not verify the signature still fail on an `alg` they do not expect.
- 10 of 47 take the algorithms to accept from the OP's `id_token_signing_alg_values_supported`: Authlib, pac4j, coreos/go-oidc, zitadel/oidc, oauth2-proxy, lua-resty-openidc, oauth4webapi, openid-client v6, Auth.js and nextjs-auth0. None reads an order from the list.
- coreos/go-oidc before v3.20.0 and joserfc before 1.7.5 rejected a whole JWK Set that contained one key they did not recognize. Both skip an unknown `kty` since 2026. Both still reject a whole set over an unknown curve in their current releases ([JWK Set library survey](jwks-library-survey.md#counts)).

## Results by Library

### JavaScript and TypeScript

| Library and version | Verifies signature in code flow | On unexpected `alg` | Evidence |
|---|---|---|---|
| openid-client 6.9.1 | No. Opt-in with `enableNonRepudiationChecks` | Header checked without verifying (Note A) | `src/index.ts`: `enableNonRepudiationChecks`, `authorizationCodeGrant` |
| oauth4webapi 3.8.9 | No. Opt-in with `validateApplicationLevelSignature` | Note A | `src/index.ts`: `validateIdTokenClaims`, `checkSigningAlgorithm` |
| openid-client 5.7.1 | Yes | Must equal `id_token_signed_response_alg` (default RS256); otherwise fails | `lib/client.js`: `validateJWT` |
| Auth.js (@auth/core 0.41.3) | No | Note A; RS256 when endpoints are configured by hand | `packages/core/src/lib/actions/callback/oauth/callback.ts` |
| NextAuth 4.24.15 | Yes (uses openid-client v5) | As openid-client v5 | `packages/next-auth/src/core/lib/oauth/callback.ts` |
| passport-openidconnect 0.1.2 | No | Header not read | `lib/strategy.js` |
| express-openid-connect 3.4.0 | No in the code flow (uses openid-client v6). Its default `response_type` is `id_token`, which is verified | `idTokenSigningAlg` (default RS256) is enforced in every flow | `lib/client.js`, `lib/config.js` |
| oidc-client-ts 3.5.0 | No (decodes only) | Header not read | `src/ResponseValidator.ts`, `src/utils/JwtUtils.ts` |
| angular-oauth2-oidc 22.0.2 | Configurable, off by default (`NullValidationHandler`) | Default: none. With `JwksValidationHandler`: allow-list, others fail | `projects/lib/src/token-validation/null-validation-handler.ts` |
| angular-auth-oidc-client 22.0.3 | Yes. `disableIdTokenValidation` turns it off | Algorithms outside its list fail | `projects/angular-auth-oidc-client/src/lib/validation/token-validation.service.ts` |
| MSAL.js (msal-common 16.18.0) | No (decodes the payload) | Header not read | `lib/msal-common/src/account/AuthToken.ts` |
| keycloak-js (main be42d6a) | No (decodes only) | Header not read | `lib/keycloak.js`: `decodeToken` |
| auth0-spa-js 2.31.0 | No | Requires RS256 | `src/jwt.ts`: `verify` |
| nextjs-auth0 4.33.0 | No (uses oauth4webapi) | Note A | `src/server/auth-client.ts` |
| okta-auth-js 8.1.0 (default branch; the latest release is 8.0.1) | Yes. `ignoreSignature` turns it off | Anything but RS256 fails (inferred) | `lib/oidc/verifyToken.ts` |

### Mobile and Native

| Library and version | Verifies signature in code flow | On unexpected `alg` | Evidence |
|---|---|---|---|
| AppAuth-iOS 3.0.0 | No. A source comment cites the TLS allowance and a zero-dependency policy | Not checked | `Sources/AppAuthCore/OIDAuthorizationService.m` |
| AppAuth-Android (master e5f5184) | No, same rationale | Not checked | `library/java/net/openid/appauth/IdToken.java` |
| AppAuth-JS 1.4.0 | No (ID Token passed through) | n/a | `src/token_response.ts` |
| MSAL for iOS 2.19.2 | No (decodes only) | Header not read | common library: `IdentityCore/src/oauth2/MSIDIdTokenClaims.m` |
| MSAL for Android 8.7.1 | No (claims only) | Not checked | common library: `common4j/src/main/com/microsoft/identity/common/java/providers/oauth2/IDToken.java` |
| react-native-app-auth 9.1.0 | No (wraps AppAuth) | n/a | `packages/react-native-app-auth/android/build.gradle` |
| flutter_appauth 13.2.0 | No (wraps AppAuth) | n/a | `flutter_appauth/ios/flutter_appauth.podspec` |
| Expo AuthSession 58.0.14 | No (ID Token passed through) | n/a | `packages/expo-auth-session/src/TokenRequest.ts` |

### Python

| Library and version | Verifies signature in code flow | On unexpected `alg` | Evidence |
|---|---|---|---|
| Authlib 1.10.0b1 | Yes | Allowed: the OP's `id_token_signing_alg_values_supported`, else RS256; others rejected | `authlib/integrations/base_client/sync_openid.py` |
| pyoidc 1.8.1 | Yes | Must equal the registered `id_token_signed_response_alg` (default RS256) | `src/oic/oic/message.py`: `verify_id_token` |
| mozilla-django-oidc 5.0.2 | Yes | Must equal `OIDC_RP_SIGN_ALGO` (default HS256) | `mozilla_django_oidc/auth.py` |
| social-core 7.3.0 | Yes | `JWT_ALGORITHMS` defaults to RS256 only; others rejected | `social_core/backends/open_id_connect.py` |
| django-allauth 65.23.1 | No in the code flow (`verify_signature = not self.did_fetch_access_token`) | Not checked | `allauth/socialaccount/providers/openid_connect/views.py` |
| MSAL for Python 1.39.0 | No | Header not read | `msal/oauth2cli/oidc.py` |

### Java

| Library and version | Verifies signature in code flow | On unexpected `alg` | Evidence |
|---|---|---|---|
| Spring Security OAuth2 Client 7.2.1-SNAPSHOT | Yes | The default resolver returns RS256 for every client; other algorithms fail | `oauth2/oauth2-client`: `OidcIdTokenDecoderFactory.java` |
| Nimbus OAuth 2.0 SDK with OpenID Connect extensions 12.0-SNAPSHOT | Yes | Expected algorithm is fixed at construction; a mismatch fails | `src/main/java/com/nimbusds/openid/connect/sdk/validators/IDTokenValidator.java` |
| pac4j-oidc 7.0.0-SNAPSHOT | Yes | One validator per algorithm in OP metadata; others fail | `pac4j-oidc/src/main/java/org/pac4j/oidc/profile/creator/TokenValidator.java` |
| Quarkus OIDC (main ed282a6e) | Yes | Allowed: RS, ES, PS and EdDSA, or pinned by configuration; others fail | `extensions/oidc/runtime/src/main/java/io/quarkus/oidc/runtime/OidcProvider.java` |

### .NET

| Library and version | Verifies signature in code flow | On unexpected `alg` | Evidence |
|---|---|---|---|
| ASP.NET Core OpenID Connect handler (main 37c1b59f) with Microsoft.IdentityModel | Yes, for a token that carries a signature. The handler sets `RequireSignedTokens = false`, citing the specification, and Microsoft.IdentityModel then skips the check only for an unsigned token | An unsupported algorithm or a missing key fails | `src/Security/Authentication/OpenIdConnect/src/OpenIdConnectHandler.cs`; Microsoft.IdentityModel: `src/Microsoft.IdentityModel.JsonWebTokens/JsonWebTokenHandler.ValidateToken.cs` |
| Duende IdentityModel.OidcClient (main c5e8f69) | Configurable, off by default (`RequireIdentityTokenSignature = false`) | Default: header not read | `identity-model-oidc-client/src/IdentityModel.OidcClient/Policy.cs` |
| MSAL.NET (main c3fd03f) | No (decodes the payload) | Header not read | `src/client/Microsoft.Identity.Client/Internal/IdToken.cs` |

### Go, Ruby, PHP and Rust

| Library and version | Verifies signature in code flow | On unexpected `alg` | Evidence |
|---|---|---|---|
| coreos/go-oidc v3.22.0 | Yes. `InsecureSkipSignatureCheck` turns it off | `SupportedSigningAlgs` from configuration, else from discovery, else RS256; others fail | `oidc/verify.go` |
| zitadel/oidc v3.54.0 | Yes | Default RS256, ES256 and PS256, or from discovery; others fail | `pkg/client/rp/verifier.go` |
| omniauth_openid_connect 0.8.2 | Yes | Algorithm taken from the header; an unimplemented algorithm raises | `lib/omniauth/strategies/openid_connect.rb`: `decode_id_token` |
| openid_connect (nov) 2.5.0 | Yes, through `IdToken.decode`. The caller may pass `:skip_verification` | An unknown algorithm raises | `lib/openid_connect/response_object/id_token.rb` |
| jumbojett/OpenID-Connect-PHP (master 3ae42d8) | Yes | Only the RS, PS and HS families; others fail, ES256 included | `src/OpenIDConnectClient.php`: `verifyJWTSignature` |
| Laravel Socialite v5.33.0 | No. It ignores the ID Token and calls the UserInfo Endpoint | n/a | `src/Two/AbstractProvider.php`: `user()` |
| openidconnect-rs 4.1.0 | Yes. `insecure_disable_signature_check()` turns it off | Allowed algorithms default to RS256 only | `src/verification/mod.rs` |

### Proxies and Servers Acting as a Client

| Library and version | Verifies signature in code flow | On unexpected `alg` | Evidence |
|---|---|---|---|
| mod_auth_openidc 2.4.20.6 | Yes | Pinned by `OIDCIDTokenSignedResponseAlg` when set; a mismatch fails | `src/proto/id_token.c`: `oidc_proto_idtoken_parse` |
| oauth2-proxy (master b5f2ba9) | Yes (uses go-oidc) | Discovered algorithms, optionally narrowed by `--oidc-enabled-signing-alg`; others fail | `pkg/providers/oidc/provider_verifier.go` |
| lua-resty-openidc 1.9.4 | Yes for the RS and HS families. For any other algorithm, the default `accept_unsupported_alg = true` skips the check and continues | Must be in the OP's advertised list | `lib/resty/openidc.lua` |
| Keycloak identity brokering (main 37f2f925) | Configurable (`validateSignature`). On when the provider is created from a discovery document | No provider for the algorithm fails | `services/src/main/java/org/keycloak/broker/oidc/OIDCIdentityProvider.java`: `verify` |

## Note A: the oauth4webapi `alg` Rule

It applies to openid-client v6, oauth4webapi, Auth.js and nextjs-auth0. Without verifying the signature, the library requires the header `alg` to equal the client's `id_token_signed_response_alg` when one is set. Otherwise it must appear in the OP's `id_token_signing_alg_values_supported`. If neither exists, it must be RS256. These Clients survive an algorithm change only when discovery is used, the OP advertises the new algorithm, and the Client has not pinned one.

## Unknown Keys in the JWK Set

[Section 5 of RFC 7517](https://www.rfc-editor.org/rfc/rfc7517.html#section-5) says implementations SHOULD ignore keys in a JWK Set that they do not understand. The [JWK Set library survey](jwks-library-survey.md) has since tested this question for 28 current library releases, with an ML-DSA key and GREASE entries, and supersedes this section. Evidence found for this survey:

| Library | Behaviour | Evidence |
|---|---|---|
| coreos/go-oidc before v3.20.0 | One key with an unsupported algorithm or key type failed the whole set. Fixed in v3.20.0 and v3.21.0 (2026) | [issue 490](https://github.com/coreos/go-oidc/issues/490); `oidc/jwks.go` |
| joserfc before 1.7.5 | An unknown `kty` failed the whole set. Fixed in 1.7.5 (August 2026). Authlib 1.7 and later use joserfc and accept versions from 1.6.8 | `src/joserfc/_keys.py`; changelog for 1.7.5 |
| Authlib 1.6 and earlier | Raises on an unknown `kty` (inferred) | `authlib/jose/rfc7517/jwk.py` |
| Nimbus JOSE+JWT (Spring Security, pac4j, Nimbus SDK) | Skips an unsupported key type. Any other per-key error fails the set | `src/main/java/com/nimbusds/jose/jwk/JWKSet.java` |
| zitadel/oidc | Skips an unsupported key type. Other per-key errors fail the set | `pkg/client/rp/jwks.go` |

## Limits

- All behaviour comes from reading source. Nothing was run.
- Versions are the default branch or latest release on 8 December 2026. Deployed versions differ where it matters: openid-client v5 and v6, express-openid-connect v2 and v3, go-oidc before v3.20.0, joserfc before 1.7.5, Authlib 1.6.
- Not covered: backends that verify an ID Token forwarded by a native application with a general JWT library; the Implicit and Hybrid Flows, where OpenID Connect Core 1.0 requires the signature check; the archived oidc-client-js; Katana/OWIN; identity products that act as a Client to an upstream OP, other than Keycloak.
- Several rows are specific to one OP: MSAL (Microsoft Entra), auth0-spa-js, nextjs-auth0 and express-openid-connect (Auth0), okta-auth-js (Okta).

## Corrections

Libraries change, and a row can be wrong. Open an issue or a pull request at [github.com/dickhardt/oskan](https://github.com/dickhardt/oskan) with the library, version and source location.
