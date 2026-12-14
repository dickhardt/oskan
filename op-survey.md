# Signing Algorithms and Keys Published by OpenID Providers

Snapshot of 11 December 2026.

## Purpose

An OpenID Provider (OP) that moves to a post-quantum signing algorithm such as ML-DSA ([RFC 9964](https://www.rfc-editor.org/rfc/rfc9964.html)) changes two things that deployed Clients read:

- the `id_token_signing_alg_values_supported` list in its discovery document ([OpenID Connect Discovery 1.0, Section 3](https://openid.net/specs/openid-connect-discovery-1_0.html#ProviderMetadata))
- the JWK Set at its `jwks_uri` ([RFC 7517, Section 5](https://www.rfc-editor.org/rfc/rfc7517.html#section-5))

This survey records what large OPs publish in both today: which algorithms they list, which key types and algorithms are in their JWK Sets, and which members each key carries. That is the input Client parsers are built and tested against. It also records whether any OP has published a post-quantum key or algorithm.

The survey was made for the work on [OpenID Signing Key and Algorithm Negotiation (OSKAN)](https://dickhardt.github.io/oskan/main.html). It can be read without that specification. The companion [Client library survey](library-survey.md) records what 47 Client libraries do with the ID Token signature and with unrecognized keys.

## Method

- The OPs are those that Hellō federates with. Hellō itself is not included. Regional Zoho data centers and the three Microsoft Entra ID multi-tenant endpoints are surveyed separately. Eleven OPs publish a discovery document, at 19 URLs.
- [`survey/op-survey.mjs`](survey/op-survey.mjs) fetched each discovery document and its `jwks_uri` on 11 December 2026. It has no dependencies. Run it with `node survey/op-survey.mjs`.
- Raw responses and a summary are in [`survey/data/2026-12-11/`](survey/data/2026-12-11/).
- RSA modulus sizes are computed from `n` with leading zero bytes removed.
- A key or algorithm counts as post-quantum if its `kty` is `AKP` or its `alg` or `crv` names ML-DSA, SLH-DSA, FN-DSA, LMS, XMSS, or a composite.

## Summary

- No OP publishes a post-quantum key or lists a post-quantum algorithm.
- Every OP lists `id_token_signing_alg_values_supported`. No OP lists any other `*_alg_values_supported` parameter, and none publishes a key URI other than `jwks_uri`.
- 8 of the 11 OPs list RS256 only. Yahoo lists ES256 and RS256. LINE lists ES256 only. Zoho lists RS256 and RS384.
- 9 of the 11 OPs publish RSA keys only. LINE publishes EC P-256 keys only. Yahoo publishes RSA and EC P-256.
- Key types in use: `RSA`, and `EC` with `crv` P-256. No other `kty` or `crv` value appears.
- Microsoft Entra ID keys carry no `alg`. They carry two unregistered members, `issuer` and `cloud_instance_name`, that Microsoft's own libraries read.
- Zoho lists RS384 and publishes no key with `alg` RS384. Zoho publishes keys with `use` `enc` and `alg` RS256, a signature algorithm.
- LINE keys repeat `x` and `y` as unregistered members `xvalue` and `yvalue`.
- Yahoo publishes four 1024-bit RSA keys.
- JWK Set sizes range from 421 bytes (Twitch) to 14,496 bytes (Microsoft Entra ID consumers).

## Algorithm Lists in Discovery Metadata

| OP | Discovery document | `id_token_signing_alg_values_supported` | Other algorithm lists |
|---|---|---|---|
| Apple | `https://appleid.apple.com/.well-known/openid-configuration` | RS256 | none |
| Discord | `https://discord.com/.well-known/openid-configuration` | RS256 | none |
| Facebook | `https://www.facebook.com/.well-known/openid-configuration` | RS256 | none |
| GitLab | `https://gitlab.com/.well-known/openid-configuration` | RS256 | none |
| Google | `https://accounts.google.com/.well-known/openid-configuration` | RS256 | none |
| LINE | `https://access.line.me/.well-known/openid-configuration` | ES256 | none |
| Microsoft Entra ID (consumers, common, organizations) | `https://login.microsoftonline.com/{tenant}/v2.0/.well-known/openid-configuration` | RS256 | none |
| Twitch | `https://id.twitch.tv/oauth2/.well-known/openid-configuration` | RS256 | none |
| WordPress.com | `https://public-api.wordpress.com/.well-known/openid-configuration` | RS256 | none |
| Yahoo | `https://api.login.yahoo.com/.well-known/openid-configuration` | ES256, RS256 | none |
| Zoho (7 data centers) | `https://accounts.zoho.{com,eu,in,jp,com.au,sa}/...`, `https://accounts.zohocloud.ca/...` | RS256, RS384 | none |

Lists are shown in the order the OP publishes them. Discovery defines no order.

Hellō federates with these providers over OAuth 2.0 only. None publishes a discovery document: GitHub, Instagram, Mastodon (mastodon.social), and Reddit return 404, and Tumblr and X return an HTML page. Discord and WordPress.com publish one, as listed above.

## Keys in the JWK Sets

| OP | `jwks_uri` | Keys | `kty` / `crv` | Key `alg` | RSA bits | Members on each key | Bytes | `Cache-Control` |
|---|---|---|---|---|---|---|---|---|
| Apple | `https://appleid.apple.com/auth/keys` | 3 | RSA | RS256 | 2048 | `alg e kid kty n use` | 1,449 | `no-store` |
| Discord | `https://discord.com/api/oauth2/keys` | 1 | RSA | RS256 | 4096 | `alg e kid kty n use` | 804 | `public, max-age=3600` |
| Facebook | `https://www.facebook.com/.well-known/oauth/openid/jwks/` | 2 | RSA | RS256 | 2048 | `alg e kid kty n use` | 908 | `must-revalidate, max-age=60` |
| GitLab | `https://gitlab.com/oauth/discovery/keys` | 3 | RSA | RS256 | 2048, 4096 | `alg e kid kty n use` | 1,707 | `max-age=86400, public, must-revalidate` |
| Google | `https://www.googleapis.com/oauth2/v3/certs` | 2 | RSA | RS256 | 2048 | `alg e kid kty n use` | 1,033 | `public, max-age≈22000, must-revalidate` |
| LINE | `https://api.line.me/oauth2/v2.1/certs` | 20 | EC P-256 | ES256 | | `alg crv kid kty use x xvalue y yvalue` | 6,730 | `max-age=0, no-cache, no-store` |
| Microsoft Entra ID (consumers) | `https://login.microsoftonline.com/consumers/discovery/v2.0/keys` | 9 | RSA | none | 2048 | `cloud_instance_name e issuer kid kty n use x5c x5t` | 14,496 | `max-age=86400, private` |
| Microsoft Entra ID (common) | `https://login.microsoftonline.com/common/discovery/v2.0/keys` | 8–9 | RSA | none | 2048 | as above | 12,894 | `max-age=86400, private` |
| Microsoft Entra ID (organizations) | `https://login.microsoftonline.com/organizations/discovery/v2.0/keys` | 6 | RSA | none | 2048 | as above | 9,564 | `max-age=86400, private` |
| Twitch | `https://id.twitch.tv/oauth2/keys` | 1 | RSA | RS256 | 2048 | `alg e kid kty n use` | 421 | none |
| WordPress.com | `https://public-api.wordpress.com/.well-known/jwks.json` | 1 | RSA | RS256 | 2048 | `alg e kid kty n use` | 435 | none |
| Yahoo | `https://api.login.yahoo.com/openid/v1/certs` | 6 | RSA; EC P-256 | RS256, ES256 | 1024 | `alg e/x/y kid kty n use crv` | 1,452 | none |
| Zoho (7 data centers) | `https://accounts.zoho.com/oauth/v2/keys` and regional equivalents | 2–4 | RSA | RS256 | 2048 | `alg e kid kty n use` | 912–1,814 | none |

Every key in every set has `kid` and `use`. No set has a duplicate `kid`. No set has a top-level member other than `keys`. The Microsoft common endpoint returned 9 keys on one request and 8 on the next.

## Observations

### No OP has published a post-quantum key

No discovery document lists ML-DSA, SLH-DSA, FN-DSA, or a composite algorithm. No JWK Set contains an `AKP` key. So no deployed Client has been tested against one from these OPs, and whether adding one breaks Clients has not been observed.

### Client parsers have seen little variety

Nine of the eleven OPs publish only RSA keys. Eight put the same six members on every key (`alg e kid kty n use`). Microsoft puts no `alg` and adds `x5c`, `x5t`, `issuer` and `cloud_instance_name`. On the day surveyed, a Client that signs in only with these nine OPs parses only `kty` `RSA`; this snapshot does not show what they published before. A parser that fails on any other `kty` passes every test against them. [Section 5 of RFC 7517](https://www.rfc-editor.org/rfc/rfc7517.html#section-5) says implementations SHOULD ignore keys with a `kty` they do not understand. Nothing these OPs publish exercises that rule. The [JWK Set library survey](jwks-library-survey.md#counts) tests current libraries against it.

LINE and Yahoo are the exceptions. Both publish EC P-256 keys.

### Clients cannot rely on keys carrying `alg`

Microsoft Entra ID keys have no `alg`. RFC 7517 makes `alg` optional. A Client that selects a key by `alg`, or rejects a key without one, fails with Entra ID. For Entra ID, the discovery list is the only statement of which algorithm the keys are for.

### The algorithm list and the keys disagree

Zoho lists RS384 and has no RS384 key. Zoho also marks half its keys `use` `enc` while giving them `alg` RS256. A Client that derives supported algorithms from the discovery list would expect RS384 tokens to verify. A Client that derives them from the keys would see RS256 only. Discovery does not require the two to agree.

### Clients already depend on unregistered key members

Entra ID keys carry `issuer` and `cloud_instance_name`. These are not registered JWK parameters. Microsoft.IdentityModel reads both in `EnableAadSigningKeyIssuerValidation` (`src/Microsoft.IdentityModel.Validators/AadTokenValidationParametersExtension.cs`) to check that the key belongs to the token's tenant. LINE keys carry `xvalue` and `yvalue`. [Section 4 of RFC 7517](https://www.rfc-editor.org/rfc/rfc7517.html#section-4) requires implementations to ignore members they do not understand. That rule is exercised today, unlike the rule for unknown `kty`.

### Key sets are already larger than one post-quantum key

An ML-DSA-65 public key is 1,952 bytes, about 2,600 characters in base64url. The Entra ID consumers key set is 14,496 bytes today, because each key carries an `x5c` certificate. One ML-DSA key per OP does not make a JWK Set unusually large. The ID Token is where size changes:

| Algorithm | Public key (bytes) | Signature (bytes) | Signature in a JWS (base64url characters) |
|---|---|---|---|
| RS256, 2048-bit | 256 (modulus) | 256 | 342 |
| ES256 | 64 | 64 | 86 |
| ML-DSA-44 | 1,312 | 2,420 | 3,227 |
| ML-DSA-65 | 1,952 | 3,309 | 4,412 |
| ML-DSA-87 | 2,592 | 4,627 | 6,170 |

ML-DSA sizes are from [FIPS 204](https://csrc.nist.gov/pubs/fips/204/final), Table 2. An ML-DSA-65 signature alone exceeds the 4,096 bytes per cookie that [Section 6.1 of RFC 6265](https://www.rfc-editor.org/rfc/rfc6265.html#section-6.1) asks user agents to support.

### Caching delays what Clients see

Discovery and key set caching ranges from `no-store` to 7 days (Yahoo discovery, `max-age=604800`). A change to the algorithm list reaches a Client that honors the header up to a week later. On the key set, 7 of 11 OPs send `Cache-Control`, from `no-store` (Apple, LINE) to 24 hours (GitLab, Microsoft). Twitch, Yahoo, Zoho and WordPress.com send none, so refresh is left to each library.

## Limits

- The survey covers eleven OPs chosen because Hellō federates with them. It does not cover workforce OPs other than Entra ID (Okta, Ping, Auth0, Keycloak deployments), government OPs, or OpenID Federation entities.
- One fetch per URL, from one location. OPs behind load balancers can return different key sets per request, as the Entra ID common endpoint did.
- The survey reads what OPs publish. It does not show which keys an OP signs with, or how any Client behaves. The [Client library survey](library-survey.md) covers Clients.

## Corrections

OPs change their keys and metadata. Re-run `node survey/op-survey.mjs` to get a new snapshot. Open an issue or a pull request at [github.com/dickhardt/oskan](https://github.com/dickhardt/oskan) to correct a row.
