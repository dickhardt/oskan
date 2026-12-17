%%%
title = "OpenID Signing Key and Algorithm Negotiation (OSKAN) 1.0 - draft 00"
abbrev = "OSKAN"
ipr = "none"
workgroup = "OpenID Connect"
keyword = ["security", "openid", "algorithm agility"]

[seriesInfo]
name = "Internet-Draft"
value = "openid-signing-key-and-algorithm-negotiation-1_0"
status = "standard"

[[author]]
initials="D."
surname="Hardt"
fullname="Dick Hardt"
organization="Hellō"
    [author.address]
    email = "dick.hardt@gmail.com"

%%%
<reference anchor="OpenID.Core" target="https://openid.net/specs/openid-connect-core-1_0.html">
  <front>
    <title>OpenID Connect Core 1.0 (incorporating errata set 2)</title>
    <author fullname="Nat Sakimura" initials="N." surname="Sakimura"/>
    <author fullname="John Bradley" initials="J." surname="Bradley"/>
    <author fullname="Michael B. Jones" initials="M." surname="Jones"/>
    <author fullname="Breno de Medeiros" initials="B." surname="de Medeiros"/>
    <author fullname="Chuck Mortimore" initials="C." surname="Mortimore"/>
    <date year="2023" month="December" day="15"/>
  </front>
</reference>

<reference anchor="OpenID.Discovery" target="https://openid.net/specs/openid-connect-discovery-1_0.html">
  <front>
    <title>OpenID Connect Discovery 1.0 (incorporating errata set 2)</title>
    <author fullname="Nat Sakimura" initials="N." surname="Sakimura"/>
    <author fullname="John Bradley" initials="J." surname="Bradley"/>
    <author fullname="Michael B. Jones" initials="M." surname="Jones"/>
    <author fullname="Edmund Jay" initials="E." surname="Jay"/>
    <date year="2023" month="December" day="15"/>
  </front>
</reference>

<reference anchor="OpenID.Registration" target="https://openid.net/specs/openid-connect-registration-1_0.html">
  <front>
    <title>OpenID Connect Dynamic Client Registration 1.0 (incorporating errata set 2)</title>
    <author fullname="Nat Sakimura" initials="N." surname="Sakimura"/>
    <author fullname="John Bradley" initials="J." surname="Bradley"/>
    <author fullname="Michael B. Jones" initials="M." surname="Jones"/>
    <date year="2023" month="December" day="15"/>
  </front>
</reference>

<reference anchor="FIPS202" target="https://doi.org/10.6028/NIST.FIPS.202">
  <front>
    <title>SHA-3 Standard: Permutation-Based Hash and Extendable-Output Functions</title>
    <author><organization>National Institute of Standards and Technology</organization></author>
    <date year="2015" month="August"/>
  </front>
  <seriesInfo name="FIPS PUB" value="202"/>
</reference>

<reference anchor="OpenID.TokenHash" target="https://openid.net/specs/openid-connect-token-hash-algorithms-1_0.html">
  <front>
    <title>OpenID Connect Token Hash Algorithm Implementer's Guide 1.0</title>
    <author fullname="Filip Skokan" initials="F." surname="Skokan"/>
    <date year="2026" month="September" day="4"/>
  </front>
</reference>

<reference anchor="Rainbow" target="https://eprint.iacr.org/2022/214">
  <front>
    <title>Breaking Rainbow Takes a Weekend on a Laptop</title>
    <author fullname="Ward Beullens" initials="W." surname="Beullens"/>
    <date year="2022"/>
  </front>
  <refcontent>Cryptology ePrint Archive, Paper 2022/214</refcontent>
</reference>

<reference anchor="WebAuthn" target="https://www.w3.org/TR/webauthn/">
  <front>
    <title>Web Authentication: An API for accessing Public Key Credentials</title>
    <author><organization>W3C</organization></author>
  </front>
</reference>

<reference anchor="I-D.demedeiros-oidc-crypto-agility" target="https://datatracker.ietf.org/doc/draft-demedeiros-oidc-crypto-agility/">
  <front>
    <title>Cryptographic Agility for OpenID Connect</title>
    <author fullname="Breno de Medeiros" initials="B." surname="de Medeiros"/>
    <date year="2026" month="November" day="16"/>
  </front>
  <seriesInfo name="Internet-Draft" value="draft-demedeiros-oidc-crypto-agility-00"/>
</reference>

<reference anchor="AAuth" target="https://datatracker.ietf.org/doc/html/draft-hardt-oauth-aauth-protocol">
  <front>
    <title>AAuth Protocol</title>
    <author fullname="Dick Hardt" initials="D." surname="Hardt"/>
  </front>
  <seriesInfo name="Internet-Draft" value="draft-hardt-oauth-aauth-protocol"/>
</reference>

<reference anchor="OpenID.Federation.WKB">
  <front>
    <title>OpenID Federation Well-Known Binding</title>
    <author fullname="Dick Hardt" initials="D." surname="Hardt"/>
  </front>
  <refcontent>Work in Progress</refcontent>
</reference>

<reference anchor="Connect.2153" target="https://github.com/openid/connect/issues/2153">
  <front>
    <title>Potential post-quantum transition issues</title>
    <author/>
  </front>
  <refcontent>openid/connect issue 2153</refcontent>
</reference>

.# Abstract

This specification defines how an OpenID Provider publishes signing keys for new algorithms without breaking deployed Clients, and how a Client instance obtains an ID Token signed with an algorithm it can verify. It defines a key set metadata parameter with mandatory processing rules, a list of signing algorithms in order of preference, a Token Request parameter that names the requested algorithm, an optional binding of an algorithm to a redirect URI, and the algorithms a Client implements. Other specifications can reference the key set definition for the signing keys their protocols publish.

The immediate motivation is the migration to post-quantum signature algorithms such as ML-DSA. The mechanisms are independent of any particular algorithm. Once deployed, they let an OP move to a later algorithm, or away from one found to be weak, without changes to this protocol or to Client registrations.

{mainmatter}

# Introduction {#introduction}

An OpenID Provider (OP) needs to deploy a new signing algorithm before the old one fails, while its Clients still depend on the old one. Other parties operate the Clients, and the OP does not know how they are implemented: whether a Client verifies the ID Token signature, where, with which library, or how many separately upgraded instances share one client_id. So the OP cannot tell which Clients a new key or a new algorithm will break.

Clients, and the deployed instances of each Client, add support for a new signing algorithm at different times. Two properties of deployed OpenID Connect prevent an OpenID Provider (OP) from moving ID Tokens to the new algorithm as they do.

First, publishing a key for a new algorithm can break Clients that do not use it. Some deployed JWK Set parsers reject the whole document when it contains a key with an unrecognized `kty`, `crv`, or `alg`. Section 5 of [@!RFC7517] says implementations SHOULD ignore such keys, but does not require it. An OP that adds an ML-DSA key to its `jwks_uri` document can cause RS256 Clients to fail.

Second, the signing algorithm is OP configuration. OpenID Connect Dynamic Client Registration 1.0 [@!OpenID.Registration] defines `id_token_signed_response_alg` as one value per Client. One `client_id` covers every deployed instance of a Client, so the algorithm can change only after the last instance is upgraded.


This specification removes both dependencies:

- **Key Set.** A new metadata parameter, `keys_uri`, locates a JWK Set that only upgraded Clients read, under processing rules that are requirements. The `jwks_uri` document is unchanged for deployed Clients.
- **Ordered preference.** A second new metadata parameter, `id_token_signing_alg_values_sorted`, lists the signing algorithms in the OP's order of preference, so a Client selects one without ranking algorithms itself. The list that deployed Clients read is unchanged.
- **Selection per instance.** The Client instance indicates the algorithm it wants, so the OP can use a new algorithm for each instance as soon as that instance supports it.

How the Client indicates the algorithm depends on where the ID Token is returned:

- **Authorization Code Flow** (`response_type=code`). The ID Token is returned from the Token Endpoint. An upgraded Client sends `id_token_signing_alg` in the Token Request. Its registration does not need to change.
- **Implicit Flow and Hybrid Flow** (`response_type` values `id_token`, `id_token token`, `code id_token`, and `code id_token token`). An ID Token is returned from the Authorization Endpoint, before any Token Request, so a Token Request parameter cannot select its algorithm. Instead, the OP binds a signing algorithm to each registered redirect URI. Upgraded Clients use a redirect URI, typically a new one, bound to the new algorithm. Other Clients keep the existing redirect URI and receive ID Tokens signed as before.

In the Hybrid Flow, the Token Request parameter applies to the second ID Token, returned from the Token Endpoint. An OP is required to support the Token Request parameter. Redirect URI binding is optional.

The same mechanisms serve every later algorithm change. Once an OP and its Clients implement this specification, the next change needs no new parameters and no registration changes. The OP adds a key to its Key Set and lists the algorithm first in its Sorted Algorithm List. Each OSKAN Client moves to the algorithm when it implements it and refreshes OP metadata. GREASE entries ((#grease)) keep Verifiers from failing on keys they do not recognize, so the Key Set does not become as fragile as the Legacy Key Set is now. If an algorithm is found to be weak, the OP removes it from the Sorted Algorithm List and its keys from the Key Set, and Clients move to another algorithm they already implement ((#rationale-mti)). An OSKAN Client with stale metadata that still requests it receives an error, retrieves the metadata again, and retries with another algorithm ((#unsupported-algorithm)).

## Scope {#scope}

This specification covers signatures on ID Tokens that an OP returns in response to a request. Out of scope:

- Encryption, including negotiation of JWE `alg` and `enc` values.
- Keys published by Clients.
- Mandatory-to-implement algorithms for other protocols.

## Requirements Notation and Conventions {#rnc}

The key words "MUST", "MUST NOT", "REQUIRED", "SHALL", "SHALL NOT", "SHOULD", "SHOULD NOT", "RECOMMENDED", "NOT RECOMMENDED", "MAY", and "OPTIONAL" in this document are to be interpreted as described in BCP 14 [@!RFC2119] [@!RFC8174] when, and only when, they appear in all capitals, as shown here.

## Terminology {#terminology}

This specification uses the terms defined in OpenID Connect Core 1.0 [@!OpenID.Core], OpenID Connect Discovery 1.0 [@!OpenID.Discovery], JSON Web Signature [@!RFC7515], and JSON Web Key [@!RFC7517], and defines the following.

- **Key Set:** the JWK Set document located by `keys_uri` ((#key-set)).
- **Signer:** a party that publishes a Key Set and signs with its keys.
- **Verifier:** a party that retrieves a Key Set and verifies signatures with its keys.
- **Legacy Key Set:** the JWK Set document located by `jwks_uri`.
- **OSKAN OP:** an OP that conforms to this specification. Its metadata contains `keys_uri`. It is a Signer.
- **Legacy OP:** an OP that does not implement this specification. Its metadata does not contain `keys_uri`.
- **OSKAN Client:** a Client instance that conforms to this specification. It is a Verifier.
- **Legacy Client:** a Client instance that does not implement this specification.
- **Sorted Algorithm List:** the value of `id_token_signing_alg_values_sorted` in OP metadata ((#signing-algorithm-preference)).

Signer, Verifier, and Key Set are generic terms, used in (#key-set) and (#use-by-other-protocols). The other terms are specific to OpenID Connect. One `client_id` can have both OSKAN Client and Legacy Client instances at the same time.

# Overview {#overview}

`keys_uri` in OP metadata is the single signal that an OP implements this specification. It locates the Key Set, and tells Clients that the metadata contains a Sorted Algorithm List and that the OP honors `id_token_signing_alg`.

The OP and its Clients act independently. The OP adds an algorithm when it is ready. Each Client instance moves to it when that instance implements it. Neither waits for the other, and no registration changes.

## What the OP Does {#overview-op}

To deploy a new algorithm, an OSKAN OP:

1. Publishes a Key Set at `keys_uri` containing a key for each algorithm it signs with, and GREASE entries.
2. Lists the new algorithm first in its Sorted Algorithm List.
3. Signs each ID Token with the algorithm the request selects ((#signing-algorithm-selection)). When nothing selects an algorithm, it signs as it does today, with a key in the Legacy Key Set.
4. Once all its Clients are OSKAN Clients, signs with the first algorithm in its Sorted Algorithm List when nothing selects another ((#order-of-precedence)).

The OP does not change the Legacy Key Set, `id_token_signing_alg_values_supported`, or any Client registration. It can compare retrievals of `jwks_uri` and `keys_uri` to see how much of its traffic has moved. To retire an algorithm for OSKAN Clients, it removes the algorithm from the Sorted Algorithm List and its keys from the Key Set.

RS256 is used only with the Legacy Key Set. An OP that needs to stop using the Key Set removes `keys_uri` from its metadata, and OSKAN Clients return to the Legacy Key Set ((#client-validation)).

The next algorithm change repeats steps 1 and 2, with no new parameters.

## What a Client Does {#overview-client}

An OSKAN Client using the Authorization Code Flow:

1. Retrieves OP metadata and finds `keys_uri`.
2. Selects the first algorithm in the Sorted Algorithm List that it supports.
3. Sends that value as `id_token_signing_alg` in the Token Request.
4. Receives an ID Token that the OP signed with a Key Set key for that algorithm.
5. Retrieves the Key Set, selects the key by `kid`, confirms the key's `alg` matches the ID Token's `alg`, and verifies the signature.

When the OP lists a new algorithm first, every OSKAN Client instance that implements it selects it at its next metadata refresh. No registration changes and the OP takes no action for that Client. An instance that does not implement it keeps selecting the first listed algorithm it does implement, and moves when it is upgraded.

An OSKAN Client using the Implicit Flow or the Hybrid Flow uses a redirect URI bound to the algorithm it wants ((#redirect-uri-binding)). The OP signs the ID Token returned from the Authorization Endpoint with that algorithm. If the redirect URI has no bound algorithm, (#order-of-precedence) determines the algorithm.

A Legacy Client is unaffected. It ignores `keys_uri`, sends no parameter, and verifies its ID Token, signed as today, with a key from the Legacy Key Set. An OSKAN Client behaves as a Legacy Client toward a Legacy OP.

Example metadata for an OSKAN OP that prefers ML-DSA-65 and still serves Legacy Clients with RS256:

```json
{
  "issuer": "https://op.example",
  "jwks_uri": "https://op.example/jwks.json",
  "keys_uri": "https://op.example/keys.json",
  "id_token_signing_alg_values_supported": ["RS256"],
  "id_token_signing_alg_values_sorted": [
    "ML-DSA-65",
    "ML-DSA-87"
  ]
}
```

# Key Set {#key-set}

A Key Set is a JWK Set document that a Signer publishes for Verifiers that follow (#verifier-processing-rules). (#key-set-document) through (#retrieval-and-rotation) do not depend on OpenID Connect, so other specifications can cite them ((#use-by-other-protocols)).

## The keys_uri Metadata Parameter {#keys-uri}

This specification defines the following OP metadata parameter.

- **keys_uri:** OPTIONAL. URL of the OP's Key Set. It MUST use the `https` scheme. An OP that publishes it MUST conform to this specification and MUST publish `id_token_signing_alg_values_sorted` ((#signing-algorithm-preference)).

**Editor's Note:** The name `keys_uri` is a placeholder, open to bikeshedding. It only needs to be a name Legacy Clients do not recognize. (#decisions) lists alternatives.

(#client-validation) states which ID Tokens an OSKAN Client verifies with the Key Set.

## Key Set Document {#key-set-document}

A Key Set is a JWK Set as defined in Section 5 of [@!RFC7517]. The Signer MUST serve it with the media type `application/jwk-set+json`.

Each signing key in the Key Set:

- MUST include a `kid` that is unique within the Key Set.
- MUST include an `alg` naming the one algorithm the key is used with. The value SHOULD be a fully-specified algorithm identifier [@!RFC9864].
- MUST include `use` with the value `sig`.
- MUST NOT include `key_ops`.
- MUST NOT include `x5c`, `x5t`, `x5t#S256`, or `x5u`.
- MUST NOT include private or symmetric key material.

The Key Set MUST contain every key the Signer signs with for Verifiers of the Key Set.

A JWS signed with a Key Set key MUST include the `kid` header parameter.

Example Key Set with two ML-DSA keys [@!RFC9964] and a GREASE entry ((#grease)). Key values are truncated.

```json
{
  "keys": [
    {
      "kty": "AKP",
      "kid": "2026-12-mldsa87",
      "alg": "ML-DSA-87",
      "use": "sig",
      "pub": "Vt8pZc1xR5o..."
    },
    {
      "kty": "urn:openid:params:grease:4c7e",
      "kid": "grease-91b2",
      "alg": "urn:openid:params:grease:a05d",
      "x": "q83vEjRWeJA..."
    },
    {
      "kty": "AKP",
      "kid": "2026-12-mldsa65",
      "alg": "ML-DSA-65",
      "use": "sig",
      "pub": "kN3mQ0y2Jw8..."
    }
  ]
}
```

## Relationship to jwks_uri {#relationship-to-jwks-uri}

An OP that serves Legacy Clients continues to publish `jwks_uri`. It SHOULD NOT add to the Legacy Key Set a key whose `kty`, `crv`, or `alg` differs from those it published there before adopting this specification.

For an OSKAN OP, `id_token_signing_alg_values_supported` describes the ID Tokens it signs with Legacy Key Set keys. The OP SHOULD NOT add to it an algorithm that it uses only with Key Set keys.

An OP MUST NOT sign an ID Token with a key that is only in the Key Set except where (#order-of-precedence) selects the Key Set.

## Verifier Processing Rules {#verifier-processing-rules}

A Verifier MUST apply these rules to a Key Set:

1. Ignore any key that has an unrecognized `kty`, `crv`, or `alg`, that has a `use` other than `sig`, that has `key_ops`, or that lacks a member required by this specification or its key type. Do not reject the Key Set because of such a key.
2. Ignore unrecognized members of a key.
3. Construct the public key only from the members its key type defines. Do not use `x5c`, `x5t`, `x5t#S256`, or `x5u`.
4. To verify a JWS, select the key whose `kid` equals the JWS `kid` header parameter. If the JWS has no `kid`, or no key matches, verification fails.
5. Confirm that the selected key's `alg` equals the JWS `alg` header parameter. If not, verification fails.
6. Treat the Key Set as invalid if two recognized keys have the same `kid`.

## GREASE {#grease}

GREASE entries exercise the rules in (#verifier-processing-rules), so that Verifiers that fail on unknown keys are found before a new algorithm is deployed. The approach follows [@?RFC8701].

A GREASE entry is a member of the `keys` array that (#verifier-processing-rules) requires every Verifier to ignore. A Signer SHOULD include at least one and, across its entries, SHOULD cover each of these cases:

- An unregistered `kty`.
- A registered `kty` with an unregistered `alg`.
- A registered `kty` with an unregistered `crv`.
- A registered `kty` with a `use` value other than `sig`.
- A registered `kty` with no `alg`.
- A registered `kty` with `key_ops` and no `use`.

A GREASE entry is not a signing key. Of the requirements on signing keys in (#key-set-document), only the unique `kid` applies to it.

The unregistered `kty`, `alg`, and `crv` values and the `use` value other than `sig` in these cases MUST be Collision-Resistant Names, as Section 4.1 of [@!RFC7517] and Section 4.1.1 of [@!RFC7515] permit. This specification reserves the URN prefix `urn:openid:params:grease:` for them. The Signer chooses the rest of the URN, which SHOULD vary between Signers and over time.

A GREASE entry MUST have a `kid` that is unique within the Key Set, and MUST NOT contain key material in use anywhere. If its members form a public key that a Verifier could use, such as an RSA key with no `alg`, the key MUST come from a key pair generated for the entry, and the Signer MUST destroy the private key. Other members are random values. A Signer SHOULD vary the position of GREASE entries in the `keys` array and MUST NOT issue a JWS that references one.

Verifiers have no GREASE-specific rule. They follow (#verifier-processing-rules).

## Retrieval and Rotation {#retrieval-and-rotation}

A Verifier SHOULD honor the HTTP caching headers on the Key Set response. When a JWS names a `kid` that is not in the Verifier's cached copy, the Verifier SHOULD retrieve the Key Set again before failing, and SHOULD limit how often it does so.

A Signer that retires a key SHOULD keep it in the Key Set until every JWS signed with it has expired. If the key or its algorithm is compromised, the Signer MUST remove it immediately. A Signer changes its GREASE entries only when it publishes a new version of the Key Set.

# Signing Algorithm Preference {#signing-algorithm-preference}

This specification defines the following OP metadata parameter.

- **id_token_signing_alg_values_sorted:** REQUIRED when the metadata contains `keys_uri`. JSON array of the JWS `alg` values the OP can sign ID Tokens with using Key Set keys, in descending order of the OP's preference.

An OSKAN OP:

- MUST have at least one Key Set key for each listed algorithm other than a GREASE value.
- MUST NOT list RS256 or `none`.
- MAY list GREASE values ((#grease)).

An OSKAN Client:

- Selects the first algorithm in the Sorted Algorithm List that it supports. A Client supports an algorithm when it implements it and its security policy permits it.
- MUST skip RS256, `none`, and any value it does not recognize.
- Behaves as a Legacy Client toward the OP if it supports none of the listed algorithms.

A party that stores, forwards, or transforms OP metadata containing `keys_uri` MUST preserve the order of the Sorted Algorithm List.

# Algorithm Requirements {#algorithm-requirements}

An OSKAN Client MUST implement signature verification for each of the following algorithms, and accept ID Tokens signed with it, unless the security policy the Client operates under prohibits that algorithm:

- `ML-DSA-44`, `ML-DSA-65`, and `ML-DSA-87` [@!RFC9964].

A security policy can be the Client's own, or come from a regulation or a profile. It prohibits an algorithm for a security reason. That the Client's software does not implement an algorithm is not such a policy.

An OSKAN OP MUST list at least one of these algorithms in its Sorted Algorithm List, unless the security policy it operates under prohibits all of them. An OP and a Client MAY support other algorithms.

RS256 is not used with the Key Set. An OSKAN OP MUST NOT publish in the Key Set a key it signs RS256 with, under any `alg` value. An OSKAN Client MUST NOT accept an RS256 ID Token that it verifies with the Key Set.

(#rationale-mti) and (#rationale-no-rs256) give the reasons.

**Editor's Note:** FN-DSA and SLH-DSA will be added to this list once their algorithm identifiers are registered for JOSE. The registrations are in progress in draft-ietf-cose-falcon, which depends on the publication of FIPS 206, and in draft-ietf-cose-sphincs-plus. Adding either one also needs an entry in (#token-hash-claims).

## Token Hash Claims {#token-hash-claims}

OpenID Connect Core 1.0 [@!OpenID.Core] computes `at_hash` and `c_hash` with the hash algorithm of the ID Token's `alg`. The ML-DSA identifiers do not name one.

When an ID Token is signed with `ML-DSA-44`, `ML-DSA-65`, or `ML-DSA-87`, an OSKAN OP that includes `at_hash` or `c_hash`, and an OSKAN Client that validates either Claim, MUST use SHAKE256 [@!FIPS202] with 64 bytes of output as the hash algorithm. The Claim value is the base64url encoding, without padding, of the left-most 32 bytes of that output.

This is the computation in the OpenID Connect Token Hash Algorithm Implementer's Guide [@?OpenID.TokenHash], which has example values and covers other algorithms. It is stated here because the guide is maintained on an ongoing basis and is not intended to become a Final Specification.

# Signing Algorithm Selection {#signing-algorithm-selection}

An OSKAN OP selects the signing algorithm for each ID Token from signals in the request. With no signal, it signs as it does for a Legacy Client. The signals are a Token Request parameter, which every OSKAN OP supports, and a redirect URI binding, which is optional.

## Token Request Parameter {#token-request-parameter}

This specification defines the following Token Request parameter.

- **id_token_signing_alg:** OPTIONAL. The JWS `alg` value the Client requests for the signature on the ID Token in the Token Response.

The parameter applies to any Token Request whose response contains an ID Token, including the `authorization_code` and `refresh_token` grant types.

An OSKAN Client:

- SHOULD send the parameter in every Token Request to an OSKAN OP.
- MUST use a value from the OP's Sorted Algorithm List, selected as in (#signing-algorithm-preference).
- MUST NOT send the parameter to a Legacy OP.

An OSKAN OP:

- MUST support the parameter.
- MUST sign the ID Token with the requested algorithm, using a Key Set key, if the value is in its Sorted Algorithm List and is not a GREASE value.
- Otherwise MUST return the error in (#unsupported-algorithm), and MUST NOT sign with another algorithm.
- MUST reject a request that contains the parameter more than once with the `invalid_request` error (Section 3.2 of [@!RFC6749]).

Non-normative example of a Token Request:

```text
POST /token HTTP/1.1
Host: op.example
Content-Type: application/x-www-form-urlencoded
Authorization: Basic czZCaGRSa3F0MzpnWDFmQmF0M2JW

grant_type=authorization_code
&code=SplxlOBeZQQYbYS6WxSbIA
&redirect_uri=https%3A%2F%2Fclient.example%2Fcb
&id_token_signing_alg=ML-DSA-65
```

## Unsupported Algorithm Error {#unsupported-algorithm}

This specification defines the following error code for the Token Error Response (Section 5.2 of [@!RFC6749]).

- **unsupported_id_token_signing_alg:** The OP does not support the requested `id_token_signing_alg` value.

An OP that returns this error MUST NOT treat the authorization code or refresh token in the request as used, so that the Client can retry with it.

An OSKAN Client that receives this error:

- MUST retrieve the OP metadata again, without using a cached copy.
- MUST repeat the Token Request with the algorithm it selects from the new metadata as in (#signing-algorithm-preference), or without the parameter if it now behaves as a Legacy Client toward the OP.
- MUST NOT repeat the Token Request if it selects the same algorithm again, and MUST NOT repeat it more than once.

Non-normative example of the error response:

```text
HTTP/1.1 400 Bad Request
Content-Type: application/json
Cache-Control: no-store

{
  "error": "unsupported_id_token_signing_alg"
}
```

## Redirect URI Binding {#redirect-uri-binding}

An OSKAN OP MAY bind a signing algorithm from its Sorted Algorithm List to a registered redirect URI. The binding is configuration at the OP. How it is established is out of scope.

The binding is the only signal for an ID Token returned from the Authorization Endpoint, as in the Implicit Flow and the Hybrid Flow. When the request's `redirect_uri` has a bound algorithm, the OP MUST use it, with a Key Set key, for:

- An ID Token returned from the Authorization Endpoint.
- An ID Token returned from the Token Endpoint, unless (#token-request-parameter) selects another algorithm.

If the OP has since removed the bound algorithm from its Sorted Algorithm List, it MUST use the first algorithm in that list.

A Client deployment moves to a new algorithm by registering an additional redirect URI bound to it and using that redirect URI from upgraded instances. Other instances keep the existing redirect URI.

## Order of Precedence {#order-of-precedence}

An OSKAN OP selects the signing algorithm and key set from the first of the following that applies:

| Signal | Algorithm | Key |
|---|---|---|
| The `id_token_signing_alg` parameter, for an ID Token returned from the Token Endpoint | As (#token-request-parameter) states | Key Set |
| The request's redirect URI has a bound algorithm | As (#redirect-uri-binding) states | Key Set |
| The Client registered an `id_token_signed_response_alg` | The registered value | Legacy Key Set |
| None, and all the OP's Clients are OSKAN Clients | The first algorithm in the Sorted Algorithm List | Key Set |
| None, otherwise | The OP's default | Legacy Key Set |

The first algorithm in the Sorted Algorithm List means the first that is not a GREASE value.

The third and fifth rows are the OP's behavior without this specification, so Legacy Clients are unaffected. An OP MUST NOT use the fourth row until it has determined that it has no Legacy Clients that depend on its default. How it determines this is out of scope.

A Client that registered no `id_token_signed_response_alg` has given no signal, although OpenID Connect Dynamic Client Registration 1.0 [@!OpenID.Registration] gives that parameter a default of RS256. A Client that needs an algorithm other than the first in the Sorted Algorithm List uses one of the first three signals.

OpenID Connect Dynamic Client Registration 1.0 [@!OpenID.Registration] defines `id_token_signed_response_alg` as the algorithm required for signing the Client's ID Tokens. For an OSKAN OP, the first two signals override it.

## Client Validation {#client-validation}

An OSKAN Client determines which key set verifies an ID Token as follows:

- For an ID Token returned from the Token Endpoint when the Client sent `id_token_signing_alg`, and for any ID Token returned for a redirect URI that has a bound algorithm, the Client MUST use the Key Set.
- For any other ID Token, the Client MUST use the Key Set if it has a key whose `kid` and `alg` equal those in the ID Token's header, and otherwise MUST use the Legacy Key Set, as a Legacy Client would.

The Client MUST NOT try the other key set when verification fails.

In addition to the ID Token validation rules in OpenID Connect Core 1.0 [@!OpenID.Core], when an OSKAN Client uses the Key Set, it:

- MUST follow (#verifier-processing-rules) when it verifies the signature.
- MUST reject an ID Token whose `alg` it does not support.
- MUST reject an ID Token returned from the Token Endpoint whose `alg` is not the one it requested, if it sent `id_token_signing_alg`.

An OP can withdraw the Key Set by removing `keys_uri` from its metadata. It SHOULD then return the error in (#unsupported-algorithm) to a Token Request that contains `id_token_signing_alg`, so that Clients with stale metadata retrieve it again. When the Key Set cannot be retrieved, or still has no key with the ID Token's `kid` after the Client retrieves it again, the Client SHOULD retrieve the OP metadata again before failing, and SHOULD limit how often it does so. If the metadata no longer contains `keys_uri`, the OP is a Legacy OP, and the Client MUST discard the Key Set and verify the ID Token as a Legacy Client would.

Section 3.1.3.7 of OpenID Connect Core 1.0 [@!OpenID.Core] lets a Client that receives an ID Token directly from the Token Endpoint rely on TLS server validation in place of the signature check. This specification does not change that.

# Use by Other Protocols {#use-by-other-protocols}

A specification whose protocol roles publish signing keys can reference the Key Set in (#key-set) instead of defining `jwks_uri` again. AAuth [@?AAuth] is the first intended user.

A referencing specification:

- Defines `keys_uri` in its own metadata documents, applying (#keys-uri) to each role that is a Signer.
- Applies (#key-set-document), (#verifier-processing-rules), (#grease), and (#retrieval-and-rotation) unchanged.
- States its mandatory-to-implement algorithms and how its parties agree on the algorithm for each signature. This specification defines neither for other protocols.

A protocol with no deployed base has no Legacy Key Set. Its Signers publish `keys_uri` only, and (#relationship-to-jwks-uri) does not apply.

(#signing-algorithm-preference), (#algorithm-requirements), and (#signing-algorithm-selection) are specific to OpenID Connect ID Tokens. A referencing specification that wants ordered preference for its own algorithm list defines it in its own text and can cite (#rationale-ordered-preference) for the rationale.

## Key Set Integrity Bindings {#key-set-integrity-bindings}

A mechanism that binds a key document to an identity by signing its digest, such as OpenID Federation Well-Known Binding [@?OpenID.Federation.WKB], covers a Key Set as it covers a JWK Set at `jwks_uri`. The Key Set is one document so that one digest covers every key. A Signer that publishes both a Legacy Key Set and a Key Set has two documents to bind.

# Design Rationale {#design-rationale}

This section is non-normative. It records why each mechanism has its shape and which alternatives were considered.

## A New Parameter Instead of New Rules for jwks_uri {#rationale-new-parameter}

The failure is in deployed code that cannot be changed on the OP's schedule. Tightening the rules for `jwks_uri` reaches only the deployments that update their parsers, and the OP cannot tell which of its Clients have.

A new parameter is invisible to those parsers. OpenID Connect Discovery 1.0 [@!OpenID.Discovery] permits additional metadata parameters, and a Legacy Client does not use `keys_uri`, so it never retrieves the Key Set. A new name also prompts implementers to use a parser that follows (#verifier-processing-rules), where reusing `jwks_uri` would invite reuse of an existing parser.

A separate metadata flag that signals negotiation does not replace `keys_uri`. With new keys in `jwks_uri`, Legacy Clients still parse them; with new keys at a new location, the presence of that location is already the signal. GREASE entries ((#grease)) also need a document that Legacy Clients do not retrieve, because some deployed parsers reject the whole JWK Set when one key in it is unrecognized, and would then fail to verify every ID Token.

## One Key Set Instead of One per Algorithm {#rationale-one-key-set}

An alternative is a key document per algorithm, located through a map from algorithm to URI. It has real advantages. A Verifier retrieves only keys it understands, so no parsing rule is needed. A key published for one algorithm cannot verify another. Each document is smaller.

This specification uses one document for three reasons:

- **Integrity bindings.** A mechanism that signs a digest of the key document covers one document with one digest. Per-algorithm documents each need a digest and a rotation overlap, and adding an algorithm changes the structure of the signed statement.
- **Operations.** One document has one rotation schedule and one cache lifetime.
- **Legacy compatibility.** Clients that assume one algorithm per key document are Legacy Clients. They keep reading `jwks_uri`, which (#relationship-to-jwks-uri) keeps uniform.

What the per-algorithm design provides by construction is stated here as rules. (#verifier-processing-rules) rule 1 requires Verifiers to skip unknown keys, rules 4 and 5 bind each key to one algorithm, and (#grease) keeps rule 1 exercised.

## Key Members {#rationale-key-members}

Each member rule in (#key-set-document) removes a choice that deployed JWK Set parsers make differently.

- **`use`, not `key_ops`.** Section 4.3 of [@!RFC7517] permits either and says they SHOULD NOT be used together. Deployed parsers most often check `use`, and many check only `use`. They disagree about a key that has both: some ignore `key_ops`, some reject the whole key set when the two disagree, and some reject the whole key set whenever both are present. Requiring `use` with the value `sig`, and forbidding `key_ops`, gives every Verifier one member to check, the one most parsers already check.
- **`alg` on every key.** Without it, a Verifier infers the algorithm from `kty`, and has no way to skip an unknown key by its algorithm. A required `alg` lets rule 5 of (#verifier-processing-rules) bind each key to one algorithm.
- **A unique `kid`, and `kid` in every JWS.** With duplicate `kid` values, deployed parsers reject the token, take the first match, take the last, or try each. With no `kid` in the JWS, some cannot verify at all and some try every key. The rules leave one behavior.
- **No certificate members.** Parsers that select a key from a JWK Set do not validate an `x5c` chain. Some reject the whole set when `x5c` does not parse or does not match the key, and some build the key from `x5c` in preference to the key type members. A Key Set is authenticated as a document ((#key-set-integrity)), so certificate members add size and failure modes and no check.

## Signaling at the Token Endpoint {#rationale-token-endpoint}

The unit that upgrades is a Client instance. Registration describes a `client_id`, which covers many instances, and most Clients are registered by hand at each OP. A request parameter moves the decision to the instance, and an upgraded library sends it with no registration change at any OP.

The parameter is on the Token Request and not the Authentication Request because the Token Request is sent over the back channel by the instance that will verify the ID Token, and confidential Clients authenticate it. A parameter on the Authentication Request crosses the front channel, where it can be removed or altered, and the Client would have to bind the requested algorithm to its session to detect that.

A single value is enough, because the Client has the OP's Sorted Algorithm List from metadata and makes the selection itself.

## Ordered Preference {#rationale-ordered-preference}

Without an order, a Client that implements several of the OP's algorithms needs its own ranking, and the specification would have to define "strongest" across algorithm families. With an ordered list, the party that publishes the list states its preference, and the party that chooses takes the first entry it supports.

Ordering also gives the OP a migration control. Moving an algorithm to the front of the Sorted Algorithm List moves every capable Client to it at the next metadata refresh.

Ordered preference in an advertised list is established practice:

| Protocol | Element | Reference |
|---|---|---|
| TLS 1.3 | `signature_algorithms`, `cipher_suites`, `supported_groups`, each in descending order of preference | [@?RFC8446], Sections 4.2.3, 4.1.2, 4.2.7 |
| ALPN | Protocol name list in descending order of preference | [@?RFC7301], Section 3.1 |
| SSH | Algorithm name-lists; the first entry on the client's list that the server supports is chosen | [@?RFC4253], Section 7.1 |
| WebAuthn | `pubKeyCredParams`, ordered from most to least preferred | [@?WebAuthn] |
| HTTP | `Accept` with quality values | [@?RFC9110], Sections 12.5.1, 12.4.2 |
| IKEv2 | Proposals in preference order | [@?RFC7296], Section 3.3 |
| OpenID Connect | `acr_values`, in order of preference | [@!OpenID.Core], Section 3.1.2.1 |

The `..._alg_values_supported` parameters in OpenID Connect Discovery 1.0 [@!OpenID.Discovery] and [@!RFC8414] are the counter-example. They define no order, and deployed OPs list values arbitrarily.

## A New Algorithm List {#rationale-sorted-list}

The alternative is to give the existing `id_token_signing_alg_values_supported` an order when `keys_uri` is present. The reason for a new list is the reason for `keys_uri`: deployed Clients read the existing one. Some take the algorithms they accept from it, so adding a new algorithm or a GREASE value to it changes what they do.

The existing list also cannot describe the Key Set. OpenID Connect Discovery 1.0 [@!OpenID.Discovery] requires it to include RS256, which is not used with the Key Set ((#rationale-no-rs256)).

The two lists do not conflict, because each describes one key set. `id_token_signing_alg_values_supported` describes signing with the Legacy Key Set, and `id_token_signing_alg_values_sorted` describes signing with the Key Set.

The order of keys in the Key Set could carry the preference instead, as Section 5 of [@!RFC7517] allows. A retired key stays in the Key Set until the JWSs signed with it expire, so its presence does not say the OP still signs with it. Parsers that index keys by `kid` also lose the order.

## Redirect URI Binding {#rationale-redirect-uri-binding}

The Token Request parameter cannot affect an ID Token returned from the Authorization Endpoint, which is issued before any Token Request. The redirect URI is in the Authentication Request, is matched exactly by the OP, and is already registered configuration. Binding an algorithm to it adds no protocol element.

Binding also suits OPs that want algorithm selection to be registered configuration and not a request parameter. Its cost is operational: someone must add a redirect URI and bind its algorithm at each OP, the per-deployment work the Token Request parameter avoids. Both are specified so that each case has a mechanism.

## The Parameter Overrides the Binding {#rationale-parameter-overrides}

A signing algorithm floor enforced by the OP protects no one. If an algorithm is broken, an attacker forges a token and never asks the OP to sign. Protection comes from the Client declining to verify the weak algorithm.

The Token Request is also the more accurate signal, because it comes from the instance that will verify the ID Token. If the binding took precedence, an upgraded instance still using an older redirect URI would be held to the older algorithm until its registration changed.

## An Error Instead of Another Algorithm {#rationale-unsupported-algorithm}

A Client selects from the OP's own list, so a request for an algorithm the OP does not support means that the Client's metadata is stale or the Client has a defect. The error corrects the first and exposes the second. Signing with another algorithm would hide both.

The error also lets the Client require the `alg` it asked for ((#client-validation)). If the OP could substitute an algorithm, the Client would have to accept any algorithm it supports.

The cost for a Client with stale metadata is one metadata retrieval and one repeated Token Request. The authorization code stays valid, so the user does not authenticate again.

## The Default Algorithm {#rationale-default}

An ID Token returned from the Authorization Endpoint for a redirect URI with no bound algorithm has no signal from the Client instance. While the OP has Legacy Clients, its default has to be one they can verify. When it has none, its default can be the first algorithm it lists, with no redirect URI to add and no registration to change.

An OSKAN Client cannot tell when its OP makes that change. For an ID Token it gave no signal for, it therefore looks for the key in the Key Set first. This adds no exposure: the Client already accepts Legacy Key Set algorithms for such an ID Token.

## GREASE {#rationale-grease}

A rule to ignore unknown values holds in deployed code only if implementations regularly meet unknown values. Otherwise it goes untested until the next algorithm arrives, which is where `jwks_uri` is now. TLS adopted GREASE [@?RFC8701] for the same reason.

The GREASE cases in (#grease) cover the members over which deployed parsers have rejected whole key sets: an unrecognized `kty`, `crv`, `alg`, or `use`, and a missing `alg`. The `key_ops` case exercises a rule this specification adds.

GREASE finds a parser that rejects the Key Set. It does not find a Verifier that accepts a key it should ignore, because no JWS references a GREASE entry. A conformance test can, by signing a JWS with such a key.

GREASE values are Collision-Resistant Names, so they need no registration and cannot collide with a future registered value. They vary so that an implementation cannot pass by recognizing one fixed string.

## Several Required Algorithms {#rationale-mti}

An algorithm can be retired quickly only if its replacement is already deployed. Clients are the slowest part to change, because other parties operate them. When every Client already verifies several algorithms, retiring one is an OP change: the OP removes it from the Sorted Algorithm List and its keys from the Key Set, and each Client moves when it refreshes the metadata, at the latest when its next request returns an error ((#unsupported-algorithm)). When Clients implement only the algorithm in use, retiring it waits for every Client to be upgraded.

The need is not hypothetical. Rainbow was one of three finalist signature schemes in the NIST post-quantum standardization process when an attack recovered a secret key, for its lowest security parameters, in a weekend on a laptop [@?Rainbow].

This is why the algorithms in (#algorithm-requirements) are a MUST. An OP cannot move to an algorithm that only some Clients implement. The exception is a security policy that prohibits an algorithm, because such policies differ in which algorithms they prohibit and when.

The required algorithms also need to fail independently:

- The three ML-DSA parameter sets are one algorithm. Requiring all three lets the OP choose any of them, at little extra cost to a Client, but a flaw in ML-DSA affects them all.
- FN-DSA is a different algorithm, but is also based on lattices, so an advance against lattices could affect both.
- SLH-DSA is based on hash functions. Its signatures are larger, a cost that is paid only if an OP uses it.

Until FN-DSA or SLH-DSA is added, the alternative to ML-DSA is to withdraw the Key Set, which returns Clients to RS256 ((#client-validation)).

[@?RFC7696] recommends keeping mandatory-to-implement algorithm requirements where they can be updated without revising the protocol. They are in one section, (#algorithm-requirements), so that a revision can change the list without changing the mechanisms.

## No RS256 in the Key Set {#rationale-no-rs256}

An OSKAN Client would not use RS256 if the Key Set had it. Every OSKAN Client implements ML-DSA, and an OP that publishes a Key Set prefers ML-DSA to RS256, so the Client selects ML-DSA first. The cases that need RS256 are already served by the Legacy Key Set:

- A Client that implements only RS256, or whose deployment cannot carry a larger ID Token, sends no parameter and is a Legacy Client.
- An OP with no post-quantum key has no need to publish a Key Set.
- If no algorithm in the Key Set can be trusted, the OP removes `keys_uri` from its metadata, and Clients return to the Legacy Key Set.

Leaving RS256 out has a security benefit. An attacker who recovers an OP's RS256 key cannot use it to forge an ID Token that a Client verifies with the Key Set. It also leaves the RS256 requirements in OpenID Connect Core 1.0 [@!OpenID.Core] and Discovery 1.0 [@!OpenID.Discovery] unchanged, because they describe the Legacy Key Set.

## Signing Only {#rationale-signing-only}

ML-DSA signature algorithm identifiers are final in [@!RFC9964]. Post-quantum key establishment for JWE is still being specified. These mechanisms do not prevent a later extension to encryption, where the direction reverses: the OP encrypts to a key the Client publishes or supplies.

## Related Work {#related-work}

draft-demedeiros-oidc-crypto-agility [@?I-D.demedeiros-oidc-crypto-agility] addresses the same problem and shares two goals with this specification: per-request selection of the signing algorithm, and no disruption to deployed Clients. It defines an ordered list of supported algorithms, a `jwt_signing_algorithm` parameter on the Authentication Request, and the same parameter as a query on `jwks_uri` to filter the returned keys. A later proposal from its author replaces the list with a map from algorithm to key document URI. (#rationale-one-key-set) and (#rationale-token-endpoint) explain where this specification chose differently.

Discussion of that draft on the [OAuth WG mailing list](http://www.mail-archive.com/oauth@ietf.org/msg27206.html) raised the position that OpenID Connect already has algorithm agility and that the defect is in Client software. This specification is consistent with that position. It leaves existing mechanisms working, makes the ignore rule a requirement for Verifiers, and adds GREASE so the requirement stays true.

The AB/Connect WG tracks post-quantum transition issues in openid/connect issue 2153 [@?Connect.2153], including the concern that per-request algorithm selection enables downgrade. (#downgrade) addresses it.

# Security Considerations {#security-considerations}

## Downgrade {#downgrade}

The algorithm an OP signs with is not a security control for the Client. An attacker who can forge signatures for a weak algorithm does not need the OP to sign with it. The controls are the keys the Client verifies with and its policy on which `alg` values it accepts ((#client-validation)).

A Client that still accepts a weak algorithm is exposed to forgery under it whether or not this specification is in use. A Client has migrated only when it stops accepting the old algorithm. For an ID Token that it verifies with the Key Set, a Client does not accept RS256. For any later algorithm, the OP completes the change by removing the algorithm from its Sorted Algorithm List and its keys from the Key Set. A Client then rejects ID Tokens under that algorithm once it refreshes the Key Set.

An ID Token for which the Client gave no signal, such as one returned from the Authorization Endpoint for a redirect URI with no bound algorithm, is as exposed as it is without this specification, because the Client accepts the Legacy Key Set for it. That remains true after the OP's default moves to the Key Set. It ends when the Client stops accepting the Legacy Key Set.

Removing or altering `id_token_signing_alg` requires access to the Token Request, which is protected by TLS and, for confidential Clients, Client authentication. Removal yields an ID Token signed with the algorithm the OP uses without the parameter. The Client rejects it unless that is the algorithm it requested.

An attacker who can alter an Authentication Request can substitute a redirect URI bound to an older algorithm, or one with no bound algorithm. The response then goes to that redirect URI, which belongs to the same Client, signed with the older algorithm. A Client endpoint SHOULD reject an ID Token whose `alg` is not the one bound to the redirect URI it arrived on. A deployment removes the exposure by removing the older redirect URI.

## Algorithm Confusion {#algorithm-confusion}

A Verifier that selects a key by `kid` alone and takes the algorithm from the JWS header can be led to use a key with an algorithm its owner did not intend. (#key-set-document) requires every signing key to name one algorithm, and (#verifier-processing-rules) rule 5 requires the Verifier to compare it with the JWS header. See also Section 3.1 of [@?RFC8725].

## Key Set Integrity {#key-set-integrity}

The Key Set is authenticated by TLS to the `keys_uri` host, as the Legacy Key Set is today. That authentication is as strong as the TLS certificate chain and key exchange, which are outside this specification. Deployments that need keys bound to an identity independently of TLS can use a digest binding ((#key-set-integrity-bindings)).

## Coexistence of Two Key Sets {#coexistence}

While an OP publishes both a Legacy Key Set and a Key Set, Legacy Clients trust the keys in the Legacy Key Set, and publishing a Key Set does not improve their security. The Legacy Key Set and its algorithms remain part of the OP's attack surface until the OP withdraws them.

## GREASE Entries {#grease-entries}

A Verifier that does not follow (#verifier-processing-rules) may accept a GREASE entry as a verification key. Anyone who can compute the entry's private key can then forge a JWS that names its `kid`. A random RSA modulus is not safe: some are easily factored. (#grease) therefore requires a generated key pair with the private key destroyed.

## Document Size {#document-size}

Post-quantum public keys are large. An ML-DSA-87 public key is 2,592 bytes before encoding. A Verifier SHOULD limit the size of the Key Set it will retrieve, and a Signer SHOULD keep the number of published keys small.

## Stale Metadata {#stale-metadata}

Changes to the Sorted Algorithm List take effect at a Client only when it refreshes OP metadata. A Client that does not refresh keeps requesting the algorithm it selected first, until the OP stops supporting that algorithm and returns an error ((#unsupported-algorithm)). Clients SHOULD honor the HTTP caching headers on the metadata response.

A Client that holds a cached Key Set keeps accepting a compromised algorithm until it refreshes the Key Set. An OP SHOULD choose the cache lifetime of its metadata and Key Set with that delay in mind.

# IANA Considerations {#iana-considerations}

This specification registers two metadata parameters, one request parameter, and one error code in existing IANA registries, and reserves one URN prefix.

## OAuth Authorization Server Metadata Registry {#iana-as-metadata}

- **Metadata Name:** `keys_uri`
- **Metadata Description:** URL of the OP's Key Set document
- **Change Controller:** OpenID Foundation AB/Connect Working Group
- **Specification Document:** (#keys-uri) of this specification

- **Metadata Name:** `id_token_signing_alg_values_sorted`
- **Metadata Description:** JSON array of the JWS `alg` values the OP can sign ID Tokens with using Key Set keys, in descending order of preference
- **Change Controller:** OpenID Foundation AB/Connect Working Group
- **Specification Document:** (#signing-algorithm-preference) of this specification

## OAuth Parameters Registry {#iana-oauth-parameters}

- **Name:** `id_token_signing_alg`
- **Parameter Usage Location:** token request
- **Change Controller:** OpenID Foundation AB/Connect Working Group
- **Specification Document:** (#token-request-parameter) of this specification

## OAuth Extensions Error Registry {#iana-oauth-errors}

- **Name:** `unsupported_id_token_signing_alg`
- **Usage Location:** token endpoint
- **Protocol Extension:** OpenID Signing Key and Algorithm Negotiation
- **Change Controller:** OpenID Foundation AB/Connect Working Group
- **Specification Document:** (#unsupported-algorithm) of this specification

## URN Prefix {#iana-urn-prefix}

This specification reserves the prefix `urn:openid:params:grease:` for GREASE values ((#grease)). No value under it is ever assigned a meaning.

{backmatter}

# Open Issues {#open-issues}

This appendix lists default choices the editor has not confirmed, and items to verify. It will be removed before publication.

## Decisions {#decisions}

- **\[Decision\] Metadata parameter name.** `keys_uri`. Alternatives discussed: `jwk_set_uri`, `extended_jwks_uri`, `jwks2_uri`.
- **\[Decision\] Algorithm list name.** `id_token_signing_alg_values_sorted`. Alternative discussed: `id_token_signing_alg_values_preferred`.
- **\[Decision\] Token Request parameter name.** `id_token_signing_alg`.
- **\[Decision\] Error code name.** `unsupported_id_token_signing_alg`, the form of `unsupported_grant_type` applied to the parameter name. Alternative: `unsupported_alg`.
- **\[Decision\] GREASE requirement level.** (#grease) says a Signer SHOULD include a GREASE entry. MUST would make Signer conformance testable.
- **\[Decision\] GREASE URN prefix.** `urn:openid:params:grease:` depends on the `openid` URN namespace registration. Confirm the prefix and its structure.
- **\[Decision\] use or key_ops.** (#key-set-document) requires `use` with the value `sig` and forbids `key_ops` ((#rationale-key-members)). The alternative is to require `key_ops` with the value `["verify"]` and forbid `use`.
- **\[Decision\] Certificate members.** (#key-set-document) forbids `x5c`, `x5t`, `x5t#S256`, and `x5u` in the Key Set. The alternative is to permit them and require Verifiers to ignore them.
- **\[Decision\] Fully-specified algorithms.** (#key-set-document) says a key's `alg` SHOULD be fully specified [@!RFC9864]. MUST would exclude `EdDSA` and other polymorphic identifiers from the Key Set.
- **\[Decision\] Omitting jwks_uri.** OpenID Connect Discovery 1.0 [@!OpenID.Discovery] makes `jwks_uri` REQUIRED. Decide whether an OSKAN OP with no Legacy Clients may omit it, which would update Discovery. Such an OP could not withdraw its Key Set ((#client-validation)).
- **\[Decision\] Refresh Token grant.** (#token-request-parameter) applies the parameter to any Token Request that returns an ID Token. Confirm the refresh case is wanted.
- **\[Decision\] Redirect URI check.** (#downgrade) says a Client endpoint SHOULD reject an ID Token whose `alg` is not the one bound to its redirect URI. Decide whether this belongs in (#client-validation) as a requirement.

## To Verify {#to-verify}

- Section numbers cited in (#rationale-ordered-preference) for [@?RFC8446], [@?RFC7301], [@?RFC4253], [@?RFC9110], [@?RFC7296], and OpenID Connect Core 1.0 [@!OpenID.Core].
- That Section 4.1 of [@!RFC7517] and Section 4.1.1 of [@!RFC7515] permit Collision-Resistant Names for `kty` and `alg`, and the corresponding allowance for `crv`.
- The `AKP` JWK member names in the (#key-set-document) example against [@!RFC9964].
- The current text of draft-demedeiros-oidc-crypto-agility [@?I-D.demedeiros-oidc-crypto-agility] against the summary in (#related-work).

## To Consider {#to-consider}

- Overlap with OpenID Connect Relying Party Metadata Choices 1.0, which lets a Client register several supported algorithms.
- Whether OpenID Federation metadata policy operators preserve the order of the Sorted Algorithm List, as (#signing-algorithm-preference) requires of intermediaries.
- Keys published by Clients for `private_key_jwt` and Request Objects, which have the same parser problem in the other direction.
- A conformance test plan: unknown keys in the Key Set, JWSs signed with keys a Verifier must ignore, `kid` and `alg` matching, parameter handling, the unsupported algorithm error and retry, the OP's default, and withdrawal of the Key Set.

# Acknowledgements {#acknowledgements}

TBD

# Notices {#notices}

Copyright (c) 2026 The OpenID Foundation.

The OpenID Foundation (OIDF) grants to any Contributor, developer,
implementer, or other interested party a non-exclusive, royalty free,
worldwide copyright license to reproduce, prepare derivative works from,
distribute, perform and display, this Implementers Draft, Final
Specification, or Final Specification Incorporating Errata Corrections
solely for the purposes of (i) developing specifications,
and (ii) implementing Implementers Drafts, Final Specifications,
and Final Specification Incorporating Errata Corrections based
on such documents, provided that attribution be made to the OIDF as the
source of the material, but that such attribution does not indicate an
endorsement by the OIDF.

The technology described in this specification was made available
from contributions from various sources, including members of the OpenID
Foundation and others. Although the OpenID Foundation has taken steps to
help ensure that the technology is available for distribution, it takes
no position regarding the validity or scope of any intellectual property
or other rights that might be claimed to pertain to the implementation
or use of the technology described in this specification or the extent
to which any license under such rights might or might not be available;
neither does it represent that it has made any independent effort to
identify any such rights. The OpenID Foundation and the contributors to
this specification make no (and hereby expressly disclaim any)
warranties (express, implied, or otherwise), including implied
warranties of merchantability, non-infringement, fitness for a
particular purpose, or title, related to this specification, and the
entire risk as to implementing this specification is assumed by the
implementer. The OpenID Intellectual Property Rights policy
(found at openid.net) requires
contributors to offer a patent promise not to assert certain patent
claims against other contributors and against implementers.
OpenID invites any interested party to bring to its attention any
copyrights, patents, patent applications, or other proprietary rights
that may cover technology that may be required to practice this
specification.

# Document History {#document-history}

   [[ To be removed from the final specification ]]

   -00

   * Initial draft.
   * Key Set signing keys carry `use` with the value `sig`, and no `key_ops` or certificate members. GREASE adds an unregistered `use`. Overview separates what the OP does from what a Client does. Rationale explains the Key Set member rules.
   * GREASE adds a key with no `alg` and a key with `key_ops`. GREASE entries that form a usable key come from a generated key pair whose private key is destroyed.
   * New metadata parameter `id_token_signing_alg_values_sorted`. `id_token_signing_alg_values_supported` is unchanged.
   * Clients implement all ML-DSA parameter sets. An editor's note plans FN-DSA and SLH-DSA. RS256 is used only with `jwks_uri`.
   * An OP returns `unsupported_id_token_signing_alg` for an algorithm it does not support, and the Client refreshes metadata and retries.
   * Once all its Clients are OSKAN Clients, an OP with no other signal signs with the first algorithm in its Sorted Algorithm List.
   * An ID Token the Client gave a signal for is verified only with the Key Set. An OP withdraws its Key Set by removing `keys_uri`.
   * `at_hash` and `c_hash` use SHAKE256 with 64 bytes of output for ML-DSA.
   * GREASE values use the URN prefix `urn:openid:params:grease:`, which names no specification, so other specifications that cite the Key Set can use it.
