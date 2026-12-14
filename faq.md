# OSKAN FAQ

Why [OpenID Signing Key and Algorithm Negotiation (OSKAN)](https://dickhardt.github.io/oskan/main.html) puts keys for new algorithms at a new `keys_uri` instead of adding them to `jwks_uri`. The questions follow in order: each is the one a reader is likely to ask after the answer before it. Each has an anchor, so [Q2](#q2) links to question 2.

## Summary

OpenID Connect has no algorithm negotiation. The algorithm an OP signs a Client's ID Tokens with is a registration setting, `id_token_signed_response_alg`, which defaults to RS256 (Registration 1.0 Section 2). Moving a Client off RS256 is a configuration change at the OP, one `client_id` at a time. OSKAN adds negotiation: once the OP's software and the Client's software both support a new algorithm, the Client uses it, with no configuration change at either ([Q12](#q12), [Q14](#q14)).

Negotiation needs new Client code in any design. Deployed Clients that never update must keep working, and they read `jwks_uri`. So keys for new algorithms go in a document they do not read, at a new `keys_uri`, and its presence is the OP's signal that it negotiates ([Q1](#q1), [Q13](#q13)).

The document at `keys_uri` is a JWK Set that raises the bar: what RFC 7517 and later guidance leave optional or recommended is required, and GREASE entries keep parsers able to skip a key they do not know ([Q16](#q16)). `jwks_uri` cannot be raised the same way. GREASE in it would make current releases of 6 of 28 libraries reject every ID Token ([Q10](#q10)), and requiring `alg` would make Microsoft's current keys non-compliant.

No major OpenID Provider has added a post-quantum key to its `jwks_uri`. 9 of 11 OPs surveyed publish only RSA keys ([Q3](#q3)). So nobody has seen what happens to the Clients of Google or Microsoft when one does.

What current code would do can be tested. Current releases of 28 OpenID Connect libraries load or skip an ML-DSA key, with two exceptions. Current releases of some JOSE helpers do not: Google's own Java token verifier and node-jose reject the whole key set, and every ID Token with it. Sample and application code that converts every key as RSA fails every login ([Q2](#q2)). How many Clients run that code is not known, and the OP cannot see them fail ([Q4](#q4), [Q5](#q5)).

TLS met this problem several times and drew the same lesson each time: leave the field deployed code reads alone, add a new one, and exercise it with GREASE from the start ([Q7](#q7), [Q8](#q8)). OSKAN does that with `keys_uri` ([Q9](#q9)).

The data is in five documents in this repository:

- [OP survey](op-survey.md): what 11 OPs publish in their discovery documents and JWK Sets.
- [Client library survey](library-survey.md): whether 47 Client libraries verify the ID Token signature.
- [JWK Set library survey](jwks-library-survey.md): what 28 current library releases do with an ML-DSA key or a GREASE entry in the JWK Set.
- [Hand-written Clients](handwritten-survey.md): what JOSE helpers, and Client code that calls them directly, do with an added key.
- [JWK Set incidents](jwks-incidents.md): deployments that broke when a provider added a key.

<a id="q1"></a>
## Q1. Why not add the ML-DSA key to jwks_uri?

Because some current code that reads `jwks_uri` rejects the whole key set when it contains one key it does not recognize, and then fails every ID Token, including the RS256 tokens it verified the day before ([Q2](#q2)). The OP cannot tell which of its Clients run that code ([Q4](#q4)), cannot see them fail ([Q5](#q5)), and cannot reach them to fix it. The largest public OPs have millions of Clients.

Login is tier 0. An OP will not accept breaking login for some Clients in order to move others to a new algorithm, so with `jwks_uri` as the only key set, no Client moves.

<a id="q2"></a>
## Q2. Current OpenID Connect libraries load ML-DSA keys. What current code breaks?

Some JOSE helpers that Clients call directly, and application code that converts every key as RSA.

Current releases of the 28 OpenID Connect libraries tested skip or load an ML-DSA key and still verify the RS256 token, with two exceptions ([JWK Set library survey](jwks-library-survey.md#counts)):

- go-jose's `JSONWebKeySet` rejects the whole set when built with Go 1.26, which is still a supported Go release.
- openid-client 5, and so NextAuth 4, rejects every ID Token if the ML-DSA key has no `alg`.

Current releases of these helpers reject the whole set over one ML-DSA key ([Hand-written Clients](handwritten-survey.md#counts)):

- Google's Java `TokenVerifier` (`google-auth-library-oauth2-http` 1.59.0), whose default key set is Google's own `oauth2/v3/certs`.
- node-jose 2.2.0 `JWK.asKeyStore`.
- go-jose 4.1.9 built with Go 1.26.

Older majors that are still pinned do the same: lestrrat-go/jwx v1 to v3 (markbates/goth pins v1), and PyJWT before 2.5.

RSA-only converters such as jwk-to-pem and PyJWT's `RSAAlgorithm.from_jwk` throw on any non-RSA key, as designed. Code that calls one on every key before selecting one fails every login. AWS's Amazon Cognito samples and several maintained projects do this at their current commits ([examples](handwritten-survey.md#code-that-converts-every-key)).

How many Clients run this code is not known ([Q4](#q4)).

<a id="q3"></a>
## Q3. Isn't that a Client bug? RFC 7517 says to ignore unknown keys.

Yes, and the OP cannot fix it. RFC 7517 Section 5 says implementations SHOULD ignore keys they do not understand. A parser that fails on an unknown key passes every test against an OP that publishes only RSA keys. 9 of 11 OPs surveyed publish only RSA keys, including Apple, Google, Facebook and Microsoft. The only other key type they publish is EC P-256 (LINE, Yahoo) ([OP survey](op-survey.md#client-parsers-have-seen-little-variety)).

The OP does not choose its Clients' code. Some of it is Google's own verifier and AWS's own samples ([Q2](#q2)).

<a id="q4"></a>
## Q4. How many Clients run that code?

Nobody knows, including the OP. Public code shows the patterns exist in maintained projects and vendor samples, but not how common they are ([Hand-written Clients](handwritten-survey.md#limits)). Most Client code is private, and an OP sees a `client_id`, not the code behind it. An OP that adds the key is betting that the number is small.

Most Clients in the Authorization Code Flow need not verify the ID Token signature at all (Core Section 3.1.3.7), and a Client that never verifies never reads `jwks_uri`. That does not narrow it much:

- **22 of 47** OpenID Connect libraries verify anyway by default, including Spring Security, ASP.NET Core, Authlib, coreos/go-oidc, mod_auth_openidc and oauth2-proxy ([Client library survey](library-survey.md#summary)).
- Verification is required whenever the ID Token does not come straight from the Token Endpoint: in the Implicit and Hybrid Flows, for a Logout Token in Back-Channel Logout, and when a mobile app passes the ID Token to its backend.

<a id="q5"></a>
## Q5. Can't the OP add the key in stages and watch for failures?

It can limit how many Clients break, but not see which ones, or avoid breaking them.

- An OP with a key set per tenant, realm or application can add the key to one at a time. Each stage still breaks the real Clients in it.
- The failure happens inside the Client, after it fetches the key set to verify a token. The OP sees no error. Its signals are indirect: fewer sign-ins, more key set fetches from Clients that keep failing, and support tickets.
- Clients fetch the key set when their cache expires. 7 of 11 OPs set key set caching, from `no-store` to 24 hours, and the rest leave it to each library ([OP survey](op-survey.md#caching-delays-what-clients-see)). A stage has to run longer than the longest cache before it shows anything.

Providers have learned of these failures from relying parties' issue trackers. When Keycloak 16 added an encryption key to every new realm in 2021, PyJWT, Open Policy Agent and Vert.x users found their RS256 tokens failing, and the advice was to downgrade Keycloak or disable the key. When Rauthy published an Ed25519 key next to its RSA keys, Cloudflare Zero Trust failed, and Rauthy added a query parameter that strips its own key ([JWK Set incidents](jwks-incidents.md)).

<a id="q6"></a>
## Q6. Then why not add GREASE to jwks_uri first, to flush the broken Clients out?

Because GREASE breaks more current code than an ML-DSA key does, and in `jwks_uri` it breaks it in production. With all six GREASE entries in the key set, current releases of 6 of 28 libraries reject the whole set, against 0 of 28 for an ML-DSA key ([Q10](#q10)). The OP still sees nothing ([Q5](#q5)).

In TLS, the party that sent GREASE saw the failures. Chrome sent the values, measured failed handshakes, and could stop. GREASE also works best when it is present before deployed code learns that an extension point holds a fixed set of values ([Q7](#q7)).

In `keys_uri`, the same GREASE reaches only Clients whose developers chose to read the Key Set, on their first fetch, before the Client is deployed.

<a id="q7"></a>
## Q7. What did TLS learn?

That deployed code, not the specification, decides whether an extension point works, and that a field once rusted is replaced, not repaired.

| Issue | What happened | Lesson | In OSKAN |
|---|---|---|---|
| Version intolerance, 2014–2016 | Servers failed a ClientHello that offered a newer version. In July 2016, 3.2% of about 150,000 popular sites still failed when offered TLS 1.3 ([Ristić](https://blog.ivanristic.com/2016/08/tls-version-intolerance-in-ssl-pulse.html)). Browsers retried with older versions, and POODLE used that retry to downgrade connections ([Google](https://security.googleblog.com/2014/10/this-poodle-bites-exploiting-ssl-30.html)). [RFC 7507](https://www.rfc-editor.org/rfc/rfc7507.html) patched the retry. | A workaround for intolerant peers becomes an attack surface. | No fallback. A Legacy Client never sees new keys, and an OSKAN Client asks for an algorithm. |
| TLS 1.3 and middleboxes, 2017 | Chrome 56 enabled TLS 1.3. Blue Coat proxies broke connections, a school district reported almost a third of its 50,000 Chromebooks stuck at login, and Chrome turned TLS 1.3 off ([Chromium CL 2711633004](https://codereview.chromium.org/2711633004); [The Register](https://www.theregister.com/2017/02/27/blue_coat_chokes_on_chrome_encryption_update/)). Later that year TLS 1.3 still failed 3.4% more often than TLS 1.2 in Chrome ([Rescorla](https://mailarchive.ietf.org/arch/msg/tls/yt4otPd5u_6fOzW02TEe2e-W5G0/)). | Code the sender does not control decides. Testing against your own peers does not find it. | The OP cannot test against its Clients ([Q5](#q5)). |
| The TLS 1.3 fix | TLS 1.3 froze the old version field ("Experience has shown that many servers do not properly implement version negotiation", [RFC 8446 Section 4.1.2](https://www.rfc-editor.org/rfc/rfc8446.html#section-4.1.2)), negotiated the version in a new `supported_versions` extension, and made the handshake look like TLS 1.2 to middleboxes. Its failure rate then matched TLS 1.2 ([IETF 100](https://datatracker.ietf.org/meeting/100/materials/slides-100-tls-sessa-tls13/)). Proxies "delayed TLS 1.3 for over a year" ([Langley](https://www.imperialviolet.org/2018/03/10/tls13.html)). | Freeze the field deployed code reads. Negotiate in a new one. | `jwks_uri` is left as deployed Clients expect it. New keys go in `keys_uri`. |
| SNI name types, 2016 | An OpenSSL bug meant "a huge fraction of the TLS deployment will not be able to accept a different name type". Langley's conclusion: "a new extension can be defined" ([TLS WG](https://mailarchive.ietf.org/arch/msg/tls/1t79gzNItZd71DwwoaqcQQ_4Yxc)). | When an extension point has rusted, define a new one. | A new metadata parameter, not new rules for the old one. |
| HTTP/2 frame types, 2019 | When Chrome sent reserved frame types, "too many servers blow up on unknown frame types", and "our primary extension mechanism for HTTP/2 has already rusted shut" ([Bishop](https://lists.w3.org/Archives/Public/ietf-http-wg/2019OctDec/0047.html)). | An extension point nobody uses rusts. | 9 of 11 OPs publish only RSA keys ([Q3](#q3)). |
| GREASE, 2016 onward | Chrome sends reserved values that no receiver understands, so intolerant code fails now and not when a real value arrives ([RFC 8701](https://www.rfc-editor.org/rfc/rfc8701.html)). In 2017 Chrome found "No evidence of TLS 1.3 ClientHello intolerance. supported_versions and GREASE did their job" ([IETF 100](https://datatracker.ietf.org/meeting/100/materials/slides-100-tls-sessa-tls13/)). | Exercise an extension point from the first deployment ([RFC 9170](https://www.rfc-editor.org/rfc/rfc9170.html): "Only by using the extension capabilities of a protocol is the availability of that capability assured"). | Every Key Set carries GREASE entries from the start ([Q9](#q9)). |
| Post-quantum key shares, 2023–2024 | Chrome's X25519Kyber768 key share grew the ClientHello by over a kilobyte, and "TLS middleboxes failed due to improperly hardcoded restrictions on message size" ([Chromium Blog](https://blog.chromium.org/2023/08/protecting-chrome-traffic-with-hybrid.html); [tldr.fail](https://tldr.fail/)). Chrome shipped a policy to turn it off per deployment ([policy](https://chromium.googlesource.com/chromium/src/+/HEAD/components/policy/resources/templates/policy_definitions/Miscellaneous/PostQuantumKeyAgreementEnabled.yaml)). | Post-quantum sizes break limits nobody knew were there. Deployments need to opt in and out. | Each Client instance selects its algorithm ([Q12](#q12), [Q14](#q14)). |

[RFC 9846](https://www.rfc-editor.org/rfc/rfc9846.html) now obsoletes RFC 8446 and keeps its design.

<a id="q8"></a>
## Q8. OpenID Connect already has algorithm agility. Isn't that enough?

It has agility in the specification, not in deployment. TLS had the same gap. Adam Langley, 2016: "We thought that we had flexibility in the protocol but it turned out that bugs in code had rusted it in place" ([Cryptographic Agility](https://www.imperialviolet.org/2016/05/16/agility.html)).

In OpenID Connect, adding a key breaks some current code ([Q2](#q2)), a Client cannot learn which algorithm the OP prefers ([Q12](#q12)), and the OP can change the algorithm only for a whole `client_id` ([Q14](#q14)).

<a id="q9"></a>
## Q9. What does OSKAN do instead?

The OP publishes keys for new algorithms in a Key Set at a new `keys_uri`, and an ordered list of those algorithms in a new `id_token_signing_alg_values_sorted`. Only upgraded Clients read either one.

- **The OP** publishes the Key Set with its new keys and GREASE entries, and lists the new algorithm first in `id_token_signing_alg_values_sorted`. It signs with the algorithm the Client requests in the Token Request, or the one bound to the redirect URI, and otherwise signs as today. Once all its Clients are OSKAN Clients, it signs with the first listed algorithm when nothing selects another. If a Client requests an algorithm the OP does not support, the OP returns an error, and the Client refreshes the metadata and retries ([Unsupported Algorithm Error](https://dickhardt.github.io/oskan/main.html#unsupported-algorithm)). It does not change `jwks_uri`, `id_token_signing_alg_values_supported` or any registration.
- **A Legacy Client** changes nothing. It reads `jwks_uri` and receives ID Tokens signed as today.
- **An OSKAN Client** reads `keys_uri`, selects the first algorithm in the OP's list that it supports, and sends it as `id_token_signing_alg` in the Token Request. It must be able to verify all three ML-DSA parameter sets, and accept each one unless its security policy prohibits it. FN-DSA and SLH-DSA will be added when they are registered for JOSE.

RS256 is not used with `keys_uri`. A Client that needs RS256 sends no parameter and uses `jwks_uri`, as today ([No RS256 in the Key Set](https://dickhardt.github.io/oskan/main.html#rationale-no-rs256)).

The Key Set rules are requirements, not recommendations. A Verifier MUST ignore keys with an unrecognized `kty`, `crv`, `alg` or `use`, MUST select the key by `kid`, and MUST check the key's `alg` against the JWS `alg`. Every signing key has `kid`, `alg`, and `use` with the value `sig` ([Q16](#q16)).

The OP can compare fetches of `jwks_uri` and `keys_uri` to see how much of its traffic has moved. Caching makes this a signal, not a count of Clients.

<a id="q10"></a>
## Q10. Do current libraries already handle GREASE in the Key Set?

22 of 28 do. Current releases of 6 of 28 reject the whole set when it has the six GREASE entries and an ML-DSA key ([JWK Set library survey](jwks-library-survey.md#counts)). The test set also has an RS256 key, which a real Key Set does not, so that the test has a token to verify.

| Library, current release | Rejects the set over | Status |
|---|---|---|
| Spring Security 7.2.0 | unknown `crv` | Fixed in Nimbus 10.11, which Spring 7.2.0 does not yet declare |
| coreos/go-oidc v3.22.0, oauth2-proxy v7.15.6 | unknown `crv` | Fixed in go-jose 4.1.9, which their releases do not yet require |
| go-jose v4.1.9 `JSONWebKeySet` | unknown `kty` and `crv` | Open ([go-jose#276](https://github.com/go-jose/go-jose/issues/276)) |
| Authlib with joserfc 1.8.0 | unknown `crv`, unregistered `use` | `crv` open ([joserfc#117](https://github.com/authlib/joserfc/issues/117)); `use` values are validated on purpose |
| cryptojwt 1.11.0 (idpyoidc) | unregistered `use` | A `TypeError` bug |

The other three entries, an RSA key with an unknown `alg`, one with no `alg`, and one with `key_ops`, fail none of the 28. Some helpers reject the set over a key with no `alg`, including Google's Java `TokenVerifier` ([Hand-written Clients](handwritten-survey.md#counts)).

Each fails on its first fetch of an OSKAN OP's Key Set, while the developer is integrating, not in production when a real new key appears. That is what GREASE is for. The fix in each is the rule RFC 7517 Section 5 already recommends. The OpenID Foundation conformance suite has served unusable keys to relying parties it certifies since September 2026 ([openid/connect#2147](https://github.com/openid/connect/issues/2147)).

<a id="q11"></a>
## Q11. Clients that never update will break when RS256 is retired. Isn't this just postponing that?

No. OSKAN does not avoid that break. It separates two decisions that `jwks_uri` ties together:

- **Adding** a new algorithm, for Clients that are ready.
- **Retiring** the old one, which breaks Clients that are not.

Without OSKAN, the OP cannot add until it accepts the cost of retiring, because adding the key is the step that may break Clients. Every Client waits for the slowest. With OSKAN, Clients that update get the new algorithm now, and the OP retires the old one when its `jwks_uri` traffic tells it the cost.

For OSKAN Clients, RS256 is already retired. The Key Set has no RS256 key, so an attacker who recovers the OP's RS256 key cannot forge an ID Token that a Client verifies with the Key Set.

Clients that want the new algorithm change anyway: verifying ML-DSA needs new code, whatever URI the key is at. Reading `keys_uri` with the parser they already have is a small part of that change.

<a id="q12"></a>
## Q12. When the OP adds an algorithm, how do Clients start using it?

At their next metadata refresh, if they implement it. For ML-DSA, every OSKAN Client does, because OSKAN requires it. The OP lists the new algorithm first in `id_token_signing_alg_values_sorted`, and each OSKAN Client picks the first one it supports. No registration changes, and the OP takes no action per Client.

Today this is not possible, even for a library that already ignores unknown keys:

- **10 of 47** libraries take the algorithms to accept from `id_token_signing_alg_values_supported`. **0 of 47** read a preference from it. Discovery 1.0 defines no order and requires RS256 in every list ([Client library survey](library-survey.md#summary)).
- No Client can ask for an algorithm per request. OpenID Connect RP Metadata Choices lets a Client register several algorithms, but the OP still picks one for the whole `client_id` ([Q14](#q14)).

OSKAN uses a new list for the same reason it uses a new `keys_uri`: those 10 libraries would change what they accept if the existing list changed.

The same holds at the next change, for example away from ML-DSA if a weakness is found. That change is fast only if Clients already implement another algorithm, so OSKAN requires several ([Several Required Algorithms](https://dickhardt.github.io/oskan/main.html#rationale-mti)). Until a second post-quantum algorithm is registered, the OP would instead remove `keys_uri`, and Clients would return to `jwks_uri` and RS256.

<a id="q13"></a>
## Q13. Negotiation needs new Client code anyway. Why not signal it with a metadata flag and keep jwks_uri?

Because deployed Clients keep working only if `jwks_uri` does not change, and a flag does not move the new key out of it.

No Client negotiates today ([Q12](#q12)), so every design needs new Client code. A Client that updates can read one more metadata parameter as part of that change. A Client that does not update must be unaffected. The question is where the new keys go:

| Design | Clients that do not update | Problem |
|---|---|---|
| A flag in discovery, new keys in `jwks_uri` | Parse the new key | Negotiation without safety. The code in [Q2](#q2) still fails. |
| A flag in discovery, new keys at a new URI | Unaffected | The flag is redundant. The new URI being present already says the OP negotiates, and two parameters can disagree. |
| A query parameter on `jwks_uri` that filters keys by algorithm, as in draft-demedeiros-oidc-crypto-agility | Unaffected | A new document under the old name. The OP returns only the keys the Client asked for, so the Client never meets an unknown key and the rule to ignore one goes untested. The OP must serve `jwks_uri` dynamically. |
| A map from algorithm to key document URI, as in a later proposal from the same author | Unaffected | Also new documents. OSKAN uses one document for one integrity digest, one rotation schedule and one cache lifetime ([One Key Set](https://dickhardt.github.io/oskan/main.html#rationale-one-key-set)). |

Every design that leaves those Clients unaffected puts the new keys in a new document. Its URI is then the signal.

GREASE needs the new document too. The next algorithm change works only if Verifiers keep ignoring unknown keys, and they keep doing that only if they keep meeting them. With GREASE in `jwks_uri`, current releases of 6 of 28 libraries reject the whole set in production, for Clients that never opted in ([Q6](#q6)). With GREASE in `keys_uri`, the same 6 fail on the developer's first fetch ([Q10](#q10)). Without a new document there is nowhere to run GREASE, and the next algorithm meets what ML-DSA meets in `jwks_uri` now.

A Client already written to verify ML-DSA with the key in `jwks_uri` changes the URI it fetches.

<a id="q14"></a>
## Q14. Why does the Client ask for an algorithm? Can't the OP set it per Client?

Because the unit that upgrades is the Client instance, and the OP's setting is per `client_id`. `id_token_signed_response_alg` covers every deployed instance of the Client, such as web servers that are upgraded one at a time. It can change only after the last instance can verify the new algorithm.

The `id_token_signing_alg` Token Request parameter lets each instance ask for what it supports, on the back channel, with no registration change at any OP. A deployment can move a few instances, watch for failures, and move them back, as in a blue-green rollout. OSKAN also lets the OP bind an algorithm to a redirect URI, which is the only signal for ID Tokens returned from the Authorization Endpoint, but needs a registration at every OP and moves all instances on that redirect URI together.

<a id="q15"></a>
## Q15. Does the post-quantum signature size matter?

Yes, for the ID Token more than the key set. An ML-DSA-65 signature is 3,309 bytes, about 4,400 characters in a JWS ([OP survey](op-survey.md#key-sets-are-already-larger-than-one-post-quantum-key)). That alone exceeds the 4,096 bytes per cookie RFC 6265 asks browsers to support. A Client that stores the ID Token in a cookie, or passes it through a proxy with a header limit, can fail even though its library supports ML-DSA, and may fail only for users whose tokens carry more claims. TLS met the same problem with post-quantum key shares ([Q7](#q7)).

Per-instance selection lets an instance stay on `jwks_uri` and RS256, by sending no parameter, until its deployment can carry the larger token.

<a id="q16"></a>
## Q16. Is the Key Set a standard JWK Set? Why the extra rules?

It is a JWK Set as RFC 7517 defines it, with the bar raised. Most of the rules are existing guidance that a JWK Set is free to ignore today:

| Rule for a signing key | Today | In the Key Set |
|---|---|---|
| One key, one algorithm | MUST, checked when the key is used ([RFC 8725 Section 3.1](https://www.rfc-editor.org/rfc/rfc8725.html#section-3.1)) | The key's `alg` MUST equal the JWS `alg` |
| `alg` on the key | OPTIONAL ([RFC 7517 Section 4.4](https://www.rfc-editor.org/rfc/rfc7517.html#section-4.4)); REQUIRED for ML-DSA keys ([RFC 9964 Section 3](https://www.rfc-editor.org/rfc/rfc9964.html#section-3)). Microsoft publishes none. | MUST |
| `use` | Required only if the set also has encryption keys ([Discovery Section 3](https://openid.net/specs/openid-connect-discovery-1_0.html#ProviderMetadata)) | MUST be `sig` |
| `key_ops` | SHOULD NOT be used with `use` (RFC 7517 Section 4.3) | MUST NOT |
| Unique `kid` | SHOULD use distinct values (RFC 7517 Section 4.5) | MUST |
| Fully-specified `alg`, such as `Ed25519` and not `EdDSA` | `EdDSA` is deprecated ([RFC 9864](https://www.rfc-editor.org/rfc/rfc9864.html)) | SHOULD |
| Ignore keys not understood | SHOULD (RFC 7517 Section 5) | MUST, exercised by GREASE |

`use` is required because it is what libraries read, and the alternatives add failure modes ([JWK Set library survey](jwks-library-survey.md#use-is-the-member-libraries-read)).

- **19 of 26** library lines read `use`. **0 of 26** read only `key_ops`.
- A key with both is worse than either. RFC 7517 Section 4.3 says they SHOULD NOT be used together. Nimbus and joserfc reject the whole set if they disagree. cryptojwt 1.11.0 rejects the whole set if both are present, even when they agree.
- **0 of 26** validate an `x5c` chain. Two reject the whole set if `x5c` does not match the key ([survey](jwks-library-survey.md#x5c-is-never-validated)). The Key Set is authenticated as a document over TLS, so certificates add size and failure modes and no check.

<a id="q17"></a>
## Q17. Does per-request selection let an attacker downgrade the algorithm?

No. The algorithm the OP signs with is not a security control for the Client. An attacker who can forge signatures under a weak algorithm does not need the OP to sign with it. The controls are the keys the Client verifies with and the `alg` values it accepts. A Client that sends the parameter verifies with the Key Set, which has no RS256 key, so it rejects an RS256 ID Token. It also rejects any `alg` other than the one it requested. The parameter is sent on the back channel, protected by TLS and, for confidential Clients, by Client authentication ([Downgrade](https://dickhardt.github.io/oskan/main.html#downgrade)).
