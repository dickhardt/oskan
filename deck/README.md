# OSKAN slides

Talking points for the OpenID Connect Working Group, as of 17 December 2026.

- [`oskan-slides.pdf`](oskan-slides.pdf): the slides as a PDF, one slide per page.
- [`index.html`](index.html): all 14 slides on one page. Open it in a browser. Printing to PDF gives one slide per page.
- [`slides/`](slides/): one file per slide. [`deck.json`](deck.json) has the order and [`deck.css`](deck.css) the styles.
- Speaker notes are below, and in the `<aside>` of each slide file.

Numbers on the slides come from the surveys in this repository as of 11 to 13 December 2026.

# Speaker notes

## 1. OpenID Signing Key and Algorithm Negotiation

Three separate questions. One: why the rules RFC 7517 leaves optional need to be required. Slides 2 to 8. Two: why those rules go in a new document and not in jwks_uri. Slides 9 and 10. Three: algorithm negotiation. Slides 11 to 14.

## 2. An OP cannot break login

This is the frame for everything that follows. Login is tier 0. An OP will not accept breaking login for some Clients in order to move others to a new algorithm. The 28 libraries are a sample, not the population: most Client code is private. And ML-DSA is only the first case. Whatever comes next has to arrive without breaking deployed parsers. FAQ Q1 and Q4.

## 3. GREASE: what TLS learned about unknown values

GREASE is Generate Random Extensions And Sustain Extensibility. The TLS specification always said to ignore unknown values. Deployed servers did not, because nothing had sent them one. Expect this objection: Chrome also added GREASE to existing fields, cipher suites, extensions and groups, in 2016, so why not to jwks_uri. Two differences. Those lists were in regular use. And the sender of GREASE sees the failed handshake, while an OP gets no error when a Client fails to parse jwks_uri. Sources: SSL Pulse July 2016 for 3.2%; RFC 8446 Section 4.1.2; David Benjamin on the TLS list, July 2016; FAQ Q6 and Q7.

## 4. RFC 9170: the mechanisms that are not used are the ones that fail

RFC 9170’s short title is Use It or Lose It. Its argument: a rule in the specification to ignore unknown values is often not enough to keep an extension point working. Regular use is what shows that it works. The JWK Set rule to ignore unknown keys has had almost no use at the large OPs, which is the condition the RFC describes. Be ready for its counter-example in Appendix A.4: SNMP, where version handling was simple and new versions deployed without trouble. The 11 OPs are the ones Hellō federates with: Apple, Discord, Facebook, GitLab, Google, LINE, Microsoft, Twitch, WordPress.com, Yahoo, Zoho. It is not a sample of enterprise OPs.

## 5. A parser that rejects one unknown key is broken for the next algorithm

The point is not the count. Each of these parsers passes today because no large OP publishes anything but RSA or P-256. Each fails the day an OP publishes something else, and fails again at the algorithm after that. Detail if asked: an ML-DSA key alone passes in current releases of all 28. Three of the five crv failures are fixed in a dependency the current release does not yet require. 4 of the 28 were read from source, not run.

## 6. jwks_uri today and keys_uri: the key members

Each rule removes a choice that deployed parsers make differently. Most of these are existing guidance that a JWK Set is free to ignore today. jwks_uri cannot be raised the same way: requiring alg there would make Microsoft’s current keys non-compliant. The Key Set also carries no RS256 key, so RS256 stays with jwks_uri.

## 7. jwks_uri today and keys_uri: what the Verifier does

This is where GREASE goes and why it cannot go in jwks_uri. With GREASE in jwks_uri, 6 of 28 current libraries reject every ID Token in production, for Clients that never opted in, and the OP sees no error. In TLS the sender of GREASE saw the failures and could stop. The six GREASE cases: unregistered kty; unregistered alg; unregistered crv; a use other than sig; no alg; key_ops with no use. Open decision in the draft: SHOULD or MUST for the Signer.

## 8. A signing key, and the GREASE entries beside it

Left: what an OP publishes. The first entry is a real signing key with the four required members. The second is a GREASE entry of the first kind, an unregistered kty. A Verifier has no GREASE-specific rule. It ignores the entry because it does not recognize the kty. Right: the six cases the draft asks a Signer to cover, and which of the 28 libraries tested reject the whole set over each. Values under urn:openid:params:grease: are never assigned a meaning, and vary between Signers and over time so that a parser cannot pass by recognizing one string.

## 9. What happens if the rules are applied to jwks_uri

This is the second question, separate from whether the rules are needed. Even someone who accepts every rule can ask why not tighten jwks_uri. The answer: the OP does not control or see the code that reads it, and login cannot break. Keycloak 16 added an encryption key to each new realm, and PyJWT, Open Policy Agent and Vert.x users found RS256 tokens failing. Rauthy published an Ed25519 key, Cloudflare Zero Trust failed, and Rauthy added a query parameter that strips its own key.

## 10. The OP cannot see a Client fail

This answers the proposal to probabilistically publish PQ keys in jwks_uri and watch for problems. There is nothing to watch. The OP’s last step is the Token Response, or the redirect in the front-channel flows, and it succeeds. Verification happens afterwards, inside the Client. The OP has no count of completed sign-ins that would drop. What it can see is repeat authorization requests, which look like ordinary re-logins, more jwks_uri fetches, which carry no client_id, and support tickets. Keycloak and Rauthy learned of their failures from relying parties’ issue trackers. Contrast with TLS: the sender of GREASE is a party to the failed handshake and sees it. A staged rollout works for one piece of software with many installs, where a failure in the sample predicts the rest. An OP’s Clients are all different code. Concede: an OP with a key set per tenant can limit how many Clients a stage touches. It still cannot see which of them broke.

## 11. When an OP and a Client both support an algorithm, they can start using it

This is what we want: agility. A new algorithm is usable as soon as both ends implement it, and an old one can be retired by the OP. Today neither is possible without touching registrations. The next three slides: how the Client learns the OP’s preference, how it asks, and a worked example with a new algorithm. The setting is id_token_signed_response_alg, Registration 1.0 Section 2. FAQ Summary, Q12 and Q14.

## 12. The Client learns from the metadata which algorithm the OP prefers

The key point about order: it is how a Client finds out, with no out-of-band step, that the OP now wants a different algorithm. Today the Client cannot learn that from metadata. The existing list is id_token_signing_alg_values_supported. Detail if asked: the sorted list is REQUIRED with keys_uri, has no RS256 and no none, and 10 of 47 Client libraries take the algorithms they accept from the existing list, which is why it is left alone. FAQ Q12.

## 13. The Client picks the first algorithm it supports, and asks for it

Every OSKAN Client must be able to verify all three ML-DSA parameter sets, so an OP that lists ML-DSA first reaches every upgraded Client. The parameter is per request, so each Client instance asks for what it supports. A deployment can move a few instances, watch, and move them back. The OP never signs with a different algorithm than the one requested. It returns the error instead. With no parameter, the OP signs as today and the Client verifies with jwks_uri. FAQ Q9, Q12, Q14.

## 14. Adding XYZ999, then retiring ML-DSA-65

XYZ999 is a placeholder for whatever comes after ML-DSA. Row two is the agility: OP software and Client software both gain XYZ999, and they use it with no configuration at either end. The unrecognized key in the Key Set is ignored because the Verifier rules require it and GREASE has kept that tested. Row three is retirement, and it has a cost to state plainly: a Client with no listed algorithm returns to jwks_uri and RS256 while the OP still offers them, and fails once the OP withdraws those. That is why the draft requires Clients to implement several algorithms. On compromise the OP removes the algorithm immediately.
