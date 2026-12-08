# OpenID Signing Key and Algorithm Negotiation (OSKAN) 1.0

This repository contains the OpenID Signing Key and Algorithm Negotiation (OSKAN) 1.0 draft specification.

## Overview

An OpenID Provider (OP) needs to deploy a new ID Token signing algorithm before the old one fails, while its Clients still depend on the old one. The OP does not know how those Clients are implemented: whether a Client verifies the ID Token signature, where, with which library, or how many separately upgraded instances share one `client_id`. So it cannot tell which Clients a new key or a new algorithm will break.

Breaking working Clients is not acceptable for a login service. Today the OP waits for the last Client, and a Client that has added the new algorithm does not receive it.

OSKAN lets each Client instance say when it is ready. Nothing changes for a Client until it does. It defines:

- `keys_uri`, a metadata parameter locating a key set with mandatory processing rules, read only by upgraded Clients
- preference ordering for the list of supported signing algorithms
- `id_token_signing_alg`, a Token Request parameter that names the requested algorithm
- an optional binding of a signing algorithm to a redirect URI, for ID Tokens returned from the Authorization Endpoint

The immediate motivation is the migration to post-quantum signature algorithms such as ML-DSA. The mechanisms are independent of any particular algorithm. Once deployed, they serve each later algorithm change with no new parameters and no registration changes.

## Supporting Material

- [Client library survey](library-survey.md): what 47 OpenID Connect client libraries do with the ID Token signature in the Authorization Code Flow, as of 8 December 2026. 22 verify it by default, 22 do not, and 3 leave it to configuration.

## Status

This is an individual draft proposed for the OpenID Foundation AB/Connect Working Group.

## Builds

You can view the latest editors' draft at [https://dickhardt.github.io/oskan/main.html](https://dickhardt.github.io/oskan/main.html).

Previews for each branch of this project are automatically built and published at the URL https://dickhardt.github.io/oskan/$branchname.html.
Previews for branches associated with pending Pull Requests are accessible using this pattern.

To build locally with [mmark](https://github.com/mmarkdown/mmark) and [xml2rfc](https://pypi.org/project/xml2rfc/):

````bash
mmark openid-signing-key-and-algorithm-negotiation-1_0.md > openid-signing-key-and-algorithm-negotiation-1_0.xml
xml2rfc --html openid-signing-key-and-algorithm-negotiation-1_0.xml
````

## Contributing

Please read [CONTRIBUTING.md](CONTRIBUTING.md) to learn how to contribute to this project.

## Contact

For further information and to get involved, please visit the [OpenID Connect Working Group website](https://openid.net/wg/connect/).
