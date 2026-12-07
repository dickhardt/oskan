# OpenID Signing Key and Algorithm Negotiation (OSKAN) 1.0

This repository contains the OpenID Signing Key and Algorithm Negotiation (OSKAN) 1.0 draft specification.

## Overview

An OpenID Provider cannot sign ID Tokens with a new algorithm until every Client that receives them can verify it. OSKAN defines how an OpenID Provider publishes signing keys for new algorithms without breaking deployed Clients, and how a Client instance obtains an ID Token signed with an algorithm it can verify. It defines:

- `keys_uri`, a metadata parameter locating a key set with mandatory processing rules, read only by upgraded Clients
- preference ordering for the list of supported signing algorithms
- `id_token_signing_alg`, a Token Request parameter that names the requested algorithm
- an optional binding of a signing algorithm to a redirect URI, for ID Tokens returned from the Authorization Endpoint

The immediate motivation is the migration to post-quantum signature algorithms such as ML-DSA. The mechanisms are independent of any particular algorithm.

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
