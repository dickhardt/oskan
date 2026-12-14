import json
from cryptojwt.key_jar import KeyJar
from idpyoidc.message.oidc import AccessTokenResponse
def verify(tok, jwks, fx):
    kj = KeyJar()
    # import_jwks builds a KeyBundle from the dict -> same jwk_dicts_as_keys() used for a fetched jwks_uri
    kj.import_jwks(jwks, fx["iss"])
    m = AccessTokenResponse(access_token=fx["access_token"], token_type="Bearer", id_token=tok)
    m.verify(keyjar=kj, iss=fx["iss"], client_id=fx["client_id"])
    idt = m["__verified_id_token"] if "__verified_id_token" in m else m["id_token"]
    return idt.to_dict() if hasattr(idt, "to_dict") else idt
