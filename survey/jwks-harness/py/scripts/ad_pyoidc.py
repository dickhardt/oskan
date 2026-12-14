import json
from oic.oic import Client
from oic.oic.message import AccessTokenResponse, ProviderConfigurationResponse
from oic.utils.keyio import KeyJar, KeyBundle
from oic.utils.authn.client import CLIENT_AUTHN_METHOD
def verify(tok, jwks, fx):
    c = Client(client_id=fx["client_id"], client_authn_method=CLIENT_AUTHN_METHOD)
    c.provider_info = ProviderConfigurationResponse(issuer=fx["iss"])
    kj = KeyJar()
    # KeyBundle(keys=...) runs the same do_keys() as a remote jwks_uri fetch
    kj.add_kb(fx["iss"], KeyBundle(keys=jwks["keys"]))
    c.keyjar = kj
    info = json.dumps({"access_token": fx["access_token"], "token_type": "Bearer", "id_token": tok})
    resp = c.parse_response(AccessTokenResponse, info=info, sformat="json", algs=c.sign_enc_algs("id_token"))
    return resp["id_token"].to_dict()
