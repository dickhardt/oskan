import json
from social_core.backends.open_id_connect import OpenIdConnectAuth
class Strategy:
    def __init__(self, s): self.s = s
    def setting(self, name, default=None, backend=None):
        return self.s.get(name, default)
    def request_data(self, merge=True): return {}
    def absolute_uri(self, path=None): return path
class Resp:
    def __init__(self, t): self.text = t
class TestOIDC(OpenIdConnectAuth):
    name = "test-oidc"
    OIDC_ENDPOINT = "https://op.example.com"
    ID_TOKEN_ISSUER = "https://op.example.com"
    JWKS_URI = "https://op.example.com/jwks"
    _jwks_text = None
    def request(self, url, *a, **kw):
        assert url == self.JWKS_URI, url
        return Resp(self._jwks_text)
def verify(tok, jwks, fx):
    TestOIDC.get_jwks_keys_for_uri.invalidate()  # clear per-class cache between cases
    b = TestOIDC(strategy=Strategy({"KEY": fx["client_id"], "SECRET": "s"}))
    TestOIDC._jwks_text = json.dumps(jwks)
    return b.decode_and_validate_id_token(tok, fx["access_token"])
