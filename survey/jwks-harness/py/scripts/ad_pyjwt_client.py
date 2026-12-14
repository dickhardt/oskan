import jwt
from jwt import PyJWKClient
class C(PyJWKClient):
    def __init__(self, data):
        super().__init__("https://op.example.com/jwks", cooldown_duration=0)
        self._data = data
    def fetch_data(self):
        if self.jwk_set_cache is not None:
            self.jwk_set_cache.put(self._data)
        return self._data
def verify(tok, jwks, fx):
    c = C(jwks)
    k = c.get_signing_key_from_jwt(tok)
    return jwt.decode(tok, k, algorithms=["RS256"], audience=fx["client_id"], issuer=fx["iss"])
