from authlib.integrations.base_client.sync_openid import OpenIDMixin
class App(OpenIDMixin):
    def __init__(self, jwks, fx):
        self.client_id = fx["client_id"]
        self.server_metadata = {"issuer": fx["iss"], "jwks_uri": "https://op.example.com/jwks", "jwks": jwks}
        self._jwks = jwks
    def load_server_metadata(self):
        return self.server_metadata
    def fetch_jwk_set(self, force=False):
        # stands in for the HTTP GET of jwks_uri (same document each time)
        return self._jwks
def verify(tok, jwks, fx):
    app = App(jwks, fx)
    return dict(app.parse_id_token({"id_token": tok, "access_token": fx["access_token"]}, nonce=fx["nonce"]))
