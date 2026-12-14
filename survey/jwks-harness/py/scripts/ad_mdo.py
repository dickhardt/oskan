import django
from django.conf import settings
if not settings.configured:
    settings.configure(
        INSTALLED_APPS=["django.contrib.auth", "django.contrib.contenttypes"],
        DATABASES={}, SECRET_KEY="x",
        OIDC_OP_TOKEN_ENDPOINT="https://op.example.com/token",
        OIDC_OP_USER_ENDPOINT="https://op.example.com/userinfo",
        OIDC_OP_JWKS_ENDPOINT="https://op.example.com/jwks",
        OIDC_RP_CLIENT_ID="client-123", OIDC_RP_CLIENT_SECRET="s",
        OIDC_RP_SIGN_ALGO="RS256",
    )
    django.setup()
from unittest import mock
from mozilla_django_oidc.auth import OIDCAuthenticationBackend
class R:
    def __init__(self, j): self._j = j
    def raise_for_status(self): pass
    def json(self): return self._j
def verify(tok, jwks, fx):
    b = OIDCAuthenticationBackend()
    with mock.patch("mozilla_django_oidc.auth.requests.get", return_value=R(jwks)):
        return b.verify_token(tok, nonce=fx["nonce"])
