from cryptojwt.key_jar import KeyJar
from cryptojwt.jwt import JWT
def verify(tok, jwks, fx):
    kj = KeyJar()
    kj.import_jwks(jwks, fx["iss"])
    return JWT(key_jar=kj, allowed_sign_algs=["RS256"]).unpack(tok)
