import jwt
def verify(tok, jwks, fx):
    s = jwt.PyJWKSet.from_dict(jwks)
    kid = jwt.get_unverified_header(tok).get("kid")
    k = s[kid]
    return jwt.decode(tok, k, algorithms=["RS256"], audience=fx["client_id"], issuer=fx["iss"])
