import jwt, json
from cryptography.hazmat.primitives.asymmetric import rsa
k = rsa.generate_private_key(public_exponent=65537, key_size=2048)
pub = json.loads(jwt.algorithms.RSAAlgorithm.to_jwk(k.public_key()))
pub.update(kid="rsa-1")  # no alg
tok = jwt.encode({"sub": "u"}, k, algorithm="PS256", headers={"kid": "rsa-1"})
s = jwt.PyJWKSet.from_dict({"keys": [pub]})
pk = s["rsa-1"]
print("PyJWK algorithm_name for alg-less RSA JWK:", pk.algorithm_name)
for algs in (["PS256"], None):
    try:
        print(algs, jwt.decode(tok, pk, algorithms=algs))
    except Exception as e:
        print(algs, type(e).__name__, e)
