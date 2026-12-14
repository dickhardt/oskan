import json, sys, logging
logging.basicConfig(level=logging.WARNING, format="LOG %(name)s: %(message)s")
from cryptojwt.key_jar import KeyJar
fx = json.load(open(sys.argv[1]))
for case in ["S1-before", "S2-before", "S3-before", "S4-before", "P:alg-unknown", "X:extra-okp-unknown-crv"]:
    c = fx["cases"][case]
    kj = KeyJar()
    try:
        kj.import_jwks({"keys": c["keys"]}, fx["iss"])
        print(case, "loaded:", [(k.kty, k.kid, k.alg) for k in kj.get_issuer_keys(fx["iss"])])
    except Exception as e:
        print(case, "import error:", type(e).__name__, str(e)[:100])
