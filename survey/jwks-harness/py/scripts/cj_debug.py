import json, sys
from cryptojwt.key_jar import KeyJar
from cryptojwt.jws.jws import factory
fx = json.load(open(sys.argv[1]))
for case in ["P:use-absent", "P:keyops-only-sign", "P:baseline"]:
    c = fx["cases"][case]
    kj = KeyJar(); kj.import_jwks({"keys": c["keys"]}, fx["iss"])
    j = factory(fx["tokens"][c["token"]]).jwt
    ks = kj.get_jwt_verify_keys(j)
    k = kj.get_issuer_keys(fx["iss"])[0]
    print(case, "use=%r key_ops=%r" % (k.use, k.key_ops), "appropriate_for(verify)=%r" % k.appropriate_for("verify"), "->", [x.kid for x in ks])
