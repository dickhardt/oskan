import sys, json
fix = sys.argv[1]; full = sys.argv[2] == 'full'
import jwt
from jwt.algorithms import RSAAlgorithm
def r(f):
    try:
        v = f(); return 'OK ' + ('' if v is None else str(v))
    except Exception as e:
        return 'THROW %s: %s' % (type(e).__name__, str(e)[:80])
print('PyJWT', jwt.__version__)
if full:
    import jwcrypto.jwk as jcjwk, jose.jwk as pjjwk, authlib
    from authlib.jose import JsonWebKey
    print('authlib', authlib.__version__)
for name in ['rsa_only','akp_first','akp_last','grease_kty_last','grease_crv_last']:
    s = json.load(open(f'{fix}/{name}.json')); keys = s['keys']
    print('\n##', name)
    print(' PyJWT RSAAlgorithm.from_jwk loop   :', r(lambda: {k['kid']: RSAAlgorithm.from_jwk(json.dumps(k)) for k in keys} and None))
    print(' PyJWT RSAAlgorithm.from_jwk(keys[0]):', r(lambda: RSAAlgorithm.from_jwk(json.dumps(keys[0])) and None))
    print(' PyJWT PyJWKSet.from_dict           :', r(lambda: [k.key_id for k in jwt.PyJWKSet.from_dict(s).keys]))
    if full:
        print(' jwcrypto JWKSet.from_json          :', r(lambda: [k.get('kid') for k in jcjwk.JWKSet.from_json(json.dumps(s))['keys']]))
        print(' python-jose jwk.construct loop     :', r(lambda: [pjjwk.construct(k) for k in keys] and None))
        print(' authlib JsonWebKey.import_key_set  :', r(lambda: [k.kid for k in JsonWebKey.import_key_set(s).keys]))
