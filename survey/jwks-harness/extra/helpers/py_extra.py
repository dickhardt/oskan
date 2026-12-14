"""Helper APIs from handwritten-survey.md (Python) against extra/gen.mjs fixture dirs.
Usage: python -I py_extra.py full|pyjwt <fxdir>...
"verified" means the RS256 token with kid rsa-1 verified with the key the API produced."""
import sys, json, os
import jwt
from jwt.algorithms import RSAAlgorithm
full = sys.argv[1] == 'full'
if full:
    import jwcrypto.jwk as jcjwk, jwcrypto.jws as jcjws
    import jose.jwk as pjjwk, jose.jws as pjjws
    import authlib
    from authlib.jose import JsonWebKey, jwt as ajwt
    from joserfc.jwk import KeySet
    from joserfc import jws as rfcjws
def r(f):
    try:
        v = f(); return 'OK' + ('' if v is None else ' ' + str(v))
    except Exception as e:
        return 'THROW %s: %s' % (type(e).__name__, str(e)[:100])
def dec(tok, key): jwt.decode(tok, key, algorithms=['RS256'], options={'verify_aud': False}); return 'verified'
print('# PyJWT', jwt.__version__, ('authlib ' + authlib.__version__) if full else '')
for d in sys.argv[2:]:
    tok = open(os.path.join(d, 'id_token.jwt')).read().strip()
    for f in sorted(os.listdir(os.path.join(d, 'sets'))):
        s = json.load(open(os.path.join(d, 'sets', f))); keys = s['keys']
        n = os.path.basename(d.rstrip('/')) + '/' + f[:-5]
        def out(api, res): print(f'{n}\t{api}\t{res}')
        out('PyJWT RSAAlgorithm.from_jwk loop', r(lambda: dec(tok, {k['kid']: RSAAlgorithm.from_jwk(json.dumps(k)) for k in keys}['rsa-1'])))
        out('PyJWT RSAAlgorithm.from_jwk(keys[0])', r(lambda: dec(tok, RSAAlgorithm.from_jwk(json.dumps(keys[0])))))
        out('PyJWT PyJWKSet.from_dict + [rsa-1]', r(lambda: dec(tok, jwt.PyJWKSet.from_dict(s)['rsa-1'].key)))
        if full:
            out('jwcrypto JWKSet.from_json + verify', r(lambda: (lambda ks: (jcjws.JWS.from_jose_token if False else None, jcjws.JWS().deserialize(tok, ks.get_key('rsa-1')), 'verified')[2])(jcjwk.JWKSet.from_json(json.dumps(s)))))
            out('python-jose jwk.construct loop', r(lambda: (lambda m: pjjws.verify(tok, m['rsa-1'], ['RS256']) and 'verified')({k['kid']: pjjwk.construct(k) for k in keys})))
            out('authlib JsonWebKey.import_key_set + jwt.decode', r(lambda: (ajwt.decode(tok, JsonWebKey.import_key_set(s)), 'verified')[1]))
            out('joserfc KeySet.import_key_set + jws', r(lambda: (rfcjws.deserialize_compact(tok, KeySet.import_key_set(s), algorithms=['RS256']), 'verified')[1]))
