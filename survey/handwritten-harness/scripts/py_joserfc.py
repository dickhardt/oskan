import sys, json
from joserfc.jwk import KeySet
for name in ['akp_first','akp_last','grease_kty_last','grease_crv_last']:
    s = json.load(open(f'{sys.argv[1]}/{name}.json'))
    try: print(name, 'OK', [k.kid for k in KeySet.import_key_set(s).keys])
    except Exception as e: print(name, 'THROW', type(e).__name__, str(e)[:80])
