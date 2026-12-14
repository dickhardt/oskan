"""Generate RSA key, ID tokens, and test JWK Sets. Writes fixtures.json."""
import base64, hashlib, json, os, sys, time, copy
from cryptography.hazmat.primitives.asymmetric import rsa, padding
from cryptography.hazmat.primitives import hashes, serialization

def b64u(b): return base64.urlsafe_b64encode(b).rstrip(b"=").decode()
def i2b(i): return i.to_bytes((i.bit_length()+7)//8, "big")

ISS = "https://op.example.com"
CID = "client-123"
NONCE = "n-0S6_WzA2Mj"
AT = "at-abcdefghijklmnop"

def mk_rsa():
    k = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    pn = k.public_key().public_numbers()
    return k, {"n": b64u(i2b(pn.n)), "e": b64u(i2b(pn.e))}

priv, pubparts = mk_rsa()
other_priv, other_parts = mk_rsa()  # a second, valid RSA key that did NOT sign

def sign(header, claims, key=priv):
    h = b64u(json.dumps(header, separators=(",", ":")).encode())
    p = b64u(json.dumps(claims, separators=(",", ":")).encode())
    si = f"{h}.{p}".encode()
    sig = key.sign(si, padding.PKCS1v15(), hashes.SHA256())
    return f"{h}.{p}.{b64u(sig)}"

now = int(time.time())
at_hash = b64u(hashlib.sha256(AT.encode()).digest()[:16])
claims = {"iss": ISS, "sub": "user-1", "aud": CID, "iat": now, "exp": now + 3600,
          "nonce": NONCE, "at_hash": at_hash}
tok_kid = sign({"alg": "RS256", "kid": "rsa-1", "typ": "JWT"}, claims)
tok_nokid = sign({"alg": "RS256", "typ": "JWT"}, claims)

RSA1 = {"kty": "RSA", "kid": "rsa-1", "alg": "RS256", "use": "sig", **pubparts}

# random-ish RSA modulus for S3: 256 random bytes, top bit and low bit set so it
# is a plausible odd 2048-bit modulus (keeps cryptography's public-number
# checks from failing for reasons unrelated to the GREASE alg)
rn = bytearray(os.urandom(256)); rn[0] |= 0x80; rn[-1] |= 0x01
S1 = {"kty": "AKP", "alg": "ML-DSA-65", "kid": "pq-1", "use": "sig", "pub": b64u(os.urandom(1952))}
S2 = {"kty": "urn:openid:params:oskan:grease:4c7e", "kid": "grease-1",
      "alg": "urn:openid:params:oskan:grease:a05d", "x": "q83vEjRWeJA"}
S3 = {"kty": "RSA", "kid": "grease-2", "alg": "urn:openid:params:oskan:grease:77f1",
      "n": b64u(bytes(rn)), "e": "AQAB"}
S4 = {"kty": "EC", "kid": "grease-3", "crv": "urn:openid:params:oskan:grease:19c3",
      "x": b64u(os.urandom(32)), "y": b64u(os.urandom(32))}

def without(d, *ks): return {k: v for k, v in d.items() if k not in ks}
def w(d, **kv): return {**d, **kv}

cases = {}
# Scenario cases: kid token
for name, extra in [("S1", S1), ("S2", S2), ("S3", S3), ("S4", S4)]:
    cases[f"{name}-before"] = {"token": "kid", "keys": [extra, RSA1]}
    cases[f"{name}-after"] = {"token": "kid", "keys": [RSA1, extra]}
    # same, token without kid
    cases[f"{name}-before-nokid"] = {"token": "nokid", "keys": [extra, RSA1]}
    cases[f"{name}-after-nokid"] = {"token": "nokid", "keys": [RSA1, extra]}

OTHER_NOKID = {"kty": "RSA", "alg": "RS256", "use": "sig", **other_parts}
OTHER_SAMEKID = {"kty": "RSA", "kid": "rsa-1", "alg": "RS256", "use": "sig", **other_parts}
OTHER_KID = {"kty": "RSA", "kid": "rsa-2", "alg": "RS256", "use": "sig", **other_parts}

P = {
 "baseline": [RSA1],
 "baseline-nokid-token": ("nokid", [RSA1]),
 "nokid-token-2rsa": ("nokid", [OTHER_KID, RSA1]),
 "nokid-token-2rsa-rev": ("nokid", [RSA1, OTHER_KID]),
 "key-without-kid": [without(RSA1, "kid")],
 "key-without-kid+other": [OTHER_KID, without(RSA1, "kid")],
 "nokid-token-key-without-kid+other": ("nokid", [OTHER_KID, without(RSA1, "kid")]),
 "dup-kid-wrong-first": [OTHER_SAMEKID, RSA1],
 "dup-kid-right-first": [RSA1, OTHER_SAMEKID],
 "alg-absent": [without(RSA1, "alg")],
 "alg-RS384": [w(RSA1, alg="RS384")],
 "alg-PS256": [w(RSA1, alg="PS256")],
 "alg-unknown": [w(RSA1, alg="urn:openid:params:oskan:grease:77f1")],
 "use-absent": [without(RSA1, "use")],
 "use-enc": [w(RSA1, use="enc")],
 "use-unknown": [w(RSA1, use="urn:openid:params:oskan:grease:3b2a")],
 "keyops-only-verify": [w(without(RSA1, "use"), key_ops=["verify"])],
 "keyops-only-sign": [w(without(RSA1, "use"), key_ops=["sign"])],
 "keyops-only-encrypt": [w(without(RSA1, "use"), key_ops=["encrypt"])],
 "keyops-only-unknown": [w(without(RSA1, "use"), key_ops=["urn:openid:params:oskan:grease:9e01"])],
 "keyops-verify+unknown": [w(without(RSA1, "use"), key_ops=["verify", "urn:openid:params:oskan:grease:9e01"])],
 "use-sig+keyops-verify": [w(RSA1, key_ops=["verify"])],
 "use-sig+keyops-encrypt": [w(RSA1, key_ops=["encrypt"])],
 "use-enc+keyops-verify": [w(RSA1, use="enc", key_ops=["verify"])],
 "unregistered-members": [w(RSA1, issuer="https://other.example", xvalue="zzz", **{"urn:x": 1})],
 "x5c-garbage": [w(RSA1, x5c=["AAAA"], x5t="AAAA")],
 "x5c-unrelated-valid-b64": [w(RSA1, x5c=[b64u(os.urandom(64)).replace("-", "+").replace("_", "/") + "=="] )],
 "crv-on-rsa": [w(RSA1, crv="P-256")],
 "use-enc-other-first-samekid": [w(OTHER_SAMEKID, use="enc"), RSA1],
 "nokid-token-single-use-enc": ("nokid", [w(RSA1, use="enc")]),
 "nokid-token-single-alg-RS384": ("nokid", [w(RSA1, alg="RS384")]),
 "nokid-token-single-keyops-sign": ("nokid", [w(without(RSA1, "use"), key_ops=["sign"])]),
 "kty-EC-kid-rsa1-first": [{"kty": "EC", "kid": "rsa-1", "crv": "P-256",
                            "x": "f83OJ3D2xF1Bg8vub9tLe1gHMzV76e8Tus9uPHvRVEU",
                            "y": "x_FEzRu9m36HLN_tue659LNpXW6pCyStikYjKIWI5a0"}, RSA1],
}
G = "urn:openid:params:oskan:grease:"
rn_even = bytearray(os.urandom(256)); rn_even[0] |= 0x80; rn_even[-1] &= 0xFE
X = {
 "extra-unknown-kty-no-kid": {"kty": G+"4c7e", "x": "q83vEjRWeJA"},
 "extra-use-unknown": {**OTHER_KID, "use": G+"3b2a"},
 "extra-keyops-unknown": {**without(OTHER_KID, "use"), "key_ops": [G+"9e01"]},
 "extra-use-sig+keyops-encrypt": {**OTHER_KID, "key_ops": ["encrypt"]},
 "extra-rsa-missing-n": {"kty": "RSA", "kid": "rsa-2", "e": "AQAB"},
 "extra-rsa-even-n": {"kty": "RSA", "kid": "rsa-2", "n": b64u(bytes(rn_even)), "e": "AQAB"},
 "extra-okp-unknown-crv": {"kty": "OKP", "kid": "okp-1", "crv": G+"19c3", "x": b64u(os.urandom(32))},
 "extra-ec-p256-off-curve": {"kty": "EC", "kid": "ec-9", "crv": "P-256", "x": b64u(os.urandom(32)), "y": b64u(os.urandom(32))},
 "extra-ec-p256-valid": {"kty": "EC", "kid": "ec-1", "crv": "P-256",
     "x": "f83OJ3D2xF1Bg8vub9tLe1gHMzV76e8Tus9uPHvRVEU", "y": "x_FEzRu9m36HLN_tue659LNpXW6pCyStikYjKIWI5a0"},
 "extra-kty-non-string": {"kty": 7, "kid": "num-1"},
}
for k, v in X.items():
    cases["X:" + k] = {"token": "kid", "keys": [v, RSA1]}
for k, v in P.items():
    if isinstance(v, tuple):
        cases["P:" + k] = {"token": v[0], "keys": v[1]}
    else:
        cases["P:" + k] = {"token": "kid", "keys": v}

out = {"iss": ISS, "client_id": CID, "nonce": NONCE, "access_token": AT,
       "tokens": {"kid": tok_kid, "nokid": tok_nokid}, "cases": cases,
       "rsa1_pem": priv.public_key().public_bytes(serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo).decode()}
json.dump(out, open(sys.argv[1], "w"), indent=1)
print(len(cases), "cases")
