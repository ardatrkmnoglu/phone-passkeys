#!/usr/bin/env python3
"""Writes seed corpora for the three fuzz targets into corpus/<target>/.
Seeds only give the fuzzer a realistic starting shape; it mutates from there."""
import cbor2, hashlib, json, os, struct

here = os.path.dirname(os.path.abspath(__file__))
root = os.path.join(here, '..', 'corpus')

def put(target, name, data):
    d = os.path.join(root, target); os.makedirs(d, exist_ok=True)
    with open(os.path.join(d, name), 'wb') as f: f.write(data)

# --- framing -----------------------------------------------------------------
def frame(obj):
    b = obj if isinstance(obj, bytes) else json.dumps(obj).encode()
    return struct.pack('=I', len(b)) + b
put('framing', 'ping', frame({"type": "ping"}))
put('framing', 'start', frame({"type": "start", "id": "1", "cmd": "get", "origin": "https://example.com",
                               "topOrigin": "https://example.com", "options": {"challenge": "AAAA", "rpId": "example.com"}}))
put('framing', 'mixed', frame({"type": "ping"}) + frame(b'{"type":') + frame({"type": "cancel", "id": "1"}))
put('framing', 'nested', frame(b'[' * 200 + b']' * 200))

# --- request_prepare: byte0 = flags (bit0 create, bit1 cross-origin), byte1 = origin index
create_base = {"challenge": "AAAAAAAAAAAAAAAAAAAAAA", "rp": {"id": "example.com", "name": "Ex"},
               "user": {"id": "dXNlcg", "name": "u", "displayName": "U"},
               "pubKeyCredParams": [{"type": "public-key", "alg": -7}],
               "authenticatorSelection": {"residentKey": "preferred", "userVerification": "preferred"},
               "excludeCredentials": [{"type": "public-key", "id": "AAAA", "transports": ["hybrid"]}],
               "extensions": {"credProps": True, "largeBlob": {"support": "preferred"}, "prf": {"eval": {"first": "AAAA"}},
                              "credProtect": {"credentialProtectionPolicy": "userVerificationRequired"}},
               "hints": ["hybrid"], "timeout": 60000, "attestation": "none"}
get_base = {"challenge": "AAAAAAAAAAAAAAAAAAAAAA", "rpId": "example.com", "userVerification": "required",
            "allowCredentials": [{"type": "public-key", "id": "AAAA"}],
            "extensions": {"largeBlob": {"read": True}, "prf": {"evalByCredential": {"AAAA": {"first": "AAAA"}}},
                           "appid": "https://example.com/appid.json"}, "timeout": 30000}
rp_ids = ["example.com", "login.example.com", "com", "co.uk", "example.co.uk", "github.io", "user.github.io",
          "evil.com", "EXAMPLE.COM", "example.com.", "", "localhost", "127.0.0.1", "xn--bcher-kva.example", "ample.com"]
n = 0
for origin_idx in range(8):
    for rp in rp_ids:
        c = dict(create_base); c["rp"] = {"id": rp, "name": "Ex"}
        g = dict(get_base); g["rpId"] = rp
        put('request_prepare', f'c{n}', bytes([1, origin_idx]) + json.dumps(c).encode())
        put('request_prepare', f'g{n}', bytes([0, origin_idx]) + json.dumps(g).encode())
        put('request_prepare', f'x{n}', bytes([2, origin_idx + 8]) + json.dumps(g).encode())
        n += 1
c = dict(create_base); del c["rp"]["id"]
put('request_prepare', 'c-norpid', bytes([1, 0]) + json.dumps(c).encode())

# --- ctap_response: byte0 = 0 make credential, 1 get assertion, 2 get info
rp_hash = hashlib.sha256(b"example.com").digest()
cose_key = cbor2.dumps({1: 2, 3: -7, -1: 1, -2: b'\x11' * 32, -3: b'\x22' * 32})
cred_id = b'\xab' * 16
att_cred = b'\x00' * 16 + struct.pack('>H', len(cred_id)) + cred_id + cose_key
ext = cbor2.dumps({"credProtect": 2, "hmac-secret": True})
auth_make = rp_hash + bytes([0x01 | 0x04 | 0x40 | 0x80]) + struct.pack('>I', 1) + att_cred + ext
auth_get = rp_hash + bytes([0x05 | 0x80]) + struct.pack('>I', 2) + cbor2.dumps({"hmac-secret": b'\x33' * 32})
put('ctap_response', 'make-none', b'\x00' + cbor2.dumps({1: "none", 2: auth_make, 3: {}}))
put('ctap_response', 'make-packed', b'\x00' + cbor2.dumps({1: "packed", 2: auth_make, 3: {"alg": -7, "sig": b'\x30' * 70},
                                                          5: b'\x44' * 32, 6: {"hmac-secret": b'\x55' * 32}}))
put('ctap_response', 'get', b'\x01' + cbor2.dumps({1: {"type": "public-key", "id": cred_id}, 2: auth_get, 3: b'\x30' * 70,
                                                  4: {"id": b'user', "name": "u", "displayName": "U"}, 5: 1, 7: b'\x44' * 32}))
put('ctap_response', 'get-min', b'\x01' + cbor2.dumps({2: auth_get[:37], 3: b'\x30' * 8}))
put('ctap_response', 'info', b'\x02' + cbor2.dumps({1: ["FIDO_2_0", "FIDO_2_1"], 2: ["hmac-secret", "largeBlobKey", "credProtect"],
                                                   3: b'\x00' * 16, 4: {"rk": True, "uv": True, "largeBlobs": True}, 5: 1200,
                                                   6: [1, 2], 9: ["hybrid", "internal"], 10: [{"type": "public-key", "alg": -7}]}))
print("seeds written to", os.path.normpath(root))
