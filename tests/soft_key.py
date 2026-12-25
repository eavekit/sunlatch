"""软件模拟的通行密钥，不带厂商证明。默认 ES256，alg 可以换成另外三种。"""
import hashlib
import json
import struct

import cbor2
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec, ed25519, padding, rsa
from webauthn.helpers import bytes_to_base64url as b64


class SoftKey:
    def __init__(self, rp="app.example.com", origin="https://app.example.com", secret=None, kid=b"key-one-key-one-", alg=-7):
        self.rp, self.origin, self.id, self.count = rp, origin, kid, 0
        self.alg = alg
        self.secret = secret or {-7: lambda: ec.generate_private_key(ec.SECP256R1()), -35: lambda: ec.generate_private_key(ec.SECP384R1()),
                                 -8: ed25519.Ed25519PrivateKey.generate, -257: lambda: rsa.generate_private_key(65537, 2048)}[alg]()

    def cose(self):
        pub = self.secret.public_key()
        if self.alg == -8:
            return {1: 1, 3: -8, -1: 6, -2: pub.public_bytes_raw()}
        n = pub.public_numbers()
        if self.alg == -257:
            return {1: 3, 3: -257, -1: n.n.to_bytes(256, "big"), -2: n.e.to_bytes(3, "big")}
        size = 32 if self.alg == -7 else 48
        return {1: 2, 3: self.alg, -1: 1 if self.alg == -7 else 2, -2: n.x.to_bytes(size, "big"), -3: n.y.to_bytes(size, "big")}

    def _sign(self, data):
        if self.alg == -8:
            return self.secret.sign(data)
        if self.alg == -257:
            return self.secret.sign(data, padding.PKCS1v15(), hashes.SHA256())
        return self.secret.sign(data, ec.ECDSA(hashes.SHA256() if self.alg == -7 else hashes.SHA384()))

    def _client(self, kind, options):
        return json.dumps({"type": kind, "challenge": options["challenge"], "origin": self.origin, "crossOrigin": False}).encode()

    def _auth(self, flags):
        return hashlib.sha256(self.rp.encode()).digest() + bytes([flags]) + struct.pack(">I", self.count)

    def _out(self, **parts):
        return {"id": b64(self.id), "rawId": b64(self.id), "type": "public-key", "response": {k: b64(v) if isinstance(v, bytes) else v for k, v in parts.items()}}

    def create(self, options, verified=True):
        cose = cbor2.dumps(self.cose())
        auth = self._auth(0x45 if verified else 0x41) + bytes(16) + struct.pack(">H", len(self.id)) + self.id + cose
        return self._out(clientDataJSON=self._client("webauthn.create", options), attestationObject=cbor2.dumps({"fmt": "none", "attStmt": {}, "authData": auth}), transports=["internal"])

    def get(self, options, verified=True):
        self.count += 1
        client, auth = self._client("webauthn.get", options), self._auth(0x05 if verified else 0x01)
        return self._out(clientDataJSON=client, authenticatorData=auth, signature=self._sign(auth + hashlib.sha256(client).digest()))
