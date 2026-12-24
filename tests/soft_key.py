"""软件模拟的通行密钥：ES256，不带厂商证明。"""
import hashlib
import json
import struct

import cbor2
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec
from webauthn.helpers import bytes_to_base64url as b64


class SoftKey:
    def __init__(self, rp="app.example.com", origin="https://app.example.com", secret=None, kid=b"key-one-key-one-"):
        self.rp, self.origin, self.id, self.count = rp, origin, kid, 0
        self.secret = secret or ec.generate_private_key(ec.SECP256R1())

    def _client(self, kind, options):
        return json.dumps({"type": kind, "challenge": options["challenge"], "origin": self.origin, "crossOrigin": False}).encode()

    def _auth(self, flags):
        return hashlib.sha256(self.rp.encode()).digest() + bytes([flags]) + struct.pack(">I", self.count)

    def _out(self, **parts):
        return {"id": b64(self.id), "rawId": b64(self.id), "type": "public-key", "response": {k: b64(v) if isinstance(v, bytes) else v for k, v in parts.items()}}

    def create(self, options, verified=True):
        n = self.secret.public_key().public_numbers()
        cose = cbor2.dumps({1: 2, 3: -7, -1: 1, -2: n.x.to_bytes(32, "big"), -3: n.y.to_bytes(32, "big")})
        auth = self._auth(0x45 if verified else 0x41) + bytes(16) + struct.pack(">H", len(self.id)) + self.id + cose
        return self._out(clientDataJSON=self._client("webauthn.create", options), attestationObject=cbor2.dumps({"fmt": "none", "attStmt": {}, "authData": auth}), transports=["internal"])

    def get(self, options, verified=True):
        self.count += 1
        client, auth = self._client("webauthn.get", options), self._auth(0x05 if verified else 0x01)
        return self._out(clientDataJSON=client, authenticatorData=auth, signature=self.secret.sign(auth + hashlib.sha256(client).digest(), ec.ECDSA(hashes.SHA256())))
