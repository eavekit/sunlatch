import json
from pathlib import Path

import pytest
from cryptography.hazmat.primitives.serialization import load_pem_private_key
from webauthn.helpers import base64url_to_bytes

from sunlatch.passkey import Passkeys, Refused, Site, Stored

from .soft_key import SoftKey

SITE = Site("app.example.com", "https://app.example.com", "测试", b"owner", "主人")
DATA = Path(__file__).parent / "data"


@pytest.fixture
def desk():
    """登记好一把钥匙：返回 (收发器, 钥匙, 存着的密钥)。"""
    door, key = Passkeys(), SoftKey()
    ask = door.start_add(SITE, [], bind="s1")
    new = door.finish_add(SITE, ask["id"], key.create(ask["options"]), bind="s1")
    assert new.transports == ["internal"]
    return door, key, {new.id: Stored(new.public_key, new.count)}


def test_login(desk):
    door, key, kept = desk
    ask = door.start_check(SITE, "login")
    assert not ask["options"].get("allowCredentials")  # 没登录的人看不到登记了哪些
    assert door.finish_check(SITE, "login", ask["id"], key.get(ask["options"]), kept.get) == (next(iter(kept)), 1)


def test_known_keys_are_offered_when_asked(desk):
    door, _, kept = desk
    assert [k["id"] for k in door.start_check(SITE, "elevate", "s1", kept)["options"]["allowCredentials"]] == list(kept)
    assert [k["id"] for k in door.start_add(SITE, kept)["options"]["excludeCredentials"]] == list(kept)


@pytest.mark.parametrize("why", ["replay", "purpose", "bind", "origin", "rp", "unverified", "signature", "stranger", "count", "junk"])
def test_refused(desk, why):
    door, key, kept = desk
    ask = door.start_check(SITE, "login" if why == "purpose" else "elevate", "s2" if why == "bind" else "s1")
    if why == "origin":
        key.origin = "https://evil.example"
    if why == "rp":
        key.rp = "evil.example"
    if why == "signature":
        key.secret = SoftKey().secret
    if why == "stranger":
        key.id = b"someone-else-key"
    if why == "count":
        kept = {k: Stored(v.public_key, 9) for k, v in kept.items()}
    cred = {"id": next(iter(kept)), "response": None} if why == "junk" else key.get(ask["options"], verified=why != "unverified")
    if why == "replay":
        door.finish_check(SITE, "elevate", ask["id"], cred, kept.get, "s1")
    with pytest.raises(Refused):
        door.finish_check(SITE, "elevate", ask["id"], cred, kept.get, "s1")


def test_add_is_bound_and_needs_verification():
    door, key = Passkeys(), SoftKey()
    ask = door.start_add(SITE, [], "s1")
    with pytest.raises(Refused):
        door.finish_add(SITE, ask["id"], key.create(ask["options"]), "s2")
    ask = door.start_add(SITE, [], "s1")
    with pytest.raises(Refused):
        door.finish_add(SITE, ask["id"], key.create(ask["options"], verified=False), "s1")


def test_key_registered_by_the_old_app_still_works():
    """样本是合并前的 PA 代码登记的。这条不过就不能发版。"""
    old = json.loads((DATA / "pa-passkey.json").read_text())
    site = Site("testserver", "http://testserver", "私人助理", b"personal-agent-owner", "主人")
    key = SoftKey("testserver", "http://testserver", load_pem_private_key(old["private_key"].encode(), None), base64url_to_bytes(old["id"]))
    kept, door = {old["id"]: Stored(bytes.fromhex(old["public_key"]), old["sign_count"])}, Passkeys()
    ask = door.start_check(site, "login")
    assert door.finish_check(site, "login", ask["id"], key.get(ask["options"]), kept.get) == (old["id"], 1)


def test_several_origins(desk):
    _, key, kept = desk
    site = Site("app.example.com", ["https://app.example.com", "android:apk-key-hash:abc"], "测试", b"owner", "主人")
    door = Passkeys()
    for origin, ok in (("android:apk-key-hash:abc", True), ("https://app.example.com", True), ("android:apk-key-hash:other", False)):
        key.origin = origin
        ask = door.start_check(site, "login")
        got = key.get(ask["options"])
        if ok:
            kid, count = door.finish_check(site, "login", ask["id"], got, kept.get)
            kept[kid] = Stored(kept[kid].public_key, count)
        else:
            with pytest.raises(Refused):
                door.finish_check(site, "login", ask["id"], got, kept.get)


def test_key_without_pin():
    """放宽以后没解锁的也收，但必须说出来；旧的 finish_check 说不出来，所以不让用。"""
    door, key = Passkeys(unlock=False), SoftKey()
    ask = door.start_add(SITE, [])
    want = ask["options"]["authenticatorSelection"]
    assert want["userVerification"] == want["residentKey"] == "preferred" and not want.get("requireResidentKey")
    strict = Passkeys().start_add(SITE, [])["options"]["authenticatorSelection"]
    assert strict["userVerification"] == strict["residentKey"] == "required"
    new = door.finish_add(SITE, ask["id"], key.create(ask["options"], verified=False))
    kept = {new.id: Stored(new.public_key, new.count)}
    for verified in (False, True):
        ask = door.start_check(SITE, "login")
        got = door.check(SITE, "login", ask["id"], key.get(ask["options"], verified=verified), kept.get)
        assert got.unlocked is verified
        kept[got.id] = Stored(new.public_key, got.count)
    with pytest.raises(TypeError):
        door.finish_check(SITE, "login", "", {}, kept.get)


def test_questions_kept_elsewhere(desk):
    """题存在别处：换一个收发器也能接着核对，而且只能用一次。存取时变成列表也认。"""
    _, key, kept = desk

    class Table:
        rows: dict = {}

        def put(self, value):
            self.rows["k"] = [value[0], value[1], value[2].hex()]
            return "k"

        def take(self, key):
            row = self.rows.pop(key, None)
            return row and [row[0], row[1], bytes.fromhex(row[2])]

        def __len__(self):  # 空的时候也算给了，不能悄悄换成内存
            return len(self.rows)

    ask = Passkeys(keep=Table()).start_check(SITE, "login", "s1")
    cred = key.get(ask["options"])
    after_restart = Passkeys(keep=Table())
    assert after_restart.check(SITE, "login", ask["id"], cred, kept.get, "s1").unlocked
    with pytest.raises(Refused):
        after_restart.check(SITE, "login", ask["id"], cred, kept.get, "s1")
