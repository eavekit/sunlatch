"""纯核对函数：该过的都过，不该过的都不过，而且说得出是哪一种。"""
import copy
import json

import pytest
from webauthn.helpers import base64url_to_bytes, bytes_to_base64url

from sunlatch import proof, totp

from .soft_key import SoftKey

RP, WEB, SUB, APP = "example.com", "https://example.com", "https://www.example.com", "android:apk-key-hash:abc"
BASE = {"rp_id": RP, "origins": [WEB, SUB, APP]}


def added(alg=-7, origin=WEB, unlocked=True, must_unlock=True):
    key = SoftKey(RP, origin, alg=alg)
    options, challenge = proof.add_options(RP, "测试", b"42", "a", must_unlock=must_unlock)
    return key, proof.check_add(key.create(options, verified=unlocked), challenge=challenge, must_unlock=must_unlock, **BASE)


@pytest.mark.parametrize("alg", proof.ALGORITHMS)
@pytest.mark.parametrize("origin", [WEB, SUB, APP])
def test_good(alg, origin):
    key, new = added(alg, origin)
    assert (new.count, new.unlocked, new.id) == (0, True, bytes_to_base64url(key.id))
    count = new.count
    for unlocked in (True, False):
        options, challenge = proof.check_options(RP, must_unlock=False)
        got = proof.check_use(key.get(options, verified=unlocked), challenge=challenge, public_key=new.public_key, count=count, must_unlock=False, **BASE)
        assert got.unlocked is unlocked and got.count == count + 1 and got.user_handle is None
        count = got.count


def test_options():
    options, challenge = proof.add_options(RP, "测试", b"42", "a", known=["a2V5"], must_unlock=False)
    want = options["authenticatorSelection"]
    assert (want["residentKey"], want["userVerification"], options["attestation"]) == ("required", "preferred", "none")
    assert options["user"]["id"] == bytes_to_base64url(b"42") and options["excludeCredentials"][0]["id"] == "a2V5"
    assert [p["alg"] for p in options["pubKeyCredParams"]] == list(proof.ALGORITHMS) and base64url_to_bytes(options["challenge"]) == challenge
    assert not proof.check_options(RP)[0].get("allowCredentials")


def test_synced_keys_stay_at_zero():
    key, new = added()
    for _ in range(2):
        key.count = -1  # get() 会先加一，正好一直是 0
        options, challenge = proof.check_options(RP)
        assert proof.check_use(key.get(options), challenge=challenge, public_key=new.public_key, count=0, **BASE).count == 0


def test_user_handle_is_only_handed_over():
    key, new = added()
    options, challenge = proof.check_options(RP)
    cred = key.get(options)
    cred["response"]["userHandle"] = bytes_to_base64url(b"someone else")
    assert proof.check_use(cred, challenge=challenge, public_key=new.public_key, count=0, **BASE).user_handle == b"someone else"


@pytest.mark.parametrize("why,kind", [
    ("challenge", "challenge"), ("origin", "origin"), ("lookalike", "origin"), ("http", "origin"), ("prefix", "origin"), ("rp", "rp_id"), ("unlock", "unlock"),
    ("same count", "count"), ("smaller count", "count"), ("count to zero", "count"), ("signature", "signature"), ("other key", "signature"),
    ("algorithm", "algorithm"), ("wrong ceremony", "format"), ("missing", "format"), ("junk", "format"), ("not a dict", "format"), ("bad public key", "format")])
def test_bad_use(why, kind):
    key, new = added()
    options, challenge = proof.check_options(RP)
    public_key, count = new.public_key, 0
    origins = {"origin": "https://evil.example", "lookalike": "https://examp1e.com", "http": "http://example.com", "prefix": "https://example.com.evil.example"}
    key.origin = origins.get(why, key.origin)
    if why == "rp":
        key.rp = "evil.example"
    if why == "count to zero":
        key.count = -1
    count = {"same count": 1, "smaller count": 9, "count to zero": 5}.get(why, 0)
    cred = key.get(options, verified=why != "unlock")
    if why == "challenge":
        challenge = b"x" * 64
    if why == "signature":
        sig = bytearray(base64url_to_bytes(cred["response"]["signature"]))
        sig[-1] ^= 1
        cred["response"]["signature"] = bytes_to_base64url(bytes(sig))
    if why == "other key":
        public_key = added()[1].public_key
    if why == "algorithm":
        import cbor2
        public_key = cbor2.dumps({**key.cose(), 3: -47})
    if why == "wrong ceremony":
        cred = key.create(options)
    if why == "missing":
        del cred["response"]["authenticatorData"]
    if why == "junk":
        cred["response"]["clientDataJSON"] = "%%%"
    if why == "not a dict":
        cred = ["x"]
    if why == "bad public key":
        public_key = b"junk"
    before = copy.deepcopy(cred)
    with pytest.raises(proof.Bad) as e:
        proof.check_use(cred, challenge=challenge, public_key=public_key, count=count, **BASE)
    assert e.value.kind == kind and str(e.value) == kind and cred == before


@pytest.mark.parametrize("why,kind", [("challenge", "challenge"), ("origin", "origin"), ("rp", "rp_id"), ("unlock", "unlock"), ("wrong ceremony", "format"), ("junk", "format"), ("algorithm", "algorithm")])
def test_bad_add(why, kind):
    key = SoftKey(RP, "https://evil.example" if why == "origin" else WEB)
    key.rp = "evil.example" if why == "rp" else key.rp
    options, challenge = proof.add_options(RP, "测试", b"42", "a")
    if why == "algorithm":
        plain = key.cose()
        key.cose = lambda: {**plain, 3: -47}
    cred = key.get(options) if why == "wrong ceremony" else {"id": 1} if why == "junk" else key.create(options, verified=why != "unlock")
    with pytest.raises(proof.Bad) as e:
        proof.check_add(cred, challenge=b"x" * 64 if why == "challenge" else challenge, **BASE)
    assert e.value.kind == kind


def test_origins_must_be_a_list():
    with pytest.raises(TypeError):
        proof.check_use({}, challenge=b"", rp_id=RP, origins=WEB, public_key=b"", count=0)


@pytest.mark.parametrize("challenge", [b"", b"x" * 15])
def test_a_missing_question_is_loud(challenge):
    """站点忘了传题时，签着空题的内容不能通过。"""
    key, new = added()
    with pytest.raises(ValueError, match="16 字节"):
        proof.check_use(key.get({"challenge": bytes_to_base64url(challenge)}), challenge=challenge, public_key=new.public_key, count=0, **BASE)
    with pytest.raises(ValueError, match="16 字节"):
        proof.check_add(SoftKey(RP, WEB).create({"challenge": bytes_to_base64url(challenge)}), challenge=challenge, **BASE)


def test_same_input_same_answer():
    """没有副作用，新旧两套同时算时才敢用。"""
    key, new = added()
    options, challenge = proof.check_options(RP)
    cred = json.loads(json.dumps(key.get(options)))
    ask = lambda: proof.check_use(cred, challenge=challenge, public_key=new.public_key, count=0, **BASE)  # noqa: E731
    assert ask() == ask()


def test_totp_window_and_steps():
    secret, now = totp.new_secret(), 1_800_000_015.0
    step = int(now) // 30
    for off in (-1, 0, 1):
        assert totp.match(secret, totp.code_at(secret, step + off), step - 2, now) == step + off
    for off in (-2, 2):
        assert totp.match(secret, totp.code_at(secret, step + off), 0, now) is None
        assert totp.match(secret, totp.code_at(secret, step + off), 0, now, window=2) == step + off
    code = totp.code_at(secret, step)
    assert totp.match(secret, code, step, now) is None and totp.match(secret, code, step + 5, now) is None  # 用过的、更早的
    assert totp.match(secret, code, 0, step * 30.0) == step  # 刚好换格的那一秒
    for junk in ("", "12345", "1234567", "abcdef", "１２３４５６", code + " "):
        assert totp.match(secret, junk, 0, now) is None
    zero = next(n for n in range(1, 10_000) if totp.code_at(secret, n).startswith("0"))
    assert totp.match(secret, totp.code_at(secret, zero), 0, zero * 30.0) == zero and totp.match(secret, totp.code_at(secret, zero)[1:], 0, zero * 30.0) is None


@pytest.mark.parametrize("secret", ["", "A", "AAAAAAAA", totp.new_secret()[:8], "不是密钥"])
def test_an_empty_secret_is_loud(secret):
    """空密钥算出来的码谁都知道，不能通过，也不能悄悄返回“不对”。"""
    for run in (lambda: totp.match(secret, "000000"), lambda: totp.code_at(secret, 1)):
        with pytest.raises(ValueError):
            run()
