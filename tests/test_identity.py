from copy import deepcopy
from typing import Any

import pytest
import rfc8785
from artifacts import CALLER, CLIENT_KEY, KEYS, NOW, binary, resign
from cryptography.hazmat.primitives.asymmetric import ed25519, rsa

from ans_sdk._crypto import b64url
from ans_sdk.errors import InvalidInput, VerificationError
from ans_sdk.events import IdentityBadge
from ans_sdk.identity import IdentityKey, IdentityVerifier, sign_challenge
from ans_sdk.models import IdentityChallenge

RA = "https://ra.example"
ID = "0193f0c5-7b2e-7a41-9c3d-2f9a1e4b6d80"
LOG_ID = "019a8716-4400-7a16-9000-000000000001"
DID = "did:web:id.example.com:User"
KEY_ID = DID + "#key-1"
MULTIBASE = "z6MkehRgf7yJbgaGfYsdoAsKdBPE3dj2CYhowQdcjqSJgvVd"
ED = ed25519.Ed25519PrivateKey.from_private_bytes(bytes(range(32)))
STAMP = "2026-11-01T00:00:00Z"


def challenge(did: str = DID, *, nonce: bytes = bytes(range(32))) -> IdentityChallenge:
    kind = did.rsplit(":", 1)[0] if did.startswith("did:key:") else "did:web"
    data = {
        "identityId": ID,
        "identifier": did,
        "nonce": b64url(nonce),
        "purpose": "ans:identity-proof:v1",
        "raId": RA,
        "scheme": kind,
    }
    return IdentityChallenge.model_validate(
        {
            "identityId": ID,
            "kind": kind,
            "value": did,
            "nonce": data["nonce"],
            "status": "PENDING_CONTROL",
            "expiresAt": "2026-11-01T00:30:00Z",
            "challenges": [{"signingInput": b64url(rfc8785.dumps(data))}],
        }
    )


def badge(round_: IdentityChallenge, keys: list[dict[str, Any]]) -> dict[str, Any]:
    event = {
        "eventType": "IDENTITY_VERIFIED",
        "kind": round_.kind,
        "value": round_.value,
        "identityId": ID,
        "timestamp": STAMP,
        "verifiedAt": STAMP,
        "providerId": "owner",
        "raId": RA,
        "proofMethod": round_.kind.replace(":", "-") + "-sig",
        "keys": keys,
    }
    return {
        "status": "VERIFIED",
        "schemaVersion": "V2",
        "signature": "log",
        "payload": {
            "logId": LOG_ID,
            "producer": {"keyId": "ra", "signature": "producer", "event": event},
        },
        "keys": [k["verificationMethod"] for k in keys],
        "keysLogId": LOG_ID,
    }


def web_proof() -> dict[str, Any]:
    challenge_ = challenge()
    point = CLIENT_KEY.public_key().public_numbers()
    method = {
        "id": KEY_ID,
        "type": "JsonWebKey2020",
        "controller": DID,
        "publicKeyJwk": {
            "kty": "EC",
            "crv": "P-256",
            "x": b64url(point.x.to_bytes(32, "big")),
            "y": b64url(point.y.to_bytes(32, "big")),
        },
    }
    return {
        "verificationMethod": method,
        "signedProof": sign_challenge(challenge_, ra_id=RA, kid=KEY_ID, key=CLIENT_KEY, now=NOW),
    }


def test_web_multikey_common_round() -> None:
    challenge_ = challenge()
    private = rsa.generate_private_key(65537, 2048)
    rsa_key = private.public_key().public_numbers()
    methods = [
        {
            "id": DID + "#ed",
            "type": "JsonWebKey2020",
            "controller": DID,
            "publicKeyJwk": {
                "kty": "OKP",
                "crv": "Ed25519",
                "x": b64url(ED.public_key().public_bytes_raw()),
            },
        },
        {
            "id": DID + "#rsa",
            "type": "JsonWebKey2020",
            "controller": DID,
            "publicKeyJwk": {
                "kty": "RSA",
                "n": b64url(rsa_key.n.to_bytes(256, "big")),
                "e": "AQAB",
            },
        },
    ]
    proofs = [web_proof()]
    signing_keys: tuple[IdentityKey, ...] = (ED, private)
    for key, method in zip(signing_keys, methods, strict=True):
        jws = sign_challenge(challenge_, ra_id=RA, kid=str(method["id"]), key=key, now=NOW)
        assert jws.split(".")[1] == challenge_.challenges[0].signing_input
        proofs.append({"verificationMethod": method, "signedProof": jws})
    raw = badge(challenge_, proofs)
    raw["keys"].reverse()
    verifier = IdentityVerifier(ID, ra_id=RA)
    assert verifier.verify_badge(IdentityBadge.model_validate(raw)) == tuple(raw["keys"])
    proofs[1]["signedProof"] = sign_challenge(
        challenge(nonce=b"x" * 32), ra_id=RA, kid=DID + "#ed", key=ED, now=NOW
    )
    with pytest.raises(VerificationError, match="share"):
        verifier.verify_badge(IdentityBadge.model_validate(raw))


def test_did_key_control_and_key_agreement() -> None:
    value = "did:key:" + MULTIBASE
    kid = value + "#" + MULTIBASE
    round_ = challenge(value)
    method = {"id": kid, "type": "Multikey", "controller": value, "publicKeyMultibase": MULTIBASE}
    proof = sign_challenge(round_, ra_id=RA, kid=kid, key=ED, now=NOW)
    raw = badge(round_, [{"verificationMethod": method, "signedProof": proof}])
    assert IdentityVerifier(ID).verify_badge(IdentityBadge.model_validate(raw)) == (method,)
    with pytest.raises(InvalidInput):
        sign_challenge(round_, ra_id=RA, kid=kid, key=CLIENT_KEY, now=NOW)
    with pytest.raises(InvalidInput):
        sign_challenge(round_, ra_id=RA, kid=value + "#key", key=ED, now=NOW)
    method["publicKeyMultibase"] = "other"
    with pytest.raises(VerificationError):
        IdentityVerifier(ID).verify_badge(IdentityBadge.model_validate(raw))


def test_signed_receipt_and_terminal_revocation_after_link() -> None:
    raw = badge(challenge(), [web_proof()])
    leaf = {k: v for k, v in raw.items() if k not in ("keys", "keysLogId")}
    receipt = resign(binary(CALLER, "receipt"), payload=rfc8785.dumps(leaf))
    current = deepcopy(raw)
    current["payload"]["logId"] = "019a8716-4400-7a16-9000-000000000002"
    event = current["payload"]["producer"]["event"]
    for member in ("keys", "verifiedAt", "providerId", "proofMethod"):
        del event[member]
    event.update(eventType="IDENTITY_LINKED", ansIds=["550e8400-e29b-41d4-a716-446655440000"])
    view = IdentityBadge.model_validate(current)
    verifier = IdentityVerifier(ID)
    with pytest.raises(VerificationError, match="keysLogId"):
        verifier.verify_badge(view)
    verifier.observe_receipt(receipt, KEYS)
    assert verifier.verify_badge(view) == tuple(raw["keys"])
    current["keys"][0]["controller"] = "other"
    with pytest.raises(VerificationError, match="differ"):
        verifier.verify_badge(IdentityBadge.model_validate(current))
    event.update(eventType="IDENTITY_REVOKED", revokedAt=STAMP)
    del event["ansIds"]
    verifier.observe_trusted_entry(IdentityBadge.model_validate(current))
    assert verifier.revoked
    verifier.observe_receipt(receipt, KEYS)
    with pytest.raises(VerificationError, match="revoked"):
        verifier.verify_badge(IdentityBadge.model_validate(raw))
    with pytest.raises(VerificationError):
        verifier.observe_receipt(binary(CALLER, "receipt"), KEYS)


def test_challenge_context_and_proof_rejections() -> None:
    round_ = challenge()
    for changed in (
        {"nonce": b64url(bytes(32))},
        {"value": "did:web:other.example"},
        {"challenges": ()},
        {"status": "REVOKED"},
    ):
        with pytest.raises((VerificationError, InvalidInput)):
            sign_challenge(
                round_.model_copy(update=changed), ra_id=RA, kid=KEY_ID, key=CLIENT_KEY, now=NOW
            )
    with pytest.raises(VerificationError):
        sign_challenge(round_, ra_id="https://other.example", kid=KEY_ID, key=CLIENT_KEY, now=NOW)
    with pytest.raises(InvalidInput):
        sign_challenge(round_, ra_id=RA, kid=KEY_ID, key=CLIENT_KEY, now=NOW + 1800)
    valid = web_proof()
    header, payload, signature = valid["signedProof"].split(".")
    bad = b64url(rfc8785.dumps({"kid": KEY_ID, "alg": "ES256", "crit": ["extra"]}))
    for proof in (f"{bad}.{payload}.{signature}", f"{header}.{payload}.{b64url(bytes(64))}", "a.b"):
        with pytest.raises(VerificationError):
            IdentityVerifier(ID).verify_badge(
                IdentityBadge.model_validate(badge(round_, [{**valid, "signedProof": proof}]))
            )
    with pytest.raises(VerificationError, match="binding"):
        IdentityVerifier(ID).verify_badge(
            IdentityBadge.model_validate(badge(round_, [valid, valid]))
        )
    with pytest.raises(VerificationError):
        IdentityVerifier(ID, ra_id="wrong").verify_badge(
            IdentityBadge.model_validate(badge(round_, [valid]))
        )
