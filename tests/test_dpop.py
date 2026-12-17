import asyncio
import base64
import hashlib
import json
from typing import Any

import pytest
from artifacts import (
    CALLEE,
    CALLER,
    CLIENT_KEY,
    KEYS,
    NOW,
    VECTORS,
    binary,
    certificate,
    token_with,
)
from cryptography.hazmat.primitives.asymmetric import ec

from ans_sdk.dpop import DPoPIdentity, DPoPSigner, DPoPVerifier, normalize_htu
from ans_sdk.errors import InvalidInput, ReplayError, VerificationError
from ans_sdk.headers import Artifacts
from ans_sdk.replay import MemoryReplayStore, ReplayStore

AUTHORITY = "payments.example.com"
URL = f"https://{AUTHORITY}/api/task"
SCITT = Artifacts(binary(CALLER, "receipt"), binary(CALLER, "statusToken"))
SIGNER = DPoPSigner(CLIENT_KEY, certificate(CALLER, "identityCertificate"))


def verifier(replay: ReplayStore, *, limit: int = 1000) -> DPoPVerifier:
    return DPoPVerifier(
        KEYS,
        trusted_authorities=[AUTHORITY.upper() + ":443"],
        replay=replay,
        clock=lambda: NOW,
        max_content_bytes=limit,
        replay_timeout=0.05,
    )


def request(content: bytes = b"") -> dict[str, str]:
    return {**SCITT.headers(), "DPoP": SIGNER.sign("POST", URL, content=content, now=NOW)}


@pytest.mark.parametrize(
    "case", json.loads((VECTORS / "dpop.json").read_text()), ids=lambda c: c["id"]
)
async def test_method_b_vectors(case: dict[str, Any]) -> None:
    fields = case["input"]
    assert fields["artifacts"] == "caller"
    headers = {**SCITT.headers(), "DPoP": fields["dpop"]}
    if "statusToken" in fields:
        headers["X-ANS-Status-Token"] = fields["statusToken"]
    if "authorization" in fields:
        headers["Authorization"] = fields["authorization"]
    store = MemoryReplayStore()
    check = DPoPVerifier(
        KEYS, trusted_authorities=fields["trustedAuthorities"], replay=store, clock=lambda: NOW
    )
    verify = check.verify(
        fields["method"], fields["url"], headers, content=binary(fields, "content")
    )
    if not case["expected"]["valid"]:
        with pytest.raises(VerificationError):
            await verify
        assert len(store) == 0
    else:
        result = await verify
        assert str(result.name) == "ans://v1.2.3.agent.example.com"
        assert result.thumbprint == SIGNER.thumbprint
        assert len(store) == 1


def test_target_path_is_opaque() -> None:
    assert (
        normalize_htu("HTTPS://ExAmPle.Com:443/x/../A%2f?q=ignored#here")
        == "https://example.com/x/../A%2f"
    )
    assert normalize_htu("http://EXAMPLE.com:80") == "http://example.com/"
    assert normalize_htu("https://[::1]:8443?a") == "https://[::1]:8443/"
    for bad in (
        "https://name@host/",
        "/relative",
        "https://host:\n44",
        "https://h:99999",
        "https://h:",
    ):
        with pytest.raises(InvalidInput):
            normalize_htu(bad)
    for authorities in ([], [""], ["https://example.com"], ["user@example.com"]):
        with pytest.raises(InvalidInput):
            DPoPVerifier(KEYS, trusted_authorities=authorities, replay=MemoryReplayStore())
    with pytest.raises(InvalidInput):
        DPoPSigner(
            ec.derive_private_key(42, ec.SECP256R1()), certificate(CALLER, "identityCertificate")
        )


async def test_sign_verify_empty_and_oauth_binding() -> None:
    proof = SIGNER.sign("POST", URL, now=NOW, access_token="token-1")
    assert proof != SIGNER.sign("POST", URL, now=NOW, access_token="token-1")
    claims = json.loads(base64.urlsafe_b64decode(proof.split(".")[1] + "=="))
    assert claims["ans_content_digest"] == "47DEQpj8HBSa-_TImW-5JCeuQeRkm5NMpJWZG3hSuFU"
    assert claims["iat"] == NOW and len(bytes.fromhex(claims["jti"])) >= 12
    headers = {**SCITT.headers(), "DPoP": proof, "Authorization": "DPoP token-1"}
    result = await verifier(MemoryReplayStore()).verify("POST", URL, headers, content=b"")
    assert result.access_token == "token-1" and result.thumbprint == SIGNER.thumbprint
    assert "token-1" not in repr(result)


async def test_replay_commit_is_last() -> None:
    content = b"body"
    headers = request(content)
    store = MemoryReplayStore()
    check = verifier(store)
    for name in ("X-SCITT-Receipt", "X-ANS-Status-Token", "DPoP", "Authorization"):
        dup = [*headers.items(), (name, "value"), (name.lower(), "value")]
        with pytest.raises(VerificationError, match="duplicate"):
            await check.verify("POST", URL, dup, content=content)
    for altered in (
        {k: v for k, v in headers.items() if k != "X-SCITT-Receipt"},
        {k: v for k, v in headers.items() if k != "X-ANS-Status-Token"},
        {**headers, "X-SCITT-Receipt": CALLEE["receipt"]},
        {**headers, "X-ANS-Status-Token": base64.b64encode(token_with({6: []})).decode()},
        {**headers, "X-ANS-Status-Token": base64.b64encode(token_with({2: "REVOKED"})).decode()},
        {**headers, "DPoP": "a" * 8193},
        {**headers, "Authorization": "Bearer token-1"},
        {**headers, "X-SCITT-Receipt": "_not_standard"},
    ):
        with pytest.raises(VerificationError):
            await check.verify("POST", URL, altered, content=content)
    with pytest.raises(VerificationError, match="exceeds"):
        await verifier(store, limit=1).verify("POST", URL, headers, content=content)
    with pytest.raises(VerificationError, match="digest"):
        await check.verify("POST", URL, {**headers, "Content-Digest": "ignored"}, content=b"other")
    assert not len(store)
    results = await asyncio.gather(
        *(check.verify("POST", URL, headers, content=content) for _ in range(8)),
        return_exceptions=True,
    )
    assert sum(isinstance(r, DPoPIdentity) for r in results) == 1
    assert sum(isinstance(r, ReplayError) for r in results) == 7


@pytest.mark.parametrize("failure", ["error", "timeout", "full", "duplicate"])
async def test_store_failure(failure: str) -> None:
    class Broken:
        async def consume(self, digest: bytes, *, expires_at: int, now: int) -> bool:
            assert len(digest) == 32 and expires_at == now + 125
            if failure == "timeout":
                await asyncio.Event().wait()
            if failure == "error":
                raise OSError
            return False

    replay: ReplayStore = Broken()
    if failure == "full":
        replay = MemoryReplayStore(1)
        await replay.consume(bytes(32), now=NOW, expires_at=NOW + 125)
    with pytest.raises(ReplayError):
        await verifier(replay).verify("POST", URL, request(), content=b"")


async def test_retains_future_iat_through_grace() -> None:
    cache = MemoryReplayStore(1)
    headers = {**SCITT.headers(), "DPoP": SIGNER.sign("POST", URL, now=NOW + 120)}
    claims = json.loads(base64.urlsafe_b64decode(headers["DPoP"].split(".")[1] + "=="))
    digest = hashlib.sha256(claims["jti"].encode()).digest()
    await verifier(cache).verify("POST", URL, headers, content=b"")
    assert not await cache.consume(digest, expires_at=NOW + 300, now=NOW + 245)
    assert await cache.consume(digest, expires_at=NOW + 300, now=NOW + 246)
