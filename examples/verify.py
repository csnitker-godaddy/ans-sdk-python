"""Verify local test artifacts and one DPoP request. The fixture key is public."""

import asyncio
import base64
import json
from pathlib import Path
from typing import Any

from cryptography import x509
from cryptography.hazmat.primitives.asymmetric import ec

from ans_sdk import (
    Artifacts,
    DPoPSigner,
    DPoPVerifier,
    MemoryReplayStore,
    RootKeys,
    verify_artifacts,
)
from ans_sdk.checkpoint import verify_checkpoint
from ans_sdk.errors import ReplayError


async def main(caller: dict[str, Any]) -> None:
    now = caller["now"]
    keys = RootKeys(caller["rootKeys"], expected_name="log.example")
    pair = Artifacts(base64.b64decode(caller["receipt"]), base64.b64decode(caller["statusToken"]))
    evidence = verify_artifacts(pair, keys, now=now)
    head = verify_checkpoint(base64.b64decode(caller["checkpoint"]), keys)
    head.check_receipt(evidence.receipt)

    certificate = x509.load_der_x509_certificate(base64.b64decode(caller["identityCertificate"]))
    # This scalar belongs only to the public caller fixture.
    signer = DPoPSigner(ec.derive_private_key(110, ec.SECP256R1()), certificate)
    url = "https://payments.example.com/api/task"
    proof = signer.sign("POST", url, content=b"", now=now)
    headers = {**pair.headers(), "DPoP": proof}
    verifier = DPoPVerifier(
        keys,
        trusted_authorities=["payments.example.com"],
        replay=MemoryReplayStore(),
        clock=lambda: now,
    )
    peer = await verifier.verify("POST", url, headers, content=b"")
    assert peer.name == evidence.token.name and peer.thumbprint == signer.thumbprint
    print(peer.name, peer.status, "verified against tree size", head.size)
    try:
        await verifier.verify("POST", url, headers, content=b"")
    except ReplayError:
        print("Replay rejected")
    else:
        raise AssertionError("duplicate proof accepted")


if __name__ == "__main__":
    path = Path(__file__).resolve().parents[1] / "tests/vectors/spec-v0.1/local-log.json"
    asyncio.run(main(json.loads(path.read_text())[0]["input"]))
