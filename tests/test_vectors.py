"""Portable SDK inputs. The tagged examples are exercised separately in test_tagged.py."""

import json
from typing import Any

import httpx
import pytest
from artifacts import CALLEE, CALLER, KEYS, VECTORS, binary, certificate
from pydantic import ValidationError

from ans_sdk import AgentRegistrationRequest, IdentityVerifier
from ans_sdk.discovery import BadgeRecord
from ans_sdk.errors import VerificationError
from ans_sdk.events import IdentityBadge
from ans_sdk.headers import Artifacts
from ans_sdk.log import LogClient
from ans_sdk.verify import PeerIdentity, bind_mtls, bind_server, verify_artifacts


def test_portable_directory() -> None:
    seen = set()
    for path in VECTORS.glob("*.json"):
        data = json.loads(path.read_text())
        for case in data if isinstance(data, list) else [data]:
            assert set(case) == {"id", "input", "expected"}
            assert case["id"] and case["id"] not in seen
            assert type(case["expected"]["valid"]) is bool
            seen.add(case["id"])


@pytest.mark.parametrize(
    "case", json.loads((VECTORS / "registration.json").read_text()), ids=lambda c: c["id"]
)
def test_registration_cases(case: dict[str, Any]) -> None:
    raw = case["input"]
    if not case["expected"]["valid"]:
        with pytest.raises(ValidationError):
            AgentRegistrationRequest.model_validate(raw)
        return
    wire = AgentRegistrationRequest.model_validate(raw).to_wire()
    assert wire == raw
    for key in case["expected"].get("absent", []):
        assert key not in wire


@pytest.mark.parametrize(
    "case", json.loads((VECTORS / "badge.json").read_text()), ids=lambda c: c["id"]
)
async def test_badge_cases(case: dict[str, Any]) -> None:
    fields = case["input"]
    assert fields["artifacts"] == "caller"
    raw = {**CALLER["badge"], "status": fields["status"]}
    agent_id = raw["payload"]["producer"]["event"]["ansId"]
    record = BadgeRecord(fields["version"], f"https://log.example/v1/agents/{agent_id}")
    cert = certificate(
        {"caller": CALLER, "callee": CALLEE}[fields["peerLeaf"]], fields["role"] + "Certificate"
    )

    async def check() -> PeerIdentity:
        transport = httpx.MockTransport(lambda req: httpx.Response(200, json=raw))
        async with LogClient("https://log.example", transport=transport) as log:
            badge = await log.fetch_badge(record, host=fields["host"])
        if fields["role"] == "identity":
            return bind_mtls(cert, badge, now=fields["now"])
        return bind_server(
            cert, badge, host=fields["host"], version=record.version, now=fields["now"]
        )

    if case["expected"]["valid"]:
        peer = await check()
        assert peer.status == fields["status"] and peer.name.version == record.version
    else:
        with pytest.raises(VerificationError):
            await check()


@pytest.mark.parametrize(
    "case", json.loads((VECTORS / "scitt.json").read_text()), ids=lambda c: c["id"]
)
def test_scitt_cases(case: dict[str, Any]) -> None:
    assert case["input"]["artifacts"] == "caller"
    fields = {**CALLER, **case["input"]}
    pair = Artifacts(binary(fields, "receipt"), binary(fields, "statusToken"))
    if case["expected"]["valid"]:
        evidence = verify_artifacts(pair, KEYS, now=fields["now"])
        assert evidence.token.name.host == "agent.example.com"
    else:
        with pytest.raises(VerificationError):
            verify_artifacts(pair, KEYS, now=fields["now"])


@pytest.mark.parametrize(
    "case", json.loads((VECTORS / "identity.json").read_text()), ids=lambda c: c["id"]
)
def test_identity_cases(case: dict[str, Any]) -> None:
    fields = case["input"]
    verifier = IdentityVerifier(fields["identityId"], ra_id=fields.get("raId"))
    for entry in fields.get("prior", []):
        verifier.observe_trusted_entry(IdentityBadge.model_validate(entry))
    badge = IdentityBadge.model_validate(fields["badge"])
    if case["expected"]["valid"]:
        assert verifier.verify_badge(badge) == badge.keys
    else:
        with pytest.raises(VerificationError):
            verifier.verify_badge(badge)
