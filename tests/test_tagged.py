"""Read the worked examples from a verified archive of spec-v0.1, independent of SDK vectors."""

import json
import os
import re
from datetime import UTC, datetime
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit
from uuid import UUID

import h11
import httpx
import jsonschema
import pytest
import yaml
from artifacts import CALLER, CLIENT_KEY, KEYS, NOW, VECTORS, binary, certificate

from ans_sdk import AgentRegistrationRequest, ANSName, RAClient, identity_csr, server_csr
from ans_sdk._crypto import decode_url
from ans_sdk.discovery import parse_badge_record, parse_svcb, parse_txt
from ans_sdk.dpop import DPoPSigner, DPoPVerifier
from ans_sdk.errors import APIError, InactiveAgent, VerificationError
from ans_sdk.events import Badge, IdentityEvent
from ans_sdk.headers import Artifacts
from ans_sdk.keys import parse_key
from ans_sdk.log import LogClient
from ans_sdk.models import (
    AgentRevocationRequest,
    ServerCertificateRenewalRequest,
    VerifyControlRequest,
)
from ans_sdk.replay import MemoryReplayStore
from ans_sdk.scitt import TOKEN_TYPE, inclusion_root
from ans_sdk.verify import _badge_certs


@pytest.fixture(scope="module")
def spec() -> Path:
    if "ANS_SPEC_DIR" not in os.environ:
        pytest.skip("set ANS_SPEC_DIR to the verified spec-v0.1 archive")
    return Path(os.environ["ANS_SPEC_DIR"])


def blocks(text: str) -> list[dict[str, Any]]:
    return [json.loads(raw) for raw in re.findall(r"^```json\n(.*?)\n```", text, re.M | re.S)]


def example(spec: Path, number: int) -> str:
    return (spec / f"spec/examples/ans-{number}-examples.md").read_text()


def registration(spec: Path) -> AgentRegistrationRequest:
    raw = blocks(example(spec, 1))[1]
    name = ANSName(raw["agentHost"], raw["version"])
    # The published CSRs are explicitly truncated.
    raw["serverCsrPEM"] = server_csr(name.host, CLIENT_KEY)
    raw["identityCsrPEM"] = identity_csr(name, CLIENT_KEY)
    request = AgentRegistrationRequest.model_validate(raw)
    assert request.to_wire() == raw
    return request


def test_registration_and_transparency_examples(spec: Path) -> None:
    event, _, revoke, renewal = blocks(example(spec, 1))
    assert AgentRevocationRequest.model_validate(revoke).to_wire() == revoke
    _, _, badge, revoked = blocks(example(spec, 4))
    schema = json.loads((spec / "api/tl-response-schema-v2.json").read_text())
    request = registration(spec)
    for data in [event, revoked, {**event, **renewal}]:
        badge["payload"]["producer"]["event"] = data
        jsonschema.validate(badge["payload"], schema)
        parsed = Badge.model_validate(badge)
        assert parsed.payload.producer.event.name == request.name
        if data is not event:
            with pytest.raises(InactiveAgent):
                _badge_certs(parsed, identity=False, now=NOW)
    txt, pointer, _ = event["attestations"]["dnsRecordsProvisioned"]
    assert (
        parse_txt(event["agent"]["host"], txt["data"]).version
        == parse_badge_record(pointer["data"]).version
        == "1.5.0"
    )
    doc = (spec / "spec/ans-0-identity-anchor.md").read_text()
    identity = blocks(doc)[0]
    jsonschema.validate(
        identity, json.loads((spec / "api/identity-event-schema-v2.json").read_text())
    )
    parsed_event = IdentityEvent.model_validate(identity["payload"]["producer"]["event"])
    assert parsed_event.kind == "did:web" and parsed_event.keys


def test_sdk_vectors_against_tagged_schemas(spec: Path) -> None:
    agent = json.loads((spec / "api/tl-response-schema-v2.json").read_text())
    identity = json.loads((spec / "api/identity-event-schema-v2.json").read_text())
    for case in json.loads((VECTORS / "local-log.json").read_text()):
        jsonschema.validate(case["input"]["badge"]["payload"], agent)
    for case in json.loads((VECTORS / "identity.json").read_text()):
        fields = case["input"]
        for badge in [*fields.get("prior", []), fields["badge"]]:
            # keys and keysLogId are computed at read time, outside the sealed envelope.
            envelope = {k: v for k, v in badge.items() if k not in ("keys", "keysLogId")}
            jsonschema.validate(envelope, identity)


def test_discovery_and_receipt_examples(spec: Path) -> None:
    host = "agent.example.com"
    profiles = spec / "spec/discovery-profiles"
    aid = (profiles / "ans-dnsaid.md").read_text()
    endpoints = [parse_svcb(host, s) for s in re.findall(r"IN SVCB\s+(1 \..*)", aid)]
    assert [row.protocol for row in endpoints] == ["A2A", "MCP"]
    assert endpoints[0].well_known == "agent-card.json" and endpoints[0].metadata_sha256
    txt = (profiles / "ans-txt.md").read_text()
    (value,) = re.findall(r'IN TXT\s+"(v=ans1;[^"]+)"', txt)
    assert parse_txt(host, value).version == "1.0.0"
    auth = example(spec, 6)
    records = [
        parse_badge_record(row) for row in re.findall(r'IN TXT "(v=ans-badge1;[^"]+)"', auth)
    ]
    assert [r.version for r in records] == ["1.0.0", "1.0.0", "1.0.1"]
    line = next(s for s in auth.splitlines() if s.startswith("transparency-log.example.com+"))
    assert parse_key(line).kid.hex() == "c9e2f584"
    assert TOKEN_TYPE in auth
    assert "tree_size: 15, leaf_index: 8" in auth
    for length in (3, 5):
        with pytest.raises(VerificationError):
            inclusion_root(b"sample", 8, 15, [bytes(32)] * length)
    assert len(inclusion_root(b"sample", 8, 15, [bytes(32)] * 4)) == 32


async def test_tagged_content_digests_and_framing(spec: Path) -> None:
    auth = example(spec, 6)
    payload = blocks(auth)[1]
    body = next(s for s in auth.splitlines() if s.startswith('{"task":')).encode()
    assert len(body) == 46
    url = payload["htu"]
    signer = DPoPSigner(CLIENT_KEY, certificate(CALLER, "identityCertificate"))
    pair = Artifacts(binary(CALLER, "receipt"), binary(CALLER, "statusToken"))
    empty = auth.split("## A.7")[1].split("```text\n")[1].splitlines()[0]
    for content, expected in ((body, payload["ans_content_digest"]), (b"", empty)):
        proof = signer.sign("POST", url, content=content, now=NOW)
        claims = json.loads(decode_url(proof.split(".")[1]))
        assert claims["ans_content_digest"] == expected
        headers = {**pair.headers(), "DPoP": proof}
        for authority in ("api.other.example", "payments.example.com"):
            verifier = DPoPVerifier(
                KEYS, trusted_authorities=[authority], replay=MemoryReplayStore(), clock=lambda: NOW
            )
            if authority == "api.other.example":
                with pytest.raises(VerificationError, match="authority"):
                    await verifier.verify("POST", url, headers, content=content)
                continue
            for changed in (body.replace(b"1000", b"9000"), b"" if content else body):
                with pytest.raises(VerificationError, match="digest"):
                    await verifier.verify("POST", url, headers, content=changed)
            await verifier.verify("POST", url, headers, content=content)
        stream = h11.Connection(h11.SERVER)
        chunks = [content[:12], content[12:]]
        stream.receive_data(
            b"POST /api/task HTTP/1.1\r\nHost: payments.example.com\r\nTransfer-Encoding: chunked\r\n\r\n"
            + b"".join(b"%x\r\n%s\r\n" % (len(c), c) for c in chunks if c)
            + b"0\r\n\r\n"
        )
        assert isinstance(stream.next_event(), h11.Request)
        decoded = bytearray()
        while isinstance(event := stream.next_event(), h11.Data):
            decoded.extend(event.data)
        assert isinstance(event, h11.EndOfMessage)
        verifier = DPoPVerifier(
            KEYS,
            trusted_authorities=["payments.example.com"],
            replay=MemoryReplayStore(),
            clock=lambda: NOW,
        )
        await verifier.verify("POST", url, headers, content=bytes(decoded))


async def test_public_openapi_routes(spec: Path) -> None:
    """Match actual outgoing operations and query keys against both OpenAPI surfaces."""
    a = UUID("550e8400-e29b-41d4-a716-446655440000")
    i = UUID("0193f0c5-7b2e-7a41-9c3d-2f9a1e4b6d80")
    c = UUID("bc191cbe-3eed-4be5-9c3f-afda8bc12646")
    params = dict(agentId=a, identityId=i, csrId=c, level=1, index=123, width=3, version="V2")
    routes = {}
    for filename in ["api-spec-v2.yaml", "api-spec-tl-v2.yaml"]:
        doc = yaml.safe_load((spec / "api" / filename).read_text())
        base = urlsplit(doc["servers"][0]["url"]).path
        for path, item in doc["paths"].items():
            if {"internal", "admin"} & set(path.split("/")):
                continue
            for verb, operation in item.items():
                if verb in ("get", "post", "put", "delete"):
                    routes[(verb.upper(), base + path.format(**params))] = {
                        p["name"] for p in operation.get("parameters", []) if p.get("in") == "query"
                    }

    def check(req: httpx.Request) -> httpx.Response:
        expected = routes.pop((req.method, req.url.path))
        assert set(req.url.params.keys()) == expected
        return httpx.Response(418)

    async with (
        RAClient("https://ra.example", token="test", transport=httpx.MockTransport(check)) as ra,
        LogClient("https://log.example", transport=httpx.MockTransport(check)) as log,
    ):
        request = registration(spec)
        server, identity = request.server_csr_pem, request.identity_csr_pem
        assert server and identity
        did = "did:web:id.example"

        for call in (
            ra.register_agent(request),
            ra.get_agent(a),
            ra.list_agents(statuses=["ACTIVE"], agent_host=request.agent_host, cursor="a", limit=2),
            ra.verify_acme(a),
            ra.verify_dns(a),
            ra.get_server_certificates(a),
            ra.get_identity_certificates(a),
            ra.submit_server_csr(a, server, host=request.agent_host),
            ra.submit_identity_csr(a, identity, name=request.name),
            ra.get_csr_status(a, c),
            ra.submit_server_renewal(
                a, ServerCertificateRenewalRequest(server_csr_pem=server), host=request.agent_host
            ),
            ra.get_server_renewal(a),
            ra.verify_renewal_acme(a),
            ra.cancel_server_renewal(a),
            ra.revoke_agent(a, AgentRevocationRequest(reason="SUPERSEDED")),
            ra.register_identity(did),
            ra.list_identities(limit=2, cursor="token"),
            ra.get_identity(i),
            ra.rotate_identity(i, did),
            ra.verify_identity_control(i, VerifyControlRequest(signed_proofs=("j.w.s",))),
            ra.revoke_identity(i),
            ra.link_identity_agents(i, [a]),
            ra.unlink_identity_agent(i, a),
            log.get_badge(a),
            log.get_audit(a),
            log.get_receipt(a),
            log.get_status_token(a),
            log.get_identity_badge(i),
            log.get_identity_receipt(i),
            log.get_identity_audit(i),
            log.get_identity_agents(i),
            log.get_agent_identities(a),
            log.get_agent_identity_history(a),
            log.get_root_keys(),
            log.get_checkpoint_note(),
            log.get_checkpoint(),
            log.get_checkpoint_history(
                from_size=1, to_size=2, since=datetime(2026, 1, 1, tzinfo=UTC)
            ),
            log.get_schema("V2"),
            log.get_tile(1, 123),
            log.get_tile(1, 123, width=3),
            log.get_entry_tile(123),
            log.get_entry_tile(123, width=3),
        ):
            with pytest.raises(APIError) as caught:
                await call
            assert caught.value.status_code == 418
    assert routes == {}
