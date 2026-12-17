import json
from collections.abc import Iterator
from contextlib import contextmanager
from uuid import UUID

import httpx
import pytest
from cryptography.hazmat.primitives.asymmetric import ec
from pydantic import ValidationError

from ans_sdk import ANSName, RAClient, identity_csr, server_csr
from ans_sdk.errors import (
    APIError,
    DNSVerificationError,
    InvalidInput,
    ProtocolError,
    TransportError,
)
from ans_sdk.models import (
    AgentRevocationRequest,
    EthSignature,
    ServerCertificateRenewalRequest,
    VerifyControlRequest,
)

ID = UUID("550e8400-e29b-41d4-a716-446655440000")
CSR_ID = UUID("bc191cbe-3eed-4be5-9c3f-afda8bc12646")
WHO = UUID("0193f0c5-7b2e-7a41-9c3d-2f9a1e4b6d80")
NAME = ANSName("agent.example.com", "1.2.3")
NOW = "2026-10-05T10:00:00Z"
AGENTS = "/v2/ans/agents"
AGENT = f"{AGENTS}/{ID}"
IDENTITIES = "/v2/ans/identities"
IDENTITY = f"{IDENTITIES}/{WHO}"
ITEM = {
    "agentId": str(ID),
    "ansName": str(NAME),
    "agentHost": NAME.host,
    "version": NAME.version,
    "agentDisplayName": "Example",
    "endpoints": [],
    "links": [],
}
DETAIL = {
    "identityId": str(WHO),
    "kind": "did:web",
    "value": "did:web:operator.example",
    "status": "VERIFIED",
    "createdAt": NOW,
}
CURSOR = "a /?+&=%#☀"
PAGE = {"returnedCount": 1, "hasMore": True, "limit": 1, "nextCursor": CURSOR}


@contextmanager
def exchange(
    steps: list[tuple[str, str, object, int, object]],
) -> Iterator[RAClient]:
    def handler(req: httpx.Request) -> httpx.Response:
        method, path, body, status, result = steps.pop(0)
        assert req.url.host == "ra.example"
        assert (req.method, req.url.path) == (method, path)
        assert req.headers["Authorization"] == "Bearer test"
        if body is None:
            assert req.content == b""
        else:
            assert json.loads(req.content) == body
        return httpx.Response(status, json=result)

    yield RAClient("https://ra.example", token="test", transport=httpx.MockTransport(handler))
    assert not steps


async def test_agent_lifecycle() -> None:
    key = ec.derive_private_key(10, ec.SECP256R1())
    server = server_csr(NAME.host, key)
    identity = identity_csr(NAME, key)
    certs = f"{AGENT}/certificates"
    renewal = f"{certs}/server/renewal"
    cert = {
        "certificatePEM": "PEM",
        "chainPEM": None,
        "csrId": str(CSR_ID),
        "certificateValidFrom": NOW,
        "certificateValidTo": "2027-01-01T00:00:00Z",
    }
    order = {
        "status": "PENDING_VALIDATION",
        "expiresAt": NOW,
        "nextStep": {},
        "challenges": {"dns01": {"dnsRecord": {}}, "http01": {}},
        "renewalType": "SERVER_CSR",
    }
    verify = {"status": "ISSUING_CERTIFICATE", "csrId": str(CSR_ID), "nextStep": {"action": "WAIT"}}
    step = {"csrId": str(CSR_ID)}
    record = {"type": "SVCB", "name": NAME.host, "value": "1 . alpn=mcp port=443 key65402=mcp"}
    details = {
        **ITEM,
        "agentStatus": "PENDING_DNS",
        "registrationPending": {
            "agentId": str(ID),
            "ansName": str(NAME),
            "status": "PENDING_DNS",
            "dnsRecords": [record],
            "nextSteps": [],
        },
    }
    revoke = {"reason": "SUPERSEDED", "comments": "version retired"}
    with exchange(
        [
            ("POST", f"{AGENT}/verify-acme", None, 202, {"status": "PENDING_DNS"}),
            ("GET", AGENT, None, 200, details),
            ("GET", f"{certs}/server", None, 200, [cert]),
            ("GET", f"{certs}/identity", None, 200, []),
            ("POST", f"{AGENT}/verify-dns", None, 202, {"status": "ACTIVE"}),
            ("POST", f"{certs}/server", {"csrPEM": server}, 202, step),
            ("POST", f"{certs}/identity", {"csrPEM": identity}, 202, step),
            (
                "GET",
                f"{AGENT}/csrs/{CSR_ID}/status",
                None,
                200,
                {
                    **step,
                    "type": "IDENTITY",
                    "status": "SIGNED",
                    "submittedAt": NOW,
                    "updatedAt": NOW,
                },
            ),
            ("POST", renewal, {"serverCsrPEM": server}, 202, order),
            ("GET", renewal, None, 200, {**order, "failureReason": None}),
            ("POST", f"{renewal}/verify-acme", None, 202, verify),
            ("POST", f"{renewal}/verify-acme", None, 200, {**verify, "status": "COMPLETED"}),
            ("DELETE", renewal, None, 204, None),
            (
                "POST",
                f"{AGENT}/revoke",
                revoke,
                200,
                {
                    **revoke,
                    "ansName": str(NAME),
                    "agentId": str(ID),
                    "status": "REVOKED",
                    "revokedAt": NOW,
                    "links": [],
                    "dnsRecordsToRemove": [record],
                },
            ),
        ]
    ) as client:
        async with client:
            assert (await client.verify_acme(ID)).status == "PENDING_DNS"
            pending = (await client.get_agent(ID)).registration_pending
            assert pending and pending.dns_records and pending.dns_records[0].type == "SVCB"
            (leaf,) = await client.get_server_certificates(ID)
            assert leaf.certificate_pem == "PEM"
            assert leaf.to_wire()["chainPEM"] is None
            assert "certificateSubject" not in leaf.to_wire()
            assert await client.get_identity_certificates(ID) == []
            assert (await client.verify_dns(ID)).status == "ACTIVE"
            assert (await client.submit_server_csr(ID, server, host=NAME.host)).csr_id == CSR_ID
            assert (await client.submit_identity_csr(ID, identity, name=NAME)).csr_id == CSR_ID
            assert (await client.get_csr_status(ID, CSR_ID)).status == "SIGNED"
            submitted = await client.submit_server_renewal(
                ID, ServerCertificateRenewalRequest(server_csr_pem=server), host=NAME.host
            )
            assert submitted.challenges and submitted.challenges.dns01
            assert "failureReason" not in submitted.to_wire()
            assert (await client.get_server_renewal(ID)).to_wire()["failureReason"] is None
            assert (await client.verify_renewal_acme(ID)).status == "ISSUING_CERTIFICATE"
            assert (await client.verify_renewal_acme(ID)).status == "COMPLETED"
            await client.cancel_server_renewal(ID)
            result = await client.revoke_agent(ID, AgentRevocationRequest.model_validate(revoke))
            assert (
                result.dns_records_to_remove and result.dns_records_to_remove[0].name == NAME.host
            )


async def test_manage_identities() -> None:
    value = DETAIL["value"]
    challenge = {
        **DETAIL,
        "status": "PENDING_CONTROL",
        "nonce": "token",
        "expiresAt": NOW,
        "challenges": [{"signingInput": "input"}],
    }
    with exchange(
        [
            ("POST", IDENTITIES, {"value": value}, 202, challenge),
            ("GET", IDENTITY, None, 200, DETAIL),
            ("PUT", IDENTITY, {"value": value}, 202, {**challenge, "status": "VERIFIED"}),
            ("POST", f"{IDENTITY}/verify-control", {"signedProofs": ["a.b.c"]}, 200, DETAIL),
            ("POST", f"{IDENTITY}/links", {"agentIds": [str(ID)]}, 200, {"linked": 1}),
            ("DELETE", f"{IDENTITY}/links/{ID}", None, 204, None),
            ("POST", f"{IDENTITY}/revoke", None, 200, {**DETAIL, "status": "REVOKED"}),
        ]
    ) as client:
        async with client:
            assert (await client.register_identity(value)).identity_id == WHO
            assert (await client.get_identity(WHO)).kind == "did:web"
            assert (await client.rotate_identity(WHO, value)).challenges[0].signing_input == "input"
            proof = VerifyControlRequest(signed_proofs=("a.b.c",))
            assert (await client.verify_identity_control(WHO, proof)).status == "VERIFIED"
            assert (await client.link_identity_agents(WHO, [ID])).linked == 1
            await client.unlink_identity_agent(WHO, ID)
            assert (await client.revoke_identity(WHO)).status == "REVOKED"


@pytest.mark.parametrize("identities", [True, False])
async def test_owner_pages(identities: bool) -> None:
    calls = 0

    def handler(req: httpx.Request) -> httpx.Response:
        nonlocal calls
        assert req.url.path == (IDENTITIES if identities else AGENTS)
        assert req.url.params.get("cursor") == (None if calls == 0 else CURSOR)
        assert req.url.params["limit"] == "1"
        assert "offset" not in req.url.params
        if not identities:
            assert req.url.params["agentHost"] == NAME.host
            assert req.url.params.get_list("status") == ["ACTIVE", "REVOKED"]
        item = DETAIL if identities else {**ITEM, "status": "ACTIVE"}
        calls += 1
        return httpx.Response(
            200,
            json={
                **PAGE,
                "items": [item],
                "hasMore": calls == 1,
                "nextCursor": CURSOR if calls == 1 else None,
            },
        )

    async with RAClient(
        "https://ra.example", token="test", transport=httpx.MockTransport(handler)
    ) as client:
        if identities:
            assert [i.identity_id async for i in client.iter_identities(limit=1)] == [WHO, WHO]
        else:
            agents = client.iter_agents(
                limit=1, statuses=["ACTIVE", "REVOKED"], agent_host=NAME.host
            )
            assert [a.agent_id async for a in agents] == [ID, ID]
    assert calls == 2


async def test_bad_cursor_and_error_mapping() -> None:
    problem = {"code": "ANS_NAME_TAKEN", "message": "conflict", "details": {"v": "1.2.3"}}
    with exchange(
        [
            ("GET", AGENTS, None, 200, {**PAGE, "items": []}),
            ("GET", AGENTS, None, 200, {**PAGE, "items": []}),
            ("GET", AGENT, None, 409, problem),
            ("GET", AGENT, None, 200, {"agentId": "missing fields"}),
            ("GET", AGENT, None, 302, {}),
        ]
    ) as client:
        async with client:
            with pytest.raises(ProtocolError, match="nextCursor"):
                await anext(client.iter_agents())
            with pytest.raises(APIError) as exc:
                await client.get_agent(ID)
            assert (exc.value.code, exc.value.status_code, exc.value.body) == (
                "ANS_NAME_TAKEN",
                409,
                problem,
            )
            with pytest.raises(ProtocolError):
                await client.get_agent(ID)
            with pytest.raises(APIError):
                await client.get_agent(ID)


async def test_fail_before_send_and_transport_error() -> None:
    def timeout(req: httpx.Request) -> httpx.Response:
        raise httpx.ReadTimeout("timeout", request=req)

    client = RAClient("https://ra.example", token="test", transport=httpx.MockTransport(timeout))
    try:
        with pytest.raises(InvalidInput):
            await client.get_agent("../identities")
        with pytest.raises(InvalidInput):
            await client.list_agents(limit=0)
        with pytest.raises(InvalidInput):
            await client.list_identities(limit=101)
        with pytest.raises(ValidationError):
            await client.link_identity_agents(WHO, [ID] * 257)
        with pytest.raises(InvalidInput):
            await client.submit_identity_csr(ID, "not a csr", name=NAME)
        with pytest.raises(TransportError):
            await client.get_agent(ID)
    finally:
        await client.aclose()


def test_proof_variants() -> None:
    eth = EthSignature(encoding="eip191", signature="0x")
    assert VerifyControlRequest(eth_signature=eth).to_wire() == {
        "ethSignature": {"signature": "0x", "encoding": "eip191"}
    }
    invalid: object
    for invalid in (
        {},
        {"signedProofs": []},
        {"signedProofs": ["a.b.c"] * 17},
        {"ethSignature": eth, "signedProofs": ["a.b.c"]},
    ):
        with pytest.raises(ValidationError):
            VerifyControlRequest.model_validate(invalid)


@pytest.mark.parametrize(
    "origin",
    [
        "http://ra.example",
        "https://user@ra.example",
        "https://ra.example/v2/..",
        "https://ra.example#fragment",
        "https://ra.example?query",
        "https://ra.example:0",
        "https://ra.example:65536",
        "https://ra.example:port",
        "https://ra.example:",
        "https://ra .example",
    ],
)
def test_invalid_origin(origin: str) -> None:
    with pytest.raises(InvalidInput):
        RAClient(origin, token="test")


def test_client_options() -> None:
    for timeout in (0, -1, float("nan"), float("inf")):
        with pytest.raises(InvalidInput):
            RAClient("https://ra.example", token="test", timeout=timeout)
    for token in ("", "has spaces", "newline\n"):
        with pytest.raises(InvalidInput):
            RAClient("https://ra.example", token=token)


async def test_initial_certificate_without_csr_reference() -> None:
    cert = {
        "certificatePEM": "PEM",
        "certificateValidFrom": NOW,
        "certificateValidTo": "2027-01-01T00:00:00Z",
    }
    with exchange(
        [
            (
                "GET",
                f"{AGENT}/certificates/server",
                None,
                200,
                [cert, {**cert, "csrId": str(CSR_ID)}],
            ),
            ("GET", f"{AGENT}/certificates/server", None, 200, [{**cert, "csrId": None}]),
            ("GET", f"{AGENT}/certificates/identity", None, 200, [cert]),
            ("GET", f"{AGENT}/certificates/identity", None, 200, [{**cert, "csrId": "bad"}]),
        ]
    ) as client:
        async with client:
            first, replacement = await client.get_server_certificates(ID)
            assert first.csr_id is None and "csrId" not in first.to_wire()
            assert replacement.csr_id == CSR_ID
            with pytest.raises(ProtocolError):
                await client.get_server_certificates(ID)
            for _ in range(2):
                with pytest.raises(ProtocolError):
                    await client.get_identity_certificates(ID)


async def test_dns_verification_details() -> None:
    record = {"type": "TXT", "name": "_ans." + NAME.host, "value": "published"}
    failure = {
        "status": "ERROR",
        "missingRecords": [record],
        "incorrectRecords": [{"record": record, "found": "old", "expected": "published"}],
    }
    malformed = {"status": "ERROR", "missingRecords": "bad"}
    path = f"{AGENT}/verify-dns"
    with exchange(
        [("POST", path, None, 422, response) for response in (failure, malformed)]
    ) as client:
        async with client:
            with pytest.raises(DNSVerificationError, match="1 missing, 1 incorrect") as dns:
                await client.verify_dns(ID)
            assert dns.value.body == failure
            assert dns.value.missing_records[0].to_wire() == record
            assert dns.value.incorrect_records[0].found == "old"
            with pytest.raises(APIError) as api:
                await client.verify_dns(ID)
            assert api.value.status_code == 422 and api.value.body == malformed
