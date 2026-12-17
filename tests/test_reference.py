"""Opt-in interoperability tests against the local agentnameservice/ans binaries."""

import asyncio
from collections.abc import Awaitable, Callable
from uuid import UUID

import pytest
from cryptography import x509
from cryptography.hazmat.primitives.asymmetric import ec, ed25519
from reference import BIN_DIR, ORIGIN, RA_ID, Reference, reference

from ans_sdk import (
    AgentEndpoint,
    AgentRegistrationRequest,
    ANSName,
    APIError,
    Artifacts,
    DPoPSigner,
    DPoPVerifier,
    IdentityVerifier,
    MemoryReplayStore,
    RootKeys,
    VerificationError,
    badge_records,
    bind_mtls,
    bind_server,
    discover,
    identity_csr,
    server_csr,
    sign_challenge,
    verify_artifacts,
    verify_status_token,
)
from ans_sdk.checkpoint import verify_checkpoint, verify_checkpoint_json
from ans_sdk.discovery import verify_tlsa
from ans_sdk.errors import DNSVerificationError, Gone, ReplayError
from ans_sdk.models import (
    AgentRevocationRequest,
    Certificate,
    DNSRecord,
    IdentityChallenge,
    ServerCertificateRenewalRequest,
    VerifyControlRequest,
)
from ans_sdk.verify import fingerprint

pytestmark = pytest.mark.skipif(BIN_DIR is None, reason="requires ANS development binaries")


def leaf(cert: Certificate) -> x509.Certificate:
    return x509.load_pem_x509_certificate(cert.certificate_pem.encode())


async def receipt(fetch: Callable[[UUID], Awaitable[bytes]], object_id: UUID) -> bytes:
    async with asyncio.timeout(20):
        while True:
            try:
                return await fetch(object_id)
            except APIError as exc:
                if exc.status_code != 503:
                    raise
                await asyncio.sleep(float(exc.retry_after or 0.25))


async def activate(
    ref: Reference,
    request: AgentRegistrationRequest,
    *existing: DNSRecord,
) -> tuple[UUID, tuple[DNSRecord, ...]]:
    ra = ref.ra
    pending = await ra.register_agent(request)
    agent = pending.agent_id
    assert pending.ans_name == str(request.name) and pending.status == "PENDING_VALIDATION"
    assert pending.challenges
    record = next(c.dns_record for c in pending.challenges if c.dns_record)
    ref.publish(*existing, record)
    assert (await ra.verify_acme(agent)).status == "PENDING_DNS"
    details = (await ra.get_agent(agent)).registration_pending
    assert details and details.dns_records
    with pytest.raises(DNSVerificationError) as missing:
        await ra.verify_dns(agent)
    assert missing.value.status_code == 422 and missing.value.missing_records
    if not existing:
        badge = next(r for r in details.dns_records if r.name.startswith("_ans-badge."))
        ref.publish(badge.model_copy(update={"value": "stale"}))
        with pytest.raises(DNSVerificationError) as mismatch:
            await ra.verify_dns(agent)
        assert mismatch.value.incorrect_records[0].expected == badge.value
    ref.publish(*existing, *details.dns_records)
    assert (await ra.verify_dns(agent)).status == "ACTIVE"
    return agent, details.dns_records


async def check_evidence(
    ref: Reference,
    keys: RootKeys,
    name: ANSName,
    agent: UUID,
    server: x509.Certificate,
    identity_key: ec.EllipticCurvePrivateKey,
) -> None:
    log = ref.log
    pair = Artifacts(await receipt(log.get_receipt, agent), await log.get_status_token(agent))
    evidence = verify_artifacts(pair, keys)
    head = verify_checkpoint(await log.get_checkpoint_note(), keys)
    head.check_receipt(evidence.receipt)
    assert head.size == 1
    assert verify_checkpoint_json(await log.get_checkpoint(), keys) == head
    history = await log.get_checkpoint_history(from_size=1, to_size=1)
    assert verify_checkpoint_json(history.checkpoints[0], keys) == head
    assert await log.get_tile(0, 0, width=1) == head.root
    entry = evidence.receipt.leaf
    assert await log.get_entry_tile(0, width=1) == len(entry).to_bytes(2, "big") + entry
    assert await log.get_schema("V2")

    (record,) = await badge_records(name.host, ref.dns, version=name.version)
    badge = await log.fetch_badge(record, host=name.host)
    assert badge.merkle_proof and badge.merkle_proof.path == ()
    assert verify_tlsa(await ref.dns.query(f"_443._tcp.{name.host}", "TLSA"), server)
    (identity,) = await ref.ra.get_identity_certificates(agent)
    client = leaf(identity)
    sans = client.extensions.get_extension_for_class(x509.SubjectAlternativeName).value
    assert sans.get_values_for_type(x509.UniformResourceIdentifier) == [str(name)]
    for source in (badge, evidence):
        assert bind_server(server, source, host=name.host, version=name.version).agent_id == agent
        if sans.get_values_for_type(x509.DNSName):
            assert bind_mtls(client, source).name == name
        else:
            # The reference SelfCA at a5c0199 omits the required DNS SAN.
            with pytest.raises(VerificationError, match="invalid identity"):
                bind_mtls(client, source)

    verifier = DPoPVerifier(keys, trusted_authorities=[name.host], replay=MemoryReplayStore())
    signer = DPoPSigner(identity_key, client)
    url = f"https://{name.host}/mcp"
    for content in (b"", b"hello"):
        headers = dict(pair.headers(), DPoP=signer.sign("POST", url, content=content))
        assert (await verifier.verify("POST", url, headers, content=content)).agent_id == agent
        with pytest.raises(ReplayError):
            await verifier.verify("POST", url, headers, content=content)


async def check_operator(ref: Reference, keys: RootKeys, agent: UUID) -> None:
    ra, log = ref.ra, ref.log
    key = ed25519.Ed25519PrivateKey.from_private_bytes(bytes(range(32)))
    multibase = "z6MkehRgf7yJbgaGfYsdoAsKdBPE3dj2CYhowQdcjqSJgvVd"
    did = f"did:key:{multibase}"
    challenge = await ra.register_identity(did)
    identifier = challenge.identity_id
    verifier = IdentityVerifier(identifier, ra_id=RA_ID)

    async def prove(challenge: IdentityChallenge) -> None:
        proof = sign_challenge(challenge, ra_id=RA_ID, kid=f"{did}#{multibase}", key=key)
        identity = await ra.verify_identity_control(
            identifier, VerifyControlRequest(signed_proofs=(proof,))
        )
        assert identity.status == "VERIFIED"
        verifier.observe_receipt(await receipt(log.get_identity_receipt, identifier), keys)
        verifier.verify_badge(await log.get_identity_badge(identifier))

    await prove(challenge)
    assert (await ra.link_identity_agents(identifier, [agent])).linked == 1
    assert (await ra.get_identity(identifier)).linked_agents
    assert (await ra.get_agent(agent)).identities
    assert [a.ans_id async for a in log.iter_identity_agents(identifier)] == [agent]
    assert [i.identity_id async for i in log.iter_agent_identities(agent)] == [identifier]
    verifier.verify_badge(await log.get_identity_badge(identifier))
    await prove(await ra.rotate_identity(identifier, did))
    await ra.unlink_identity_agent(identifier, agent)
    assert (await ra.revoke_identity(identifier)).status == "REVOKED"
    verifier.observe_trusted_entry(await log.get_identity_badge(identifier))
    assert verifier.revoked
    assert len([i async for i in log.iter_identity_audit(identifier, limit=1)]) == 5
    assert len([i async for i in log.iter_agent_identity_history(agent, limit=1)]) == 2
    assert [i.identity_id async for i in ra.iter_identities(limit=1)] == [identifier]


async def check_rotation(
    ref: Reference, keys: RootKeys, name: ANSName, agent: UUID, records: tuple[DNSRecord, ...]
) -> None:
    ra, log = ref.ra, ref.log
    client_key = ec.generate_private_key(ec.SECP256R1())
    csr = await ra.submit_identity_csr(agent, identity_csr(name, client_key), name=name)
    assert (await ra.get_csr_status(agent, csr.csr_id)).status == "SIGNED"
    server_key = ec.generate_private_key(ec.SECP256R1())
    order = ServerCertificateRenewalRequest(server_csr_pem=server_csr(name.host, server_key))
    await ra.submit_server_renewal(agent, order, host=name.host)
    assert (await ra.get_server_renewal(agent)).status == "PENDING_VALIDATION"
    await ra.cancel_server_renewal(agent)
    renewal = await ra.submit_server_renewal(agent, order, host=name.host)
    assert renewal.challenges and renewal.challenges.dns01 and renewal.challenges.dns01.dns_record
    ref.publish(*records, renewal.challenges.dns01.dns_record)
    assert (await ra.verify_renewal_acme(agent)).status == "COMPLETED"
    servers = await ra.get_server_certificates(agent)
    identities = await ra.get_identity_certificates(agent)
    assert any(leaf(c).public_key() == server_key.public_key() for c in servers)
    assert any(leaf(c).public_key() == client_key.public_key() for c in identities)
    async with asyncio.timeout(20):
        while True:
            token = verify_status_token(await log.get_status_token(agent), keys)
            if len(token.valid_server_certs) == len(token.valid_identity_certs) == 2:
                break
            await asyncio.sleep(0.2)
    assert {c.fingerprint for c in token.valid_identity_certs} == {
        fingerprint(leaf(c)) for c in identities
    }
    assert {c.fingerprint for c in token.valid_server_certs} == {
        fingerprint(leaf(c)) for c in servers
    }
    assert len([b async for b in log.iter_audit(agent, limit=1)]) == 3
    pending = await ra.submit_server_csr(
        agent, server_csr(name.host, ec.generate_private_key(ec.SECP256R1())), host=name.host
    )
    assert (await ra.get_csr_status(agent, pending.csr_id)).status == "PENDING"


async def test_reference_lifecycle(unused_tcp_port_factory: Callable[[], int]) -> None:
    async with reference(unused_tcp_port_factory) as ref:
        ra, log = ref.ra, ref.log
        keys = RootKeys(await log.get_root_keys(), expected_name=ORIGIN)
        name = ANSName("agent.example.test", "1.2.3")
        server_key = ec.generate_private_key(ec.SECP256R1())
        client_key = ec.generate_private_key(ec.SECP256R1())
        first = AgentRegistrationRequest(
            agent_display_name="Caller",
            agent_host=name.host,
            version=name.version,
            endpoints=(AgentEndpoint(protocol="MCP", agent_url=f"https://{name.host}/mcp"),),
            discovery_profiles=("ANS_TXT",),
            identity_csr_pem=identity_csr(name, client_key, common_name=True),
            server_csr_pem=server_csr(name.host, server_key),
        )
        agent, records = await activate(ref, first)
        assert (await discover(name, ref.dns))[0].profile == "ANS_TXT"
        (server,) = await ra.get_server_certificates(agent)
        assert leaf(server).public_key() == server_key.public_key()
        await check_evidence(ref, keys, name, agent, leaf(server), client_key)
        await check_operator(ref, keys, agent)
        await check_rotation(ref, keys, name, agent, records)

        assert server.chain_pem
        second = AgentRegistrationRequest(
            agent_display_name="Server only",
            agent_host=name.host,
            version="2.0.0",
            endpoints=first.endpoints,
            server_certificate_pem=server.certificate_pem,
            server_certificate_chain_pem=server.chain_pem,
        )
        other, _ = await activate(ref, second, *records)
        assert (await discover(second.name, ref.dns))[0].profile == "ANS_DNSAID"
        assert {a.agent_id async for a in ra.iter_agents(agent_host=name.host, limit=1)} == {
            agent,
            other,
        }
        for expected, identifier in ((name, agent), (second.name, other)):
            (pointer,) = await badge_records(name.host, ref.dns, version=expected.version)
            badge = await log.fetch_badge(pointer, host=name.host)
            assert badge.payload.producer.event.ans_id == identifier
        assert await ra.get_identity_certificates(other) == []
        with pytest.raises(APIError) as denied:
            await ra.submit_identity_csr(
                other, identity_csr(second.name, client_key), name=second.name
            )
        assert denied.value.status_code == 409 and denied.value.code == "IDENTITY_CSR_NOT_PERMITTED"

        for identifier in (other, agent):
            result = await ra.revoke_agent(identifier, AgentRevocationRequest(reason="SUPERSEDED"))
            assert result.status == "REVOKED" and result.dns_records_to_remove
            async with asyncio.timeout(20):
                while True:
                    try:
                        await log.get_status_token(identifier)
                    except Gone:
                        break
                    await asyncio.sleep(0.2)
            assert (await log.get_badge(identifier)).status == "REVOKED"
