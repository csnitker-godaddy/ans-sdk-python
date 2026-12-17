import json
from pathlib import Path
from typing import Any

import pytest
from artifacts import CALLEE, CALLER, certificate
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, rsa
from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID
from pydantic import ValidationError

from ans_sdk import AgentRegistrationRequest, ANSName, identity_csr, server_csr
from ans_sdk.certificates import identity_name, validate_identity_csr, validate_server_csr
from ans_sdk.errors import InvalidInput

KEY = ec.derive_private_key(249, ec.SECP256R1())
NAME = ANSName("agent.example.com", "1.2.3")
DNS = x509.DNSName(NAME.host)
URI = x509.UniformResourceIdentifier(str(NAME))
PEM = serialization.Encoding.PEM
VECTORS = Path(__file__).parent / "vectors/spec-v0.1"


@pytest.mark.parametrize(
    "case", json.loads((VECTORS / "names.json").read_text()), ids=lambda c: c["id"]
)
def test_name_vector(case: dict[str, Any]) -> None:
    name = case["input"]["name"]
    expected = case["expected"]
    if expected["valid"]:
        assert ANSName.parse(name) == ANSName(expected["host"], expected["version"])
    else:
        with pytest.raises(InvalidInput):
            ANSName.parse(name)


def test_length_and_version_boundaries() -> None:
    assert ANSName("a." * 126 + "b", "100.1234.9").version == "100.1234.9"
    for bad in ("1.2", "v1.2.3", "1.2.00", "1.2.3+1", "1.2.3\n", "1.٢.3"):
        with pytest.raises(InvalidInput):
            ANSName(NAME.host, bad)


def custom_csr(sans: list[x509.GeneralName], cn: str | None = None) -> str:
    subject = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, cn)] if cn else [])
    return (
        x509.CertificateSigningRequestBuilder()
        .subject_name(subject)
        .add_extension(x509.SubjectAlternativeName(sans), True)
        .sign(KEY, hashes.SHA256())
        .public_bytes(PEM)
        .decode()
    )


@pytest.mark.parametrize(
    ("sans", "cn"),
    [
        ([DNS], None),
        ([URI], None),
        ([DNS, DNS, URI], None),
        ([DNS, URI, URI], None),
        ([DNS, URI], "other.example"),
        ([x509.DNSName("*.example.com"), URI], None),
        ([DNS, x509.UniformResourceIdentifier("ans://v2.0.0.agent.example.com")], None),
        ([DNS, URI, x509.RFC822Name("user@example.com")], None),
    ],
)
def test_identity_binding(sans: list[x509.GeneralName], cn: str | None) -> None:
    with pytest.raises(InvalidInput):
        validate_identity_csr(custom_csr(sans, cn), NAME)


def test_server_and_identity_are_distinct() -> None:
    for cn in (True, False):
        raw = identity_csr(NAME, KEY, common_name=cn)
        csr = x509.load_pem_x509_csr(raw.encode())
        assert identity_name(csr) == NAME
        assert csr.is_signature_valid
        assert bool(csr.subject.get_attributes_for_oid(NameOID.COMMON_NAME)) == cn
        assert (
            ExtendedKeyUsageOID.CLIENT_AUTH
            in csr.extensions.get_extension_for_class(x509.ExtendedKeyUsage).value
        )
        validate_identity_csr(raw, NAME)
    server = server_csr(NAME.host, KEY)
    validate_server_csr(server, NAME.host)
    validate_server_csr(custom_csr([DNS, x509.DNSName("sibling.example.com")]), NAME.host)
    with pytest.raises(InvalidInput):
        validate_server_csr(server, "other.example")
    with pytest.raises(InvalidInput):
        validate_identity_csr(server, NAME)
    with pytest.raises(InvalidInput):
        validate_server_csr(server + server, NAME.host)
    with pytest.raises(InvalidInput):
        validate_server_csr(server + "private material", NAME.host)


def test_rsa_server_csr() -> None:
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    pem = server_csr(NAME.host, key)
    validate_server_csr(pem, NAME.host)
    csr = x509.load_pem_x509_csr(pem.encode())
    assert csr.public_key() == key.public_key()
    assert csr.extensions.get_extension_for_class(x509.KeyUsage).value.key_encipherment
    assert (
        ExtendedKeyUsageOID.SERVER_AUTH
        in csr.extensions.get_extension_for_class(x509.ExtendedKeyUsage).value
    )


def test_request_exclusivity_and_wire_aliases() -> None:
    raw = {
        "agentHost": NAME.host,
        "version": NAME.version,
        "agentDisplayName": "Example",
        "identityCsrPEM": identity_csr(NAME, KEY),
        "serverCsrPEM": server_csr(NAME.host, KEY),
        "endpoints": [
            {
                "protocol": "MCP",
                "agentUrl": f"https://{NAME.host}/mcp",
                "metaDataUrl": "https://example.com/card",
                "metaDataHash": "SHA256:" + "a" * 64,
            }
        ],
        "discoveryProfiles": ["ANS_TXT", "ANS_DNSAID"],
    }
    assert AgentRegistrationRequest.model_validate(raw).to_wire() == raw
    for key in ("version", "serverCsrPEM"):
        with pytest.raises(ValidationError):
            AgentRegistrationRequest.model_validate({k: v for k, v in raw.items() if k != key})
    changes: tuple[dict[str, object], ...] = (
        {"identityCertificatePEM": "not allowed"},
        {"identityCsrPEM": None},
        {"identityCsrPEM": ""},
        {"serverCertificatePEM": "both"},
        {"serverCertificateChainPEM": "chain only"},
        {"endpoints": []},
        {"discoveryProfiles": ["UNKNOWN"]},
        {"endpoints": [{"protocol": "MCP", "agentUrl": "https://bad.example/"}]},
        {"endpoints": [{"protocol": "A2A", "agentUrl": f"https://{NAME.host}/x"}] * 2},
    )
    for change in changes:
        with pytest.raises(ValidationError):
            AgentRegistrationRequest.model_validate({**raw, **change})


def test_server_byoc_and_canonical_profile_set() -> None:
    raw = {
        "agentHost": NAME.host,
        "version": NAME.version,
        "agentDisplayName": "Example",
        "endpoints": [{"protocol": "A2A", "agentUrl": "https://agent.example.com"}],
        "serverCertificatePEM": certificate(CALLER, "serverCertificate").public_bytes(PEM).decode(),
        "serverCertificateChainPEM": certificate(CALLER, "serverCA").public_bytes(PEM).decode(),
    }
    assert AgentRegistrationRequest.model_validate(raw).to_wire() == raw
    for values, expected in (
        ([], ["ANS_DNSAID"]),
        (["ANS_TXT", "ANS_DNSAID", "ANS_TXT"], ["ANS_TXT", "ANS_DNSAID"]),
    ):
        request = AgentRegistrationRequest.model_validate({**raw, "discoveryProfiles": values})
        assert request.to_wire()["discoveryProfiles"] == expected
    for bad in (
        {
            "identityCertificatePEM": certificate(CALLER, "identityCertificate")
            .public_bytes(PEM)
            .decode()
        },
        {
            "serverCertificatePEM": certificate(CALLEE, "serverCertificate")
            .public_bytes(PEM)
            .decode()
        },
        {"serverCertificateChainPEM": "not a chain"},
        {"serverCertificatePEM": "extra text" + str(raw["serverCertificatePEM"])},
    ):
        with pytest.raises(ValidationError):
            AgentRegistrationRequest.model_validate({**raw, **bad})


@pytest.mark.parametrize(
    "bad",
    [
        "http://agent.example.com/card",
        "https://a.example/unsafe%3Bvalue",
        "https://a.example/x%0A",
        "https://a.example/a b",
        "https://a.example/x;param",
    ],
)
def test_unsafe_metadata_locator(bad: str) -> None:
    with pytest.raises(ValidationError):
        AgentRegistrationRequest.model_validate(
            {
                "agentHost": NAME.host,
                "version": NAME.version,
                "agentDisplayName": "a",
                "serverCsrPEM": server_csr(NAME.host, KEY),
                "endpoints": [
                    {"protocol": "MCP", "agentUrl": "https://agent.example.com", "metaDataUrl": bad}
                ],
            }
        )
