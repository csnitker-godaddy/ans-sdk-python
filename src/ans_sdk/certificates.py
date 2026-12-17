"""PKCS#10 requests and certificate bindings. Private keys stay with the caller."""

from cryptography import x509
from cryptography.exceptions import UnsupportedAlgorithm
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, rsa
from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID

from .errors import InvalidInput
from .names import ANSName, canonical_host

SigningKey = ec.EllipticCurvePrivateKey | rsa.RSAPrivateKey
_PEM = serialization.Encoding.PEM


def server_csr(host: str, key: SigningKey) -> str:
    """Build a server CSR with the host DNS SAN and no URI SAN."""
    return _csr([x509.DNSName(canonical_host(host))], key, None, client=False)


def identity_csr(name: ANSName, key: SigningKey, *, common_name: bool = False) -> str:
    """Build an identity CSR. P-256 is required for subsequent Method B use."""
    return _csr(
        [x509.DNSName(name.host), x509.UniformResourceIdentifier(str(name))],
        key,
        name.host if common_name else None,
        client=True,
    )


def _csr(sans: list[x509.GeneralName], key: SigningKey, cn: str | None, *, client: bool) -> str:
    subject = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, cn)] if cn else [])
    request = (
        x509.CertificateSigningRequestBuilder()
        .subject_name(subject)
        .add_extension(x509.SubjectAlternativeName(sans), critical=not cn)
        .add_extension(
            x509.KeyUsage(
                digital_signature=True,
                content_commitment=False,
                key_encipherment=not client and isinstance(key, rsa.RSAPrivateKey),
                data_encipherment=False,
                key_agreement=False,
                key_cert_sign=False,
                crl_sign=False,
                encipher_only=False,
                decipher_only=False,
            ),
            critical=True,
        )
        .add_extension(
            x509.ExtendedKeyUsage(
                [ExtendedKeyUsageOID.CLIENT_AUTH if client else ExtendedKeyUsageOID.SERVER_AUTH]
            ),
            critical=False,
        )
        .sign(key, hashes.SHA256())
    )
    return request.public_bytes(_PEM).decode("ascii")


def _parse_csr(pem: str) -> x509.CertificateSigningRequest:
    try:
        data = pem.encode("ascii")
        request = x509.load_pem_x509_csr(data)
        if (
            b"".join(data.split()) != b"".join(request.public_bytes(_PEM).split())
            or not request.is_signature_valid
        ):
            raise InvalidInput("expected one signed PKCS#10 request")
        return request
    except (ValueError, UnsupportedAlgorithm) as exc:
        raise InvalidInput("invalid CSR or self-signature") from exc


def _sans(obj: x509.Certificate | x509.CertificateSigningRequest) -> x509.SubjectAlternativeName:
    try:
        return obj.extensions.get_extension_for_class(x509.SubjectAlternativeName).value
    except (x509.ExtensionNotFound, x509.DuplicateExtension, ValueError) as exc:
        raise InvalidInput("missing or malformed SAN extension") from exc


def identity_name(obj: x509.Certificate | x509.CertificateSigningRequest) -> ANSName:
    """Extract the single, consistent ANS-2 identity binding."""
    sans = _sans(obj)
    uris = sans.get_values_for_type(x509.UniformResourceIdentifier)
    dns = sans.get_values_for_type(x509.DNSName)
    if len(uris) != 1 or len(dns) != 1 or len(sans) != 2:
        raise InvalidInput("expected one ANS URI SAN and one DNS SAN")
    name = ANSName.parse(uris[0])
    if dns[0].lower() != name.host:
        raise InvalidInput("identity DNS SAN disagrees with URI SAN")
    names = obj.subject.get_attributes_for_oid(NameOID.COMMON_NAME)
    if len(names) > 1 or (names and str(names[0].value).lower() != name.host):
        raise InvalidInput("identity Common Name disagrees with URI SAN")
    return name


def validate_identity_csr(pem: str, name: ANSName) -> None:
    if identity_name(_parse_csr(pem)) != name:
        raise InvalidInput("identity CSR does not match registration ANSName")


def validate_server_csr(pem: str, host: str) -> None:
    dns = _sans(_parse_csr(pem)).get_values_for_type(x509.DNSName)
    if canonical_host(host) not in {d.lower() for d in dns}:
        raise InvalidInput("server CSR requires the host DNS SAN")


def check_server_name(cert: x509.Certificate, host: str) -> None:
    """Match a DNS SAN, including a complete leftmost wildcard. TLS verifies the chain."""
    host = canonical_host(host)
    wildcard = "*." + host.partition(".")[2]
    for dns in _sans(cert).get_values_for_type(x509.DNSName):
        if dns.lower() == host or (host.count(".") >= 2 and dns.lower() == wildcard):
            return
    raise InvalidInput("server certificate DNS SAN does not match host")


def validate_byoc(pem: str, chain: str | None, host: str) -> None:
    cert = x509.load_pem_x509_certificate(pem.encode("ascii"))
    if "".join(cert.public_bytes(_PEM).decode().split()) != "".join(pem.split()):
        raise InvalidInput("expected exactly one server certificate")
    check_server_name(cert, host)
    if chain is not None:
        certs = x509.load_pem_x509_certificates(chain.encode("ascii"))
        canonical = b"".join(c.public_bytes(_PEM) for c in certs).decode()
        if not certs or "".join(canonical.split()) != "".join(chain.split()):
            raise InvalidInput("expected a PEM certificate chain")
