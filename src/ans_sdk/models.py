"""Typed RA wire models. Use to_wire() to keep absent fields absent."""

from datetime import datetime
from typing import Annotated, Any, Generic, Literal, Self, TypeVar
from urllib.parse import unquote, urlsplit
from uuid import UUID

from pydantic import BaseModel, ConfigDict, Field, field_validator, model_validator
from pydantic.alias_generators import to_camel

from .certificates import validate_byoc, validate_identity_csr, validate_server_csr
from .names import ANSName, canonical_host

Protocol = Literal["A2A", "MCP", "HTTP-API"]
Transport = Literal["STREAMABLE-HTTP", "SSE", "JSON-RPC", "GRPC", "REST", "HTTP"]
DiscoveryProfile = Literal["ANS_DNSAID", "ANS_TXT"]


class WireModel(BaseModel):
    model_config = ConfigDict(
        alias_generator=to_camel, validate_by_name=True, frozen=True, extra="allow"
    )

    def to_wire(self) -> dict[str, Any]:
        return self.model_dump(mode="json", by_alias=True, exclude_unset=True)


class Request(WireModel):
    model_config = ConfigDict(extra="forbid")

    @model_validator(mode="after")
    def _non_nullable(self) -> Self:
        for field in self.model_fields_set:
            if getattr(self, field) is None:
                raise ValueError(f"omit {field} instead of sending null")
        return self


class AgentFunction(Request):
    id: str = Field(max_length=64)
    name: str = Field(max_length=64)
    tags: tuple[Annotated[str, Field(max_length=20)], ...] = Field(default=(), max_length=5)


def validate_metadata_url(value: str) -> None:
    url = urlsplit(value)
    if (
        len(value) > 2048
        or url.scheme != "https"
        or not url.hostname
        or url.username is not None
        or url.port == 0
    ):
        raise ValueError("expected HTTPS metadata URL")
    for char in value + unquote(url.path):
        if not "!" <= char <= "~" or char in '";\\':
            raise ValueError("unsafe SVCB metadata URL")


class AgentEndpoint(Request):
    protocol: Protocol
    agent_url: str
    metadata_url: str | None = Field(None, alias="metaDataUrl")
    metadata_hash: str | None = Field(None, alias="metaDataHash", pattern="^SHA256:[a-f0-9]{64}$")
    documentation_url: str | None = None
    functions: tuple[AgentFunction, ...] = ()
    transports: tuple[Transport, ...] = ()


class _ServerSource(Request):
    server_csr_pem: str | None = Field(None, alias="serverCsrPEM")
    server_certificate_pem: str | None = Field(None, alias="serverCertificatePEM")
    server_certificate_chain_pem: str | None = Field(None, alias="serverCertificateChainPEM")

    @model_validator(mode="after")
    def _one_source(self) -> Self:
        if (self.server_csr_pem is None) == (self.server_certificate_pem is None):
            raise ValueError("supply exactly one server CSR or server certificate")
        if self.server_certificate_chain_pem is not None and self.server_certificate_pem is None:
            raise ValueError("a certificate chain requires a BYOC leaf")
        return self

    def validate_host(self, host: str) -> None:
        if self.server_csr_pem is not None:
            validate_server_csr(self.server_csr_pem, host)
        elif self.server_certificate_pem is not None:
            validate_byoc(self.server_certificate_pem, self.server_certificate_chain_pem, host)


class ServerCertificateRenewalRequest(_ServerSource):
    """Exactly one CSR or BYOC server source."""


class AgentRegistrationRequest(_ServerSource):
    agent_display_name: str = Field(min_length=1, max_length=64)
    agent_description: str | None = Field(None, max_length=150)
    version: str
    agent_host: str
    endpoints: tuple[AgentEndpoint, ...] = Field(min_length=1)
    discovery_profiles: tuple[DiscoveryProfile, ...] = ("ANS_DNSAID",)
    identity_csr_pem: str | None = Field(None, alias="identityCsrPEM")

    @property
    def name(self) -> ANSName:
        return ANSName(self.agent_host, self.version)

    @field_validator("agent_host")
    @classmethod
    def _host(cls, value: str) -> str:
        return canonical_host(value)

    @field_validator("discovery_profiles")
    @classmethod
    def _profiles(cls, values: tuple[DiscoveryProfile, ...]) -> tuple[DiscoveryProfile, ...]:
        return tuple(dict.fromkeys(values)) or ("ANS_DNSAID",)

    @model_validator(mode="after")
    def _registration(self) -> Self:
        name = self.name
        if len({endpoint.protocol for endpoint in self.endpoints}) != len(self.endpoints):
            raise ValueError("duplicate protocol")
        for endpoint in self.endpoints:
            url = urlsplit(endpoint.agent_url)
            if url.port == 0 or any(c.isspace() or c == "\\" for c in endpoint.agent_url):
                raise ValueError("invalid endpoint URL or port")
            if "ANS_DNSAID" in self.discovery_profiles:
                if endpoint.metadata_url is not None:
                    validate_metadata_url(endpoint.metadata_url)
                elif endpoint.metadata_hash is not None:
                    raise ValueError("metaDataHash requires metaDataUrl")
            if not url.scheme or url.username is not None or url.hostname != name.host:
                raise ValueError("agentUrl must use the registered host")
        self.validate_host(name.host)
        if self.identity_csr_pem is not None:
            validate_identity_csr(self.identity_csr_pem, name)
        return self


class Link(WireModel):
    rel: str
    href: str


class NextStep(WireModel):
    action: str | None = None
    description: str | None = None
    endpoint: str | None = None
    estimated_time_minutes: int | None = None


class DNSRecord(WireModel):
    name: str
    type: str
    value: str
    priority: int | None = None
    ttl: int | None = None
    purpose: str | None = None
    required: bool | None = None


class IncorrectRecord(WireModel):
    record: DNSRecord
    found: str
    expected: str


class DNSVerificationFailure(WireModel):
    status: Literal["ERROR"]
    missing_records: tuple[DNSRecord, ...] = ()
    incorrect_records: tuple[IncorrectRecord, ...] = ()


class ChallengeRecord(WireModel):
    name: str | None = None
    type: str | None = None
    value: str | None = None


class ChallengeInfo(WireModel):
    type: str | None = None
    token: str | None = None
    key_authorization: str | None = None
    dns_record: ChallengeRecord | None = None
    http_path: str | None = None
    expires_at: datetime | None = None


class RegistrationPending(WireModel):
    agent_id: UUID
    ans_name: str
    status: Literal["PENDING_VALIDATION", "PENDING_CERTS", "PENDING_DNS"]
    next_steps: tuple[NextStep, ...]
    challenges: tuple[ChallengeInfo, ...] | None = None
    dns_records: tuple[DNSRecord, ...] | None = None
    expires_at: datetime | None = None
    links: tuple[Link, ...] | None = None


AgentFilter = Literal["PENDING_DNS", "ACTIVE", "DEPRECATED", "REVOKED", "ALL"]
RevocationReason = Literal[
    "KEY_COMPROMISE",
    "CESSATION_OF_OPERATION",
    "AFFILIATION_CHANGED",
    "SUPERSEDED",
    "CERTIFICATE_HOLD",
    "PRIVILEGE_WITHDRAWN",
    "AA_COMPROMISE",
]


class LinkedIdentity(WireModel):
    identity_id: UUID
    kind: str
    value: str
    identity_status: str | None = None
    linked_at: datetime | None = None


class _Agent(WireModel):
    agent_id: UUID
    ans_name: str
    agent_host: str
    version: str
    agent_display_name: str
    agent_description: str | None = None
    endpoints: tuple[AgentEndpoint, ...]
    registration_timestamp: datetime | None = None
    links: tuple[Link, ...] | None
    identities: tuple[LinkedIdentity, ...] | None = None


class AgentListItem(_Agent):
    status: str
    ttl: int | None = None


class AgentDetails(_Agent):
    agent_status: str
    last_renewal_timestamp: datetime | None = None
    registration_pending: RegistrationPending | None = None


T = TypeVar("T")


class Page(WireModel, Generic[T]):
    items: tuple[T, ...]
    returned_count: int
    limit: int
    next_cursor: str | None = None
    has_more: bool


class AgentStatus(WireModel):
    status: str | None = None
    phase: str | None = None
    completed_steps: tuple[str, ...] | None = None
    pending_steps: tuple[str, ...] | None = None
    created_at: datetime | None = None
    updated_at: datetime | None = None
    expires_at: datetime | None = None


class AgentRevocationRequest(Request):
    reason: RevocationReason
    comments: str | None = Field(None, max_length=200)


class AgentRevocationResponse(WireModel):
    agent_id: UUID
    ans_name: str
    status: str
    revoked_at: datetime
    reason: RevocationReason
    dns_records_to_remove: tuple[DNSRecord, ...] | None = None
    links: tuple[Link, ...] | None


class Certificate(WireModel):
    csr_id: UUID | None = None
    certificate_pem: str = Field(alias="certificatePEM")
    certificate_valid_from: datetime
    certificate_valid_to: datetime
    certificate_subject: str | None = None
    certificate_issuer: str | None = None
    certificate_serial_number: str | None = None
    chain_pem: str | None = Field(None, alias="chainPEM")
    certificate_public_key_algorithm: str | None = None
    certificate_signature_algorithm: str | None = None

    @field_validator("csr_id")
    @classmethod
    def _csr_id(cls, value: UUID | None) -> UUID:
        if value is None:
            raise ValueError("csrId may be absent on server records but cannot be null")
        return value


class IdentityCertificate(Certificate):
    csr_id: UUID = Field(...)


class CSRSubmissionRequest(Request):
    csr_pem: str = Field(alias="csrPEM")


class CSRSubmission(WireModel):
    csr_id: UUID
    message: str | None = None


class CSRStatus(WireModel):
    csr_id: UUID
    type: str
    status: str
    submitted_at: datetime
    updated_at: datetime
    failure_reason: str | None = None


class RenewalChallenges(WireModel):
    dns01: ChallengeInfo | None = None
    http01: ChallengeInfo | None = None


class RenewalVerification(WireModel):
    status: str
    csr_id: UUID | None = None
    tlsa_dns_record: DNSRecord | None = None
    next_step: NextStep


class Renewal(RenewalVerification):
    renewal_type: str
    challenges: RenewalChallenges | None = None
    expires_at: datetime
    failure_reason: str | None = None
    links: tuple[Link, ...] | None = None


class IdentityRegistrationRequest(Request):
    value: str = Field(min_length=1)


class IdentityProofChallenge(WireModel):
    kid: str | None = None
    signing_input: str


class IdentityChallenge(WireModel):
    identity_id: UUID
    kind: str
    value: str
    status: str
    nonce: str
    expires_at: datetime
    challenges: tuple[IdentityProofChallenge, ...]


class EthSignature(Request):
    encoding: Literal["eip191", "eip712"]
    signature: str = Field(pattern="^0x([0-9a-fA-F]{2})*$")


class VerifyControlRequest(Request):
    signed_proofs: tuple[str, ...] | None = Field(None, min_length=1, max_length=16)
    eth_signature: EthSignature | None = None

    @model_validator(mode="after")
    def _proof_type(self) -> Self:
        if (self.signed_proofs is None) == (self.eth_signature is None):
            raise ValueError("supply signedProofs or ethSignature")
        return self


class LinkedAgent(WireModel):
    agent_id: UUID
    linked_at: datetime | None = None


class IdentityDetails(WireModel):
    identity_id: UUID
    kind: str
    value: str
    status: str
    created_at: datetime
    proof_method: str | None = None
    pending_value: str | None = None
    verified_at: datetime | None = None
    linked_agents: tuple[LinkedAgent, ...] | None = None


class IdentityLinkRequest(Request):
    agent_ids: tuple[UUID, ...] = Field(min_length=1, max_length=256)


class IdentityLinkResponse(WireModel):
    linked: int
