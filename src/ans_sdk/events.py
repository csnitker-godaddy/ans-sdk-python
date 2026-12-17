"""Public TL wire types. Preserve signed timestamps and versions as received."""

from datetime import datetime
from typing import Any, Generic, Literal, Self, TypeVar
from uuid import UUID

from pydantic import Field, model_validator

from .errors import VerificationError
from .models import WireModel
from .names import ANSName


class AgentInfo(WireModel):
    host: str
    version: str
    name: str | None = None
    provider_id: str | None = None


class CertEvidence(WireModel):
    fingerprint: str
    type: str
    not_after: str | None = None


class SealedRecord(WireModel):
    name: str
    type: str
    data: str
    dnssec_verified: bool | None = None


class Attestations(WireModel):
    domain_validation: str | None = None
    metadata_hashes: dict[str, str] | None = None
    dns_records_provisioned: tuple[SealedRecord, ...] | dict[str, str] | None = None
    server_certs: tuple[CertEvidence, ...] | None = None
    identity_certs: tuple[CertEvidence, ...] | None = None
    valid_server_certs: tuple[CertEvidence, ...] | None = None
    valid_identity_certs: tuple[CertEvidence, ...] | None = None
    server_cert: CertEvidence | None = None
    identity_cert: CertEvidence | None = None

    def certificates(self, schema: str, *, identity: bool) -> tuple[CertEvidence, ...]:
        if schema == "V2":
            return (self.identity_certs if identity else self.server_certs) or ()
        if schema != "V1":
            raise VerificationError("unsupported badge schema")
        group = self.valid_identity_certs if identity else self.valid_server_certs
        if group is not None:
            return group
        field = "valid_identity_certs" if identity else "valid_server_certs"
        if field in self.model_fields_set:
            raise VerificationError("null V1 certificate array")
        singleton = self.identity_cert if identity else self.server_cert
        return (singleton,) if singleton else ()


class AgentEvent(WireModel):
    ans_id: UUID
    ans_name: str
    event_type: str
    agent: AgentInfo
    ra_id: str
    timestamp: str
    issued_at: str | None = None
    expires_at: str | None = None
    attestations: Attestations | None = None
    renewal_status: str | None = None
    revocation_reason_code: str | None = None
    revoked_at: str | None = None

    @property
    def name(self) -> ANSName:
        try:
            name = ANSName.parse(self.ans_name)
        except ValueError as exc:
            raise VerificationError("invalid sealed ANSName") from exc
        if self.agent.host.lower() != name.host or self.agent.version not in (
            name.version,
            f"v{name.version}",
        ):
            raise VerificationError("sealed agent host or version disagrees with ANSName")
        return name


class ProvenKey(WireModel):
    verification_method: dict[str, Any]
    signed_proof: str
    proof_encoding: str | None = None
    signing_input: str | None = None


class IdentityEvent(WireModel):
    identity_id: UUID
    event_type: Literal[
        "IDENTITY_VERIFIED",
        "IDENTITY_UPDATED",
        "IDENTITY_REVOKED",
        "IDENTITY_LINKED",
        "IDENTITY_UNLINKED",
    ]
    kind: str
    value: str
    timestamp: str
    ra_id: str | None = None
    provider_id: str | None = None
    proof_method: str | None = None
    keys: tuple[ProvenKey, ...] | None = None
    previous_value: str | None = None
    ans_ids: tuple[UUID, ...] | None = None
    verified_at: str | None = None
    revoked_at: str | None = None


E = TypeVar("E", AgentEvent, IdentityEvent)


class Producer(WireModel, Generic[E]):
    event: E
    key_id: str
    signature: str


class Payload(WireModel, Generic[E]):
    log_id: UUID
    producer: Producer[E]


class Envelope(WireModel, Generic[E]):
    schema_version: Literal["V1", "V2"]
    payload: Payload[E]
    signature: str
    status: str | None = None


class MerkleProof(WireModel):
    leaf_index: int
    tree_size: int
    leaf_hash: str
    root_hash: str
    path: tuple[str, ...] = ()
    tree_version: int | None = None

    @model_validator(mode="after")
    def check_path(self) -> Self:
        if not 0 <= self.leaf_index < self.tree_size:
            raise ValueError("invalid Merkle leaf position")
        if bool(self.path) != (self.tree_size > 1):
            raise ValueError("only a single-leaf tree has an empty path")
        return self


class LinkedIdentityView(WireModel):
    identity_id: UUID
    kind: str
    value: str
    identity_status: str
    keys: tuple[dict[str, Any], ...] | None = None
    keys_log_id: UUID | None = None
    linked_at: str | None = None
    link_log_id: UUID | None = None


class LinkedAgentView(WireModel):
    ans_id: UUID
    linked_at: str | None = None
    agent_status: str | None = None


class LinkedIdentities(WireModel):
    identities: tuple[LinkedIdentityView, ...]
    total: int


class LinkedAgents(WireModel):
    agents: tuple[LinkedAgentView, ...]
    total: int


class Badge(Envelope[AgentEvent]):
    status: str = Field(...)
    merkle_proof: MerkleProof | None = None
    identities: tuple[LinkedIdentityView, ...] | None = None
    identities_total: int | None = None
    identities_unavailable: bool | None = None


class IdentityBadge(Envelope[IdentityEvent]):
    status: str = Field(...)
    merkle_proof: MerkleProof | None = None
    keys: tuple[dict[str, Any], ...] | None = None
    keys_log_id: UUID | None = None


B = TypeVar("B", Badge, IdentityBadge)


class Audit(WireModel, Generic[B]):
    records: tuple[B, ...]


class CheckpointSignature(WireModel):
    signer_name: str
    signature_type: str
    algorithm: str
    raw_signature: str
    key_hash: str | None = None
    kms_key_id: str | None = None
    jws_header: object = None
    jws_payload: object = None
    jws_signature: str | None = None
    timestamp: str | None = None
    valid: bool | None = None


class Checkpoint(WireModel):
    log_size: int
    root_hash: str
    origin_name: str
    checkpoint_format: str
    checkpoint_text: str
    created_at: datetime
    signatures: tuple[CheckpointSignature, ...]
    tree_height: int | None = None
    public_key_pem: str | None = None


class Pagination(WireModel):
    total: int
    next_offset: int | None = None


class CheckpointHistory(WireModel):
    checkpoints: tuple[Checkpoint, ...]
    pagination: Pagination
