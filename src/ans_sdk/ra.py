"""Owner-scoped V2 registration and lifecycle management."""

from collections.abc import AsyncIterator, Awaitable, Callable, Sequence
from typing import TypeVar, get_args
from uuid import UUID

import httpx
from pydantic import ValidationError

from . import models as m
from ._http import Client, Params, resource_id
from .certificates import validate_identity_csr, validate_server_csr
from .errors import APIError, DNSVerificationError, InvalidInput, ProtocolError
from .models import AgentRegistrationRequest, RegistrationPending
from .names import ANSName

_AGENTS = "/v2/ans/agents"
_IDENTITIES = "/v2/ans/identities"


def _page_params(limit: int | None, cursor: str | None) -> Params:
    params: Params = []
    if limit is not None:
        if type(limit) is not int or not 1 <= limit <= 100:
            raise InvalidInput("limit must be between 1 and 100")
        params.append(("limit", str(limit)))
    if cursor is not None:
        params.append(("cursor", cursor))
    return params


def _agent(agent_id: UUID | str) -> str:
    return f"{_AGENTS}/{resource_id(agent_id)}"


def _identity(identity_id: UUID | str) -> str:
    return f"{_IDENTITIES}/{resource_id(identity_id)}"


T = TypeVar("T")


async def _paginate(
    fetch: Callable[[str | None], Awaitable[m.Page[T]]], cursor: str | None
) -> AsyncIterator[T]:
    seen = set()
    while True:
        seen.add(cursor)
        page = await fetch(cursor)
        for item in page.items:
            yield item
        if not page.has_more:
            return
        cursor = page.next_cursor
        if not cursor or cursor in seen:
            raise ProtocolError("missing or repeated nextCursor")


class RAClient(Client):
    def __init__(
        self,
        origin: str,
        *,
        token: str,
        transport: httpx.AsyncBaseTransport | None = None,
        timeout: float = 10.0,
    ) -> None:
        if not token or not token.isascii() or not token.isprintable() or " " in token:
            raise InvalidInput("expected a bearer token")
        super().__init__(origin, transport=transport, timeout=timeout)
        self._http.headers["Authorization"] = f"Bearer {token}"

    async def register_agent(self, request: AgentRegistrationRequest) -> RegistrationPending:
        result = await self._json("POST", _AGENTS, RegistrationPending, body=request)
        try:
            registered = ANSName.parse(result.ans_name)
        except InvalidInput as exc:
            raise ProtocolError("RA returned an invalid ANSName") from exc
        if registered != request.name:
            raise ProtocolError("RA returned a different ANSName")
        return result

    async def get_agent(self, agent_id: UUID | str) -> m.AgentDetails:
        return await self._json("GET", _agent(agent_id), m.AgentDetails)

    async def list_agents(
        self,
        *,
        statuses: Sequence[m.AgentFilter] = (),
        agent_host: str | None = None,
        limit: int | None = None,
        cursor: str | None = None,
    ) -> m.Page[m.AgentListItem]:
        params = _page_params(limit, cursor)
        for status in statuses:
            if status not in get_args(m.AgentFilter):
                raise InvalidInput("invalid agent lifecycle filter")
            params.append(("status", status))
        if agent_host is not None:
            params.append(("agentHost", agent_host))
        return await self._json("GET", _AGENTS, m.Page[m.AgentListItem], params=params)

    def iter_agents(
        self,
        *,
        statuses: Sequence[m.AgentFilter] = (),
        agent_host: str | None = None,
        limit: int | None = None,
        cursor: str | None = None,
    ) -> AsyncIterator[m.AgentListItem]:
        return _paginate(
            lambda c: self.list_agents(
                statuses=statuses, agent_host=agent_host, limit=limit, cursor=c
            ),
            cursor,
        )

    async def verify_acme(self, agent_id: UUID | str) -> m.AgentStatus:
        return await self._json("POST", f"{_agent(agent_id)}/verify-acme", m.AgentStatus)

    async def verify_dns(self, agent_id: UUID | str) -> m.AgentStatus:
        try:
            return await self._json("POST", f"{_agent(agent_id)}/verify-dns", m.AgentStatus)
        except APIError as exc:
            if exc.status_code != 422 or exc.body.get("status") != "ERROR":
                raise
            try:
                details = m.DNSVerificationFailure.model_validate(exc.body, by_name=False)
            except ValidationError:
                raise exc from None
            raise DNSVerificationError(exc, details) from exc

    async def revoke_agent(
        self, agent_id: UUID | str, request: m.AgentRevocationRequest
    ) -> m.AgentRevocationResponse:
        return await self._json(
            "POST", f"{_agent(agent_id)}/revoke", m.AgentRevocationResponse, body=request
        )

    async def get_server_certificates(self, agent_id: UUID | str) -> list[m.Certificate]:
        return await self._json(
            "GET", f"{_agent(agent_id)}/certificates/server", list[m.Certificate]
        )

    async def get_identity_certificates(self, agent_id: UUID | str) -> list[m.IdentityCertificate]:
        return await self._json(
            "GET", f"{_agent(agent_id)}/certificates/identity", list[m.IdentityCertificate]
        )

    async def submit_server_csr(
        self, agent_id: UUID | str, csr_pem: str, *, host: str
    ) -> m.CSRSubmission:
        validate_server_csr(csr_pem, host)
        return await self._json(
            "POST",
            f"{_agent(agent_id)}/certificates/server",
            m.CSRSubmission,
            body=m.CSRSubmissionRequest(csr_pem=csr_pem),
        )

    async def submit_identity_csr(
        self, agent_id: UUID | str, csr_pem: str, *, name: ANSName
    ) -> m.CSRSubmission:
        """Rotate the identity certificate of an identity-bearing registration."""
        validate_identity_csr(csr_pem, name)
        return await self._json(
            "POST",
            f"{_agent(agent_id)}/certificates/identity",
            m.CSRSubmission,
            body=m.CSRSubmissionRequest(csr_pem=csr_pem),
        )

    async def get_csr_status(self, agent_id: UUID | str, csr_id: UUID | str) -> m.CSRStatus:
        return await self._json(
            "GET", f"{_agent(agent_id)}/csrs/{resource_id(csr_id)}/status", m.CSRStatus
        )

    async def submit_server_renewal(
        self, agent_id: UUID | str, request: m.ServerCertificateRenewalRequest, *, host: str
    ) -> m.Renewal:
        request.validate_host(host)
        return await self._json(
            "POST", f"{_agent(agent_id)}/certificates/server/renewal", m.Renewal, body=request
        )

    async def get_server_renewal(self, agent_id: UUID | str) -> m.Renewal:
        return await self._json("GET", f"{_agent(agent_id)}/certificates/server/renewal", m.Renewal)

    async def cancel_server_renewal(self, agent_id: UUID | str) -> None:
        await self._request("DELETE", f"{_agent(agent_id)}/certificates/server/renewal")

    async def verify_renewal_acme(self, agent_id: UUID | str) -> m.RenewalVerification:
        return await self._json(
            "POST",
            f"{_agent(agent_id)}/certificates/server/renewal/verify-acme",
            m.RenewalVerification,
        )

    async def register_identity(self, value: str) -> m.IdentityChallenge:
        return await self._json(
            "POST",
            _IDENTITIES,
            m.IdentityChallenge,
            body=m.IdentityRegistrationRequest(value=value),
        )

    async def list_identities(
        self, *, limit: int | None = None, cursor: str | None = None
    ) -> m.Page[m.IdentityDetails]:
        return await self._json(
            "GET", _IDENTITIES, m.Page[m.IdentityDetails], params=_page_params(limit, cursor)
        )

    def iter_identities(
        self, *, limit: int | None = None, cursor: str | None = None
    ) -> AsyncIterator[m.IdentityDetails]:
        return _paginate(lambda c: self.list_identities(limit=limit, cursor=c), cursor)

    async def get_identity(self, identity_id: UUID | str) -> m.IdentityDetails:
        return await self._json("GET", _identity(identity_id), m.IdentityDetails)

    async def rotate_identity(self, identity_id: UUID | str, value: str) -> m.IdentityChallenge:
        return await self._json(
            "PUT",
            _identity(identity_id),
            m.IdentityChallenge,
            body=m.IdentityRegistrationRequest(value=value),
        )

    async def verify_identity_control(
        self, identity_id: UUID | str, request: m.VerifyControlRequest
    ) -> m.IdentityDetails:
        return await self._json(
            "POST", f"{_identity(identity_id)}/verify-control", m.IdentityDetails, body=request
        )

    async def revoke_identity(self, identity_id: UUID | str) -> m.IdentityDetails:
        return await self._json("POST", f"{_identity(identity_id)}/revoke", m.IdentityDetails)

    async def link_identity_agents(
        self, identity_id: UUID | str, agent_ids: Sequence[UUID]
    ) -> m.IdentityLinkResponse:
        return await self._json(
            "POST",
            f"{_identity(identity_id)}/links",
            m.IdentityLinkResponse,
            body=m.IdentityLinkRequest(agent_ids=tuple(agent_ids)),
        )

    async def unlink_identity_agent(self, identity_id: UUID | str, agent_id: UUID | str) -> None:
        await self._request("DELETE", f"{_identity(identity_id)}/links/{resource_id(agent_id)}")
