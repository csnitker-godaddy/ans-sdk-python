import json
from uuid import UUID

import httpx
import pytest
from cryptography.hazmat.primitives.asymmetric import ec

from ans_sdk import AgentEndpoint, AgentRegistrationRequest, ANSName, RAClient, server_csr
from ans_sdk.errors import InvalidInput

HOST = "agent.example.com"
NAME = "ans://v1.2.3.agent.example.com"
ID = UUID("550e8400-e29b-41d4-a716-446655440000")


def test_name() -> None:
    assert ANSName.parse(NAME) == ANSName(HOST, "1.2.3")
    with pytest.raises(InvalidInput):
        ANSName.parse("ans://agent.example.com")


async def test_register_without_identity() -> None:
    csr = server_csr(HOST, ec.derive_private_key(42, ec.SECP256R1()))
    request = AgentRegistrationRequest(
        agent_display_name="Example",
        version="1.2.3",
        agent_host=HOST,
        endpoints=(AgentEndpoint(protocol="MCP", agent_url="https://agent.example.com/mcp"),),
        server_csr_pem=csr,
    )

    def handler(req: httpx.Request) -> httpx.Response:
        assert req.method == "POST"
        assert str(req.url) == "https://ra.example/v2/ans/agents"
        assert req.headers["Authorization"] == "Bearer test-token"
        wire = json.loads(req.content)
        assert "identityCsrPEM" not in wire
        assert wire == {
            "agentDisplayName": "Example",
            "version": "1.2.3",
            "agentHost": HOST,
            "endpoints": [{"protocol": "MCP", "agentUrl": "https://agent.example.com/mcp"}],
            "serverCsrPEM": csr,
        }
        return httpx.Response(
            202,
            json={
                "agentId": str(ID),
                "ansName": NAME,
                "status": "PENDING_VALIDATION",
                "nextSteps": [{"action": "CONFIGURE_DNS"}],
                "challenges": [{"type": "DNS_01", "token": "opaque"}],
            },
        )

    async with RAClient(
        "https://ra.example", token="test-token", transport=httpx.MockTransport(handler)
    ) as client:
        result = await client.register_agent(request)
    assert result.agent_id == ID
    assert result.next_steps[0].action == "CONFIGURE_DNS"
    assert result.challenges and result.challenges[0].token == "opaque"
    assert result.status == "PENDING_VALIDATION"
