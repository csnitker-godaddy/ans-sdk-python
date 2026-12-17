"""Run a server-only registration against a local HTTP mock."""

import asyncio
import json

import httpx
from cryptography.hazmat.primitives.asymmetric import ec

from ans_sdk import AgentEndpoint, AgentRegistrationRequest, RAClient, server_csr


def pending(request: httpx.Request) -> httpx.Response:
    body = json.loads(request.content)
    assert request.method == "POST" and request.url.path == "/v2/ans/agents"
    assert "identityCsrPEM" not in body
    return httpx.Response(
        202,
        json={
            "agentId": "550e8400-e29b-41d4-a716-446655440000",
            "ansName": f"ans://v{body['version']}.{body['agentHost']}",
            "status": "PENDING_VALIDATION",
            "nextSteps": [{"action": "CONFIGURE_DNS"}],
        },
    )


async def main() -> None:
    host = "agent.example.com"
    key = ec.generate_private_key(ec.SECP256R1())
    registration = AgentRegistrationRequest(
        agent_host=host,
        version="1.2.3",
        agent_display_name="Example",
        endpoints=(AgentEndpoint(protocol="MCP", agent_url=f"https://{host}/mcp"),),
        server_csr_pem=server_csr(host, key),
    )
    async with RAClient(
        "https://ra.example", token="example", transport=httpx.MockTransport(pending)
    ) as ra:
        result = await ra.register_agent(registration)
    print(result.ans_name, result.status, result.next_steps[0].action)


if __name__ == "__main__":
    asyncio.run(main())
