# Agent Name Service Python SDK

A typed, native Python 3.11+ SDK for [ANS `spec-v0.1`](https://github.com/agentnameservice/ans-spec/tree/spec-v0.1) at [`db5454c`](https://github.com/agentnameservice/ans-spec/commit/db5454c891a37b59ccb3e50bd59e8973db2c9ccf). The package provides async owner operations, DNS discovery, public Transparency Log reads, offline proof verification and HTTPS peer authentication. See [Protocol decisions](SPEC.md) for discrepancies in the tag.

## Install for testing

This repository is a development build for integration testing. Install it from GitHub and import it as `ans_sdk`. For repeatable tests, replace `main` with the full commit SHA.

```sh
python -m pip install "ans-sdk-python @ git+https://github.com/csnitker-godaddy/ans-sdk-python.git@main"
```

For ODIS, use ANS Method B profile 1 with a versioned registration. The SDK targets `spec-v0.1` and rejects profile 2 proofs.

To run the offline examples from a checkout, install the local package in a virtual environment.

```sh
python3 -m venv .venv
source .venv/bin/activate
python -m pip install .
python -I examples/register.py
python -I examples/verify.py
```

[Registration](examples/register.py) creates a P-256 server CSR, posts to a mocked RA and decodes `PENDING_VALIDATION`. [Verification](examples/verify.py) checks a signed receipt, status token and checkpoint against a fixed clock, verifies an empty POST and rejects replay. The example keys are public test keys.

## Register and manage an agent

Configure HTTPS origins without API prefixes. `RAClient` owns its connection pool and sends the configured bearer token only to the RA. `LogClient` owns a separate, unauthenticated pool. Both support `async with` and `await client.aclose()`. Neither follows redirects. Applications own their private keys.

```python
from cryptography.hazmat.primitives.asymmetric import ec
from ans_sdk import ANSName, AgentEndpoint, AgentRegistrationRequest, RAClient, server_csr

async def register(origin: str, token: str, key: ec.EllipticCurvePrivateKey):
    name = ANSName.parse("ans://v1.2.3.agent.example.com")
    request = AgentRegistrationRequest(
        agent_display_name="Example",
        agent_host=name.host,
        version=name.version,
        endpoints=(AgentEndpoint(protocol="MCP", agent_url=f"https://{name.host}/mcp"),),
        server_csr_pem=server_csr(name.host, key),
    )
    async with RAClient(origin, token=token) as ra:
        return await ra.register_agent(request)
```

To enable caller authentication, include `identity_csr_pem=identity_csr(name, identity_key)` at registration. Use a separate P-256 key for DPoP. Omitting the Identity CSR is permanent for that registration. A version change requires a new registration. Only the server certificate may use BYOC, with `server_certificate_pem` and optional `server_certificate_chain_pem` in place of `server_csr_pem`. The RA and TLS stack handle issuance, trust and domain control.

| Task | Async methods |
| --- | --- |
| Owner inventory | `get_agent`, `list_agents`, `iter_agents` |
| Activate | `register_agent`, `verify_acme`, `verify_dns` |
| Certificates | `get_server_certificates`, `get_identity_certificates`, `submit_server_csr`, `submit_identity_csr`, `get_csr_status` |
| Server renewal | `submit_server_renewal`, `get_server_renewal`, `verify_renewal_acme`, `cancel_server_renewal` |
| Revoke | `revoke_agent` |
| Verified Identities | `register_identity`, `list_identities`, `iter_identities`, `get_identity`, `rotate_identity`, `verify_identity_control`, `revoke_identity`, `link_identity_agents`, `unlink_identity_agent` |

Follow the returned challenges and next steps. Publish the RA-provided records before `verify_dns`. A pending response may require polling or another validation call. During rotation, confirm the replacement is covered by live log evidence before switching. On revocation use the returned `dns_records_to_remove`. The SDK never modifies a DNS zone. Owner listing is private and cursor-based. Use `async for item in ra.iter_agents(statuses=["ACTIVE"])` to preserve opaque cursors across pages.

Request and response types live in [models](src/ans_sdk/models.py) and [events](src/ans_sdk/events.py). `to_wire()` preserves JSON aliases and the distinction between a missing field and an explicit nullable response. Omit optional request fields instead of passing `None`. Model validation raises `pydantic.ValidationError`. SDK errors derive from `ANSError`. `APIError` exposes `status_code`, `body`, `code` and `retry_after`. HTTP 410 raises `Gone`. When DNS activation fails with a structured 422, `DNSVerificationError` exposes the RA’s `missing_records` and `incorrect_records` so the caller can correct the zone and retry. Log reads cap receipts at 512 KiB, status tokens and raw checkpoints at 64 KiB each, and the root-key file at 1 MiB. See [typed errors](src/ans_sdk/errors.py).

For `did:web` or `did:key`, pass the RA challenge, configured `ra_id`, method `kid` and private key to `sign_challenge`. Submit one or more returned compact JWS strings in `VerifyControlRequest(signed_proofs=(proof,))`. `IdentityVerifier` validates sealed ES256, EdDSA or RS256 proofs and remembers observed revocations for the lifetime of that identity stream. Feed `observe_receipt` or `observe_trusted_entry` when the current identity badge points back to earlier keys. Call `verify_badge` on a fresh trusted view. Persist the application's revocation observations across restarts when required.

## Discover and read the log

`await discover(name, resolver)` tries ANS_DNSAID SVCB at the host, then ANS_TXT at `_ans.<host>`. SVCB hints are host-wide. `badge_records(host, resolver, version=name.version)` selects the exact `_ans-badge` version before any log fetch. Only construct `LogClient` instances from operator configuration.

`DNSResolver(trust_ad=True)` requires a trusted path to a DNSSEC-validating recursive resolver that fails bogus responses. By default the stub treats the AD bit as untrusted and returns an indeterminate result. Supply a custom `Resolver` for an independently validated result. Unsigned discovery requires `allow_unsigned=True`. The badge tier can use unsigned pointers because it independently validates the log origin, peer name, version, status and certificate. `verify_tlsa` in [discovery](src/ans_sdk/discovery.py) supports secure selector 0 and 1 SHA-256 pins on the actual connection port.

`discover_metadata` takes an async `fetch(url) -> bytes` callback. Enforce allowed destinations, redirects, size and timeout in that callback. Pass a freshly verified status token as `token=` to check its signed `metadataHashes` alongside available SVCB and event digests. If DNS metadata cannot be verified, a previously consumed trusted `AgentEvent` for the requested name can supply the fallback. A log event may contain only hashes and records.

```python
from ans_sdk import LogClient, RootKeys, verify_receipt
from ans_sdk.checkpoint import verify_checkpoint_json

async def publication(log_origin: str, signer_name: str, agent_id: str) -> int:
    async with LogClient(log_origin) as log:
        keys = RootKeys(await log.get_root_keys(), expected_name=signer_name)
        receipt = verify_receipt(await log.get_receipt(agent_id), keys)
        size = receipt.tree_size
        history = await log.get_checkpoint_history(from_size=size, to_size=size)
        if not history.checkpoints:
            raise LookupError("no checkpoint for this receipt size")
        verify_checkpoint_json(history.checkpoints[0], keys).check_receipt(receipt)
        return size
```

The RA uses `/v2/ans`. Public log reads use `/v1/agents`, `/v1/identities`, `/v1/log`, `/root-keys`, `/checkpoint` and `/tile`. [LogClient](src/ans_sdk/log.py) exposes typed badges, audits, identity joins, schemas, raw tiles and checkpoint history. Its iterators use offsets. Producer and administrative operations are excluded.

A receipt authenticates a historical leaf. Its unsigned inclusion path yields a computed root. Matching a signed checkpoint of the same size checks publication. `verify_artifacts` additionally verifies liveness and full agent agreement. Use `bind_server` and `bind_mtls` only with the leaf of an already verified TLS session. Detached producer attestations, cross-checkpoint consistency and external anchoring are outside this check.

## Authenticate HTTP peers

1. Pin `RootKeys` or obtain them over HTTPS from trusted log origins at startup. Reuse them across requests. Static pins reject unknown keys. Optional `KeyRefresher.refresh_unknown` provides an additive, five-minute cooldown on a configured log. Retry the rejected verification once after refreshing. Invalid signatures and unknown keys never trigger a badge downgrade.
2. Enter `async with ArtifactSupplier(log, agent_id, name, keys) as own` before serving or sending. It checks the initial pair and refreshes the token at midlife. Call `own.notify_sealed()` when the agent's latest sealed event changes. `own.headers()` is a local snapshot for every response. A 410 withdraws cached evidence, a 501 disables token refresh. A supplier without valid evidence fails closed. Its log client must outlive it. For a log that returns 501, configure badge-only Method A explicitly with `PeerVerifier(None, resolver=resolver, logs=[log])` and `AgentClient(tls, peers, None, mtls_certificate=leaf)`. DPoP always requires SCITT.
3. Configure `peers = PeerVerifier(keys)` for SCITT only, or add `resolver=resolver, logs=[log]` for trusted badge lookup. Incoming SCITT evidence is rechecked on each use. The default status skew, expiry grace, badge cache TTL and offline badge reuse are all zero. A still-valid signed token can outlive revocation until its expiry. Badge reads rely on the configured HTTPS log for computed status.
4. For Method A, load the identity key and certificate into a hostname-verifying client `ssl.SSLContext`. Pass that same leaf as `mtls_certificate`. The server must require client certificates with `ssl.CERT_REQUIRED` and trust the RA Private CA. Call `await peers.verify_mtls(session, raw_headers)` before processing. Use the actual `SSLObject` or `SSLSocket` for the connection. Python cannot inspect which local client chain an `SSLContext` sent. Configure that chain explicitly.
5. For Method B, create `DPoPSigner(identity_key, identity_leaf)`. On the callee, reuse one `DPoPVerifier` with configured external authorities and an atomic replay store. Supply the original raw header pairs and externally visible path with escapes intact. The callee must explicitly pass de-framed content bytes with content coding still applied, including `content=b""` for an empty request. Never use client-supplied forwarding headers to reconstruct the authority.

```python
import ssl
from ans_sdk import AgentClient, DPoPVerifier, MemoryReplayStore

async def send(peers, own, signer, prior):
    agent = AgentClient(ssl.create_default_context(), peers, own, signer=signer)
    return await agent.request(
        "POST", "https://payments.example.com/api/task",
        version="1.2.3", prior=prior, content=b"",
    )

def single_replica_verifier(keys):
    return DPoPVerifier(
        keys, trusted_authorities=["payments.example.com"], replay=MemoryReplayStore()
    )
```

`AgentClient` uses a new verified HTTPS connection per call. Supply `prior` as a previously obtained pair of callee `Artifacts` or configure trusted badge lookup. The SDK binds the server leaf **before sending HTTP bytes** and checks the response before exposing its data. A first contact relying solely on future response headers cannot meet [ANS-6 §11.8](SPEC.md#authentication-timing) and fails closed. The transport supports buffered HTTP/1.1, no redirects, no automatic retries and no HTTP/2, WebSocket or streaming adapter. The default response and DPoP content limits are 8 MiB each.

On a Method B callee, run `peer = await verifier.verify(method, external_url, raw_headers, content=body)` before acting. A framework that coalesces duplicates, rewrites paths or decompresses requests must expose the original values at the verification boundary. Query parameters are unsigned. The verifier requires both SCITT headers, checks `ath`, enforces ±120 seconds for proof freshness and consumes the hashed `jti` last. A single-process `MemoryReplayStore` defaults to 10,000 entries. Size and monitor it for peak traffic. Multiple replicas serving one authority require a shared [ReplayStore](src/ans_sdk/replay.py) with atomic insert-if-absent and expiry through the supplied instant. Capacity, errors or timeout reject authentication.

**Authorization belongs to the application.** Check permissions after authentication. When using OAuth, validate the access token and compare its `cnf.jkt` to `peer.thumbprint`. The proof verifier treats the token as opaque. There is no OAuth server or authorization policy in this package.

## Test, build and release

Install development dependencies with `python -m pip install -e '.[dev]'`. The local fixtures run without external services. The TLS integration tests bind an ephemeral loopback port. To run all tagged checks, use a local clone containing the release tag. The extraction reads only that tag after checking the commit.

```sh
set -eu
spec_repo=/path/to/ans-spec
commit=$(git -C "$spec_repo" rev-parse 'refs/tags/spec-v0.1^{commit}')
test "$commit" = db5454c891a37b59ccb3e50bd59e8973db2c9ccf
export ANS_SPEC_DIR="$(mktemp -d)"
git -C "$spec_repo" archive "$commit" spec api | tar -x -C "$ANS_SPEC_DIR"
ruff check src tests examples
ruff format --check src tests examples
mypy src tests examples
python -m pytest
python -m build
python -m venv "$(pwd)/.venv-smoke"
.venv-smoke/bin/python -m pip install dist/*.whl
.venv-smoke/bin/python -m pip check
.venv-smoke/bin/python -I examples/register.py
.venv-smoke/bin/python -I examples/verify.py
```

Without `ANS_SPEC_DIR`, pytest skips the tagged examples and OpenAPI comparison. [CI](.github/workflows/ci.yml) verifies the commit and runs both suites on Python 3.11–3.14. See the [vector guide](tests/vectors/README.md) for the portable format and Rust attribution. The default suite uses mocked RA and TL operations, deterministic DNS and clocks, real signatures and loopback TLS exchanges.

### Test with the local reference implementation

The opt-in [lifecycle test](tests/test_reference.py) runs the [ANS reference implementation at a5c0199](https://github.com/agentnameservice/ans/tree/a5c0199fb044b30cb33a73d215138a6c99e0619f) in a temporary directory. With a local clone containing that commit and Go 1.26, build the three development binaries from a clean archive.

```sh
set -eu
ans_repo=/path/to/ans
revision=a5c0199fb044b30cb33a73d215138a6c99e0619f
work=$(mktemp -d)
git -C "$ans_repo" archive "$revision" cmd internal config scripts go.mod go.sum Makefile | tar -x -C "$work"
(cd "$work" && go build -mod=readonly -o ./bin/ ./cmd/ans-ra ./cmd/ans-tl ./cmd/ans-dns)
ANS_BIN_DIR="$work/bin" python -m pytest -q -W error tests/test_reference.py
```

The test starts loopback services with local CAs, ephemeral credentials, a new log and a private test zone. A TLS proxy fronts the HTTP APIs. The DNS server simulates the AD bit, so this checks record handling and TLSA matching without validating a DNSSEC chain. No external provider account is needed.

It exercises DNS-01, missing records, both discovery profiles, two versions on the same host, owner pagination, server BYOC, certificate rotation and renewal, `did:key` control and links, signed log evidence, partial tiles, DPoP and revocation. The development CA at this revision omits the host DNS SAN from Identity Certificates. The test checks that mTLS rejects them. See [reference implementation differences](SPEC.md#reference-implementation-differences). A separate loopback test exercises successful mTLS with conforming fixtures. These tests cover the listed paths only.

### Release

For an authorized release, confirm the approved distribution name, set the reviewed version in `pyproject.toml`, follow [contribution and DCO rules](CONTRIBUTING.md), run the matrix and build from the approved revision in a clean checkout. Inspect both archives, verify the wheel in a fresh environment, record checksums and prepare release notes with the target spec tag and limitations. Use the maintainers' approved release process only after approval. CI has read-only repository permissions and performs no publication.
