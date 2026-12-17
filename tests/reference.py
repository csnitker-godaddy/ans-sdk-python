"""Loopback fixtures for the Go ans-ra, ans-tl and ans-dns development binaries."""

import asyncio
import ipaddress
import json
import os
import secrets
import ssl
from collections.abc import AsyncIterator, Callable
from contextlib import asynccontextmanager
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from pathlib import Path
from tempfile import TemporaryDirectory

import dns.asyncresolver
import httpx
import yaml
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import NameOID

from ans_sdk import DNSResolver, LogClient, RAClient
from ans_sdk.models import ChallengeRecord, DNSRecord

BIN_DIR = Path(os.environ["ANS_BIN_DIR"]).resolve() if os.getenv("ANS_BIN_DIR") else None
IP = "127.0.0.1"
RA_ID = "ans-ra-local"
ORIGIN = "ans-local-dev"


@dataclass
class Reference:
    ra: RAClient
    log: LogClient
    dns: DNSResolver
    zone: Path

    def publish(self, *records: DNSRecord | ChallengeRecord) -> None:
        content = {"records": {"test": [record.to_wire() for record in records]}}
        tmp = self.zone.with_suffix(".tmp")
        tmp.write_text(json.dumps(content))
        tmp.replace(self.zone)


@asynccontextmanager
async def _run(directory: Path, program: str, port: int, *args: str) -> AsyncIterator[None]:
    assert BIN_DIR is not None
    output = directory / (program + ".log")
    with output.open("w") as stream:
        proc = await asyncio.create_subprocess_exec(
            BIN_DIR / program,
            *args,
            cwd=directory,
            stdout=stream,
            stderr=stream,
            env={"HOME": str(directory), "TMPDIR": str(directory)},
        )
        try:
            async with asyncio.timeout(15):
                while True:
                    if proc.returncode is not None:
                        raise RuntimeError(
                            f"{program} failed to start: {output.read_text()[-1500:]}"
                        )
                    try:
                        _, writer = await asyncio.open_connection(IP, port)
                    except OSError:
                        await asyncio.sleep(0.05)
                    else:
                        writer.close()
                        await writer.wait_closed()
                        break
            yield
        finally:
            if proc.returncode is None:
                proc.terminate()
                try:
                    await asyncio.wait_for(proc.wait(), 3)
                except TimeoutError:
                    proc.kill()
                    await proc.wait()


def _tls(path: Path) -> tuple[ssl.SSLContext, ssl.SSLContext]:
    key = ec.generate_private_key(ec.SECP256R1())
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "ANS local test")])
    now = datetime.now(UTC)
    cert = (
        x509.CertificateBuilder()
        .subject_name(name)
        .issuer_name(name)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - timedelta(minutes=1))
        .not_valid_after(now + timedelta(hours=1))
        .add_extension(
            x509.SubjectAlternativeName([x509.IPAddress(ipaddress.ip_address(IP))]), False
        )
        .sign(key, hashes.SHA256())
    )
    pem = cert.public_bytes(serialization.Encoding.PEM)
    path.write_bytes(
        key.private_bytes(
            serialization.Encoding.PEM,
            serialization.PrivateFormat.PKCS8,
            serialization.NoEncryption(),
        )
        + pem
    )
    server = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    server.load_cert_chain(path)
    client = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    client.load_verify_locations(cadata=pem.decode())
    return server, client


async def _pipe(reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
    try:
        while block := await reader.read(65536):
            writer.write(block)
            await writer.drain()
    except (ConnectionError, TimeoutError):
        pass
    finally:
        writer.close()


@asynccontextmanager
async def _https(port: int, tls: ssl.SSLContext) -> AsyncIterator[str]:
    """The binaries listen on HTTP. Terminate TLS without interpreting HTTP bytes."""

    async def forward(reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        response, request = await asyncio.open_connection(IP, port)
        await asyncio.gather(_pipe(reader, request), _pipe(response, writer))

    async with await asyncio.start_server(forward, IP, 0, ssl=tls) as listener:
        yield f"https://{IP}:{listener.sockets[0].getsockname()[1]}"


@asynccontextmanager
async def reference(port: Callable[[], int]) -> AsyncIterator[Reference]:
    ra_port, tl_port, dns_port = port(), port(), port()
    token, internal = secrets.token_hex(16), secrets.token_hex(16)
    resolver = dns.asyncresolver.Resolver(configure=False)
    resolver.nameservers = [IP]
    resolver.port = dns_port
    with TemporaryDirectory() as tmp:
        directory = Path(tmp)
        zone = directory / "zone.json"
        zone.write_text('{"records":{}}')
        server, client = _tls(directory / "proxy.pem")
        async with (
            _run(
                directory,
                "ans-dns",
                dns_port,
                "serve",
                "--addr",
                f"{IP}:{dns_port}",
                "--zone",
                str(zone),
                "--dnssec",
            ),
            _https(ra_port, server) as ra_url,
            _https(tl_port, server) as tl_url,
        ):
            ra_config = {
                "server": {"host": IP, "port": ra_port},
                "auth": {"type": "static", "static": {"api-key": token}},
                "ca": {
                    "type": "self",
                    "server": {
                        "type": "self",
                        "org": "Local SDK CA",
                        "validity-days": 365,
                        "data-dir": "./data/ra/server-ca",
                    },
                },
                "dns": {"type": "lookup", "server": f"{IP}:{dns_port}"},
                "tl-client": {
                    "base-url": f"http://{IP}:{tl_port}",
                    "public-base-url": tl_url,
                    "api-key": internal,
                },
                "signer": {"keyId": "ans-ra-signer", "raId": RA_ID},
            }
            (directory / "ra.yaml").write_text(yaml.safe_dump(ra_config))
            async with _run(directory, "ans-ra", ra_port, "--config", "ra.yaml"):
                public = (directory / "data/ra/keys/ans-ra-signer.pub").read_text()
                tl_config = {
                    "server": {"host": IP, "port": tl_port},
                    "auth": {
                        "type": "static",
                        "static": {"api-key": internal},
                        "public-read": True,
                    },
                    "merkle": {"origin": ORIGIN, "checkpoint-interval": "1s"},
                    "producerKeys": [
                        {
                            "raId": RA_ID,
                            "keyId": "ans-ra-signer",
                            "algorithm": "ES256",
                            "publicKeyPem": public,
                        }
                    ],
                }
                (directory / "tl.yaml").write_text(yaml.safe_dump(tl_config))
                (directory / "data/tl/tiles").mkdir(parents=True)
                async with (
                    _run(directory, "ans-tl", tl_port, "--config", "tl.yaml"),
                    RAClient(
                        ra_url, token=token, transport=httpx.AsyncHTTPTransport(verify=client)
                    ) as ra,
                    LogClient(tl_url, transport=httpx.AsyncHTTPTransport(verify=client)) as log,
                ):
                    yield Reference(ra, log, DNSResolver(trust_ad=True, resolver=resolver), zone)
