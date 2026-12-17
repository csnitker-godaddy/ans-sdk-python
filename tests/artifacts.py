"""Only for tests. All local keys and artifacts are public and deterministic."""

import base64
import hashlib
import json
from pathlib import Path
from typing import Any

import cbor2
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, utils

from ans_sdk.keys import RootKeys

VECTORS = Path(__file__).parent / "vectors/spec-v0.1"
CALLER, CALLEE = [case["input"] for case in json.loads((VECTORS / "local-log.json").read_text())]
NOW: int = CALLER["now"]
KEYS = RootKeys(CALLER["rootKeys"])
CLIENT_KEY = ec.derive_private_key(110, ec.SECP256R1())
SERVER_KEY = ec.derive_private_key(121, ec.SECP256R1())
LOG_KEY = ec.derive_private_key(103, ec.SECP256R1())


def binary(case: dict[str, Any], key: str) -> bytes:
    return base64.b64decode(case[key], validate=True)


def certificate(case: dict[str, Any], key: str) -> x509.Certificate:
    return x509.load_der_x509_certificate(binary(case, key))


def resign(
    data: bytes,
    *,
    payload: bytes | None = None,
    headers: dict[int, Any] | None = None,
    signing_key: ec.EllipticCurvePrivateKey = LOG_KEY,
) -> bytes:
    raw, unprotected, original, _ = cbor2.loads(data).value
    if headers:
        raw = cbor2.dumps({**cbor2.loads(raw), **headers})
    leaf = original if payload is None else payload
    der = signing_key.sign(cbor2.dumps(["Signature1", raw, b"", leaf]), ec.ECDSA(hashes.SHA256()))
    signature = b"".join(x.to_bytes(32, "big") for x in utils.decode_dss_signature(der))
    return cbor2.dumps(cbor2.CBORTag(18, [raw, unprotected, leaf, signature]))


def token_with(fields: dict[int, Any], case: dict[str, Any] = CALLER) -> bytes:
    raw = binary(case, "statusToken")
    payload = cbor2.loads(cbor2.loads(raw).value[2])
    return resign(raw, payload=cbor2.dumps({**payload, **fields}))


def key_line(i: int) -> str:
    key = ec.derive_private_key(i, ec.SECP256R1()).public_key()
    spki = key.public_bytes(
        serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo
    )
    kid = hashlib.sha256(spki).hexdigest()[:8]
    return "log.example+" + kid + "+" + base64.b64encode(spki).decode()
