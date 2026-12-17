import hashlib
import json
from typing import Any

import cbor2
import pytest
from artifacts import CALLER, KEYS, NOW, VECTORS, binary, key_line, resign, token_with

from ans_sdk.checkpoint import verify_checkpoint, verify_checkpoint_json
from ans_sdk.errors import ExpiredToken, InvalidInput, UnknownKey, VerificationError
from ans_sdk.events import AgentEvent, Checkpoint
from ans_sdk.keys import RootKeys, parse_key
from ans_sdk.scitt import inclusion_root, verify_receipt, verify_status_token

RECEIPT = binary(CALLER, "receipt")
TOKEN = binary(CALLER, "statusToken")
CHECKPOINT = binary(CALLER, "checkpoint")


@pytest.mark.parametrize(
    "case",
    [
        json.loads((VECTORS / "rust-scitt.json").read_text()),
        *json.loads((VECTORS / "local-log.json").read_text()),
    ],
    ids=lambda c: c["id"],
)
def test_signed_artifacts(case: dict[str, Any]) -> None:
    data, expected = case["input"], case["expected"]
    keys = RootKeys(data["rootKeys"])
    receipt = verify_receipt(binary(data, "receipt"), keys)
    token = verify_status_token(binary(data, "statusToken"), keys, now=data["now"])
    event = receipt.envelope.payload.producer.event
    assert isinstance(event, AgentEvent)
    assert str(event.name) == str(token.name) == expected["name"]
    assert str(event.ans_id) == str(token.agent_id) == expected["agentId"]
    assert receipt.issuer == token.issuer
    assert receipt.computed_root == binary(expected, "computedRoot")
    if "checkpoint" in data:
        verify_checkpoint(binary(data, "checkpoint"), keys).check_receipt(receipt)
    else:
        assert (receipt.tree_size, receipt.leaf_index) == (
            expected["treeSize"],
            expected["leafIndex"],
        )
        assert token.valid_server_certs[0].fingerprint == expected["serverFingerprint"]
        assert token.valid_identity_certs[0].fingerprint == expected["identityFingerprint"]
        assert token.exp == expected["expires"]
        assert event.agent.version == "v0.0.1"


def test_key_hash_rotation_collision_and_snapshot(caplog: pytest.LogCaptureFixture) -> None:
    first, second = key_line(1), key_line(2)
    a, b = parse_key(first), parse_key(second)
    keys = RootKeys(first + "\n" + second)
    keys.merge(first.replace("log.example", "conflict.example"))
    assert "conflicting" in caplog.text
    assert keys.get(a.kid) == a and keys.get(b.kid) == b
    with pytest.raises(VerificationError):
        keys.merge(key_line(3) + "\ninvalid")
    with pytest.raises(UnknownKey):
        keys.get(parse_key(key_line(3)).kid)
    keys.merge(key_line(3))
    assert keys.get(b.kid) == b
    with pytest.raises(VerificationError, match="hash"):
        RootKeys(first.replace(a.kid.hex(), "deadbeef"))
    with pytest.raises(VerificationError, match="signer"):
        RootKeys(first, expected_name="other.example")
    with pytest.raises(UnknownKey):
        verify_receipt(RECEIPT, keys)


def test_checkpoint_json_view() -> None:
    body, lines = CHECKPOINT.decode().split("\n\n")
    origin, size, root = body.splitlines()
    sig = lines.strip().split(" ")[2]
    view = Checkpoint.model_validate(
        {
            "logSize": int(size),
            "rootHash": root,
            "originName": origin,
            "checkpointFormat": "c2sp-tlog/v1",
            "checkpointText": body + "\n\n",
            "createdAt": "2026-11-01T00:00:00Z",
            "signatures": [
                {
                    "signerName": origin,
                    "signatureType": "c2sp",
                    "algorithm": "ES256",
                    "rawSignature": sig,
                    "valid": False,
                }
            ],
        }
    )
    assert verify_checkpoint_json(view, KEYS) == verify_checkpoint(CHECKPOINT, KEYS)
    with pytest.raises(VerificationError):
        verify_checkpoint_json(view.model_copy(update={"log_size": 3}), KEYS)
    for bad in (
        CHECKPOINT.replace(b"\n2\n", b"\n3\n"),
        CHECKPOINT[:-2],
        CHECKPOINT.replace(b"log.", b"evil."),
    ):
        with pytest.raises(VerificationError):
            verify_checkpoint(bad, KEYS)


def change_proof(update: dict[int, Any]) -> bytes:
    raw, header, body, sig = cbor2.loads(RECEIPT).value
    return cbor2.dumps(cbor2.CBORTag(18, [raw, {396: {**header[396], **update}}, body, sig]))


def test_unauthenticated_root_and_signed_checkpoint() -> None:
    receipt = verify_receipt(RECEIPT, KEYS)
    assert verify_receipt(change_proof({-4: bytes(32)}), KEYS) == receipt
    altered = verify_receipt(change_proof({-3: [bytes(32)]}), KEYS)
    assert altered.computed_root != receipt.computed_root
    with pytest.raises(VerificationError, match="root"):
        verify_checkpoint(CHECKPOINT, KEYS).check_receipt(altered)
    update: Any
    for update in ({-3: []}, {-3: [b"short"]}, {-3: [bytes(32)] * 2}, {-1: 0}, {-2: 2}, {-2: True}):
        with pytest.raises(VerificationError):
            verify_receipt(change_proof(update), KEYS)


def test_unbalanced_inclusion_paths() -> None:
    def h(v: bytes) -> bytes:
        return hashlib.sha256(v).digest()

    leaves = [h(b"\0" + bytes([i])) for i in range(5)]
    a, b = h(b"\1" + leaves[0] + leaves[1]), h(b"\1" + leaves[2] + leaves[3])
    left = h(b"\1" + a + b)
    expected = h(b"\1" + left + leaves[4])
    assert inclusion_root(b"\4", 4, 5, [left]) == expected
    assert inclusion_root(b"\3", 3, 5, [leaves[2], a, leaves[4]]) == expected


def test_signature_first_strict_cose_and_leaf() -> None:
    wrong_issuer = resign(RECEIPT, headers={15: {1: "wrong"}})
    with pytest.raises(VerificationError, match="issuer"):
        verify_receipt(wrong_issuer, KEYS)
    with pytest.raises(VerificationError, match="signature"):
        verify_receipt(wrong_issuer[:-1] + bytes([wrong_issuer[-1] ^ 1]), KEYS)
    for data in (
        b"bad",
        RECEIPT + b"\0",
        cbor2.dumps(cbor2.loads(RECEIPT).value),
        resign(RECEIPT, headers={395: 2}),
        resign(RECEIPT, headers={1: -8}),
        resign(RECEIPT, payload=b'{"a":1, "a":2}'),
        resign(RECEIPT, payload=b" " + verify_receipt(RECEIPT, KEYS).leaf),
    ):
        with pytest.raises(VerificationError):
            verify_receipt(data, KEYS)


@pytest.mark.parametrize(
    "change",
    [
        {2: "EXPIRED"},
        {2: "REVOKED"},
        {2: "UNKNOWN"},
        {2: []},
        {1: "invalid"},
        {5: "ans://agent.example.com"},
        {3: NOW + 1},
        {3: True},
        {4: NOW - 1},
        {6: [{1: b"short", 2: "X"}]},
        {7: [{}]},
        {8: {"MCP": "bad"}},
    ],
)
def test_signed_invalid_token(change: dict[int, Any]) -> None:
    with pytest.raises(VerificationError):
        verify_status_token(token_with(change), KEYS, now=NOW)


def test_token_time_and_rotation() -> None:
    token = verify_status_token(TOKEN, KEYS, now=NOW)
    verify_status_token(TOKEN, KEYS, now=token.exp)
    verify_status_token(TOKEN, KEYS, now=token.exp + 600, skew=600)
    with pytest.raises(InvalidInput):
        verify_status_token(TOKEN, KEYS, now=NOW, skew=601)
    with pytest.raises(ExpiredToken):
        verify_status_token(TOKEN, KEYS, now=token.exp + 1)
    for bad in (
        resign(TOKEN, headers={3: "wrong"}),
        resign(TOKEN, headers={15: {1: "wrong"}}),
        TOKEN[:-1] + bytes([TOKEN[-1] ^ 1]),
        resign(TOKEN, payload=b"\xa2\x01\x01\x01\x02"),
    ):
        with pytest.raises(VerificationError):
            verify_status_token(bad, KEYS, now=NOW)
    assert verify_status_token(token_with({2: "WARNING"}), KEYS, now=NOW).status == "WARNING"
