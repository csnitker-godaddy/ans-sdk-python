"""C2SP tree heads and optional receipt publication checks (ANS-4 §5.2)."""

import hmac
import re
from dataclasses import dataclass

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec

from ._crypto import decode_standard
from .errors import UnknownKey, VerificationError
from .events import Checkpoint
from .keys import RootKeys
from .scitt import Receipt

MAX_CHECKPOINT = 64 * 1024


@dataclass(frozen=True, slots=True)
class TreeHead:
    origin: str
    size: int
    root: bytes

    def check_receipt(self, receipt: Receipt) -> None:
        """Require a checkpoint for this exact tree. A newer head needs a consistency proof."""
        if self.origin != receipt.issuer or self.size != receipt.tree_size:
            raise VerificationError("checkpoint belongs to a different log or tree size")
        if not hmac.compare_digest(self.root, receipt.computed_root):
            raise VerificationError("checkpoint root mismatch")


def verify_checkpoint(note: bytes, keys: RootKeys) -> TreeHead:
    """Verify the primary P-256 signature using only trusted root keys."""
    if len(note) > MAX_CHECKPOINT or not note.endswith(b"\n"):
        raise VerificationError("invalid checkpoint size or terminator")
    try:
        text = note.decode("utf-8")
    except UnicodeError as exc:
        raise VerificationError("invalid checkpoint encoding") from exc
    if any(not c.isprintable() and c != "\n" for c in text):
        raise VerificationError("invalid note character")
    body, sep, lines = text.partition("\n\n")
    fields = body.split("\n")
    if not sep or len(fields) < 3 or not all(fields):
        raise VerificationError("malformed checkpoint")
    origin, size, encoded_root = fields[:3]
    if not re.fullmatch(r"0|[1-9][0-9]{0,19}", size) or int(size) >= 2**64:
        raise VerificationError("invalid checkpoint size")
    root = decode_standard(encoded_root)
    if len(root) != 32:
        raise VerificationError("invalid checkpoint root")
    signed = (body + "\n").encode()
    verified = False
    missing = None
    for line in lines.splitlines():
        parts = line.split(" ")
        if len(parts) != 3 or parts[0] != "—":
            raise VerificationError("invalid checkpoint signature line")
        raw = decode_standard(parts[2])
        if len(raw) <= 4:
            raise VerificationError("short checkpoint signature")
        try:
            signer = keys.get(raw[:4])
        except UnknownKey as exc:
            missing = exc
            continue
        signature = raw[4:]
        if signature.startswith(b"ey") and signature.count(b".") == 2:
            continue  # Additional compact-JWS signer. Only the primary line establishes trust.
        if parts[1] != origin or signer.name != origin:
            raise VerificationError("checkpoint signer mismatch")
        try:
            signer.key.verify(signature, signed, ec.ECDSA(hashes.SHA256()))
        except InvalidSignature as exc:
            raise VerificationError("bad checkpoint signature") from exc
        verified = True
    if not verified:
        raise missing or VerificationError("no trusted checkpoint signature")
    return TreeHead(origin, int(size), root)


def verify_checkpoint_json(checkpoint: Checkpoint, keys: RootKeys) -> TreeHead:
    """Verify a JSON view or history entry, ignoring supplied keys and validity flags."""
    signatures = "".join(
        f"— {s.signer_name} {s.raw_signature}\n"
        for s in checkpoint.signatures
        if s.signature_type == "c2sp"
    )
    body = checkpoint.checkpoint_text
    if not body.endswith("\n\n"):
        body += "\n"
    head = verify_checkpoint((body + signatures).encode(), keys)
    if head != TreeHead(
        checkpoint.origin_name, checkpoint.log_size, decode_standard(checkpoint.root_hash)
    ):
        raise VerificationError("checkpoint JSON disagrees with signed note")
    return head
