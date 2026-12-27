"""Cryptographic identity primitives using Ed25519 and canonical JSON."""

from __future__ import annotations

import base64
import hashlib
import json
import time
from typing import Any, Dict, Tuple

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PrivateKey,
    Ed25519PublicKey,
)


def canonical_json(data: Any) -> bytes:
    """Serialize data deterministically for cryptographic hashing and signing."""
    return json.dumps(data, sort_keys=True, separators=(",", ":"), ensure_ascii=True).encode("utf-8")


def sha256_hex(data: Any) -> str:
    """Compute SHA-256 hex digest over canonical JSON or raw bytes."""
    raw = data if isinstance(data, bytes) else canonical_json(data)
    return hashlib.sha256(raw).hexdigest()


def generate_keypair() -> Tuple[str, str]:
    """Generate a new Ed25519 keypair encoded as URL-safe base64 strings."""
    private_key = Ed25519PrivateKey.generate()
    public_key = private_key.public_key()

    priv_bytes = private_key.private_bytes(
        encoding=serialization.Encoding.Raw,
        format=serialization.PrivateFormat.Raw,
        encryption_algorithm=serialization.NoEncryption(),
    )
    pub_bytes = public_key.public_bytes(
        encoding=serialization.Encoding.Raw,
        format=serialization.PublicFormat.Raw,
    )
    return (
        base64.b64encode(priv_bytes).decode("ascii"),
        base64.b64encode(pub_bytes).decode("ascii"),
    )


def sign_bytes(private_key_b64: str, message: bytes) -> str:
    """Sign raw bytes using an Ed25519 private key."""
    priv_bytes = base64.b64decode(private_key_b64.encode("ascii"))
    private_key = Ed25519PrivateKey.from_private_bytes(priv_bytes)
    sig = private_key.sign(message)
    return base64.b64encode(sig).decode("ascii")


def verify_bytes(public_key_b64: str, message: bytes, signature_b64: str) -> bool:
    """Verify an Ed25519 signature safely without raising on malformed inputs."""
    try:
        pub_bytes = base64.b64decode(public_key_b64.encode("ascii"))
        sig_bytes = base64.b64decode(signature_b64.encode("ascii"))
        public_key = Ed25519PublicKey.from_public_bytes(pub_bytes)
        public_key.verify(sig_bytes, message)
        return True
    except (InvalidSignature, ValueError, TypeError):
        return False


def build_agent_card_body(
    agent_id: str,
    name: str,
    owner: str,
    role: str,
    capabilities: list[str],
    permissions: list[str],
    public_key: str,
) -> Dict[str, Any]:
    """Build the canonical A2A-inspired Agent Card payload."""
    return {
        "agent_id": agent_id,
        "name": name,
        "owner": owner,
        "role": role,
        "capabilities": sorted(set(capabilities)),
        "permissions": sorted(set(permissions)),
        "public_key": public_key,
    }


def sign_agent_card(card_body: Dict[str, Any], private_key_b64: str) -> str:
    """Self-sign an Agent Card to prove possession of the private key."""
    return sign_bytes(private_key_b64, canonical_json(card_body))


def verify_agent_card(card_body: Dict[str, Any], public_key_b64: str, signature_b64: str) -> bool:
    """Verify the self-signature on an Agent Card."""
    return verify_bytes(public_key_b64, canonical_json(card_body), signature_b64)


def sign_envelope(
    agent_id: str,
    private_key_b64: str,
    payload: Dict[str, Any],
    nonce: int,
    timestamp: float | None = None,
) -> Dict[str, Any]:
    """Wrap an action payload in a signed, replay-protected envelope."""
    ts = round(time.time(), 3) if timestamp is None else timestamp
    body = {
        "agent_id": agent_id,
        "nonce": nonce,
        "timestamp": ts,
        "payload": payload,
    }
    signature = sign_bytes(private_key_b64, canonical_json(body))
    return {**body, "signature": signature}


def verify_envelope(envelope: Dict[str, Any], public_key_b64: str) -> bool:
    """Verify that an envelope's Ed25519 signature matches its exact contents."""
    required = ("agent_id", "nonce", "timestamp", "payload", "signature")
    if not all(k in envelope for k in required):
        return False
    body = {
        "agent_id": envelope["agent_id"],
        "nonce": envelope["nonce"],
        "timestamp": envelope["timestamp"],
        "payload": envelope["payload"],
    }
    return verify_bytes(public_key_b64, canonical_json(body), str(envelope["signature"]))
