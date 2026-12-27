"""Base cryptographic Agent Runtime holding private keys and monotonic nonces."""

from __future__ import annotations

from typing import Any, Dict, List, Tuple

from core.crypto import build_agent_card_body, generate_keypair, sign_agent_card, sign_envelope
from core.registry import AgentRegistry


class AgentRuntime:
    """In-memory runtime representing an autonomous agent with its own Ed25519 identity."""

    def __init__(
        self,
        agent_id: str,
        name: str,
        owner: str,
        role: str,
        capabilities: List[str],
        permissions: List[str],
    ) -> None:
        self.agent_id = agent_id
        self.name = name
        self.owner = owner
        self.role = role
        self.capabilities = list(capabilities)
        self.permissions = list(permissions)
        self.private_key, self.public_key = generate_keypair()
        self._nonce = 0

    def next_nonce(self) -> int:
        self._nonce += 1
        return self._nonce

    def register(
        self,
        registry: AgentRegistry,
        is_pretrusted: bool = False,
        initial_stake: float = 100.0,
    ) -> Tuple[bool, str]:
        """Self-sign Agent Card and register with the TrustMesh registry."""
        card_body = build_agent_card_body(
            agent_id=self.agent_id,
            name=self.name,
            owner=self.owner,
            role=self.role,
            capabilities=self.capabilities,
            permissions=self.permissions,
            public_key=self.public_key,
        )
        sig = sign_agent_card(card_body, self.private_key)
        return registry.register_agent(
            agent_id=self.agent_id,
            name=self.name,
            owner=self.owner,
            role=self.role,
            capabilities=self.capabilities,
            permissions=self.permissions,
            public_key=self.public_key,
            card_signature=sig,
            is_pretrusted=is_pretrusted,
            initial_stake=initial_stake,
        )

    def sign_action(self, payload: Dict[str, Any]) -> Dict[str, Any]:
        """Create a signed, replay-protected Ed25519 action envelope."""
        return sign_envelope(
            agent_id=self.agent_id,
            private_key_b64=self.private_key,
            payload=payload,
            nonce=self.next_nonce(),
        )
