"""Trusted approval surface only. Never give the signer to an MCP tool or model."""
import hashlib
import hmac

from .reconcile import canonical, digest


def subject(actor):
    return digest([str(actor.household_id), str(actor.principal_id), str(actor.membership_id),
                   actor.membership_session_version, actor.policy_version])


class ApprovalAuthority:
    def __init__(self, key: bytes):
        if not isinstance(key, bytes) or len(key) < 32:
            raise ValueError("invalid_approval_key")
        self._key = key

    def sign(self, actor, review_sha256: str):
        payload = canonical(["finance-confirm-v1", subject(actor), str(actor.session_id),
                             actor.client_id, review_sha256])
        return hmac.new(self._key, payload.encode(), hashlib.sha256).hexdigest()

    def verifies(self, actor, review_sha256, proof):
        return isinstance(proof, str) and hmac.compare_digest(self.sign(actor, review_sha256), proof)
