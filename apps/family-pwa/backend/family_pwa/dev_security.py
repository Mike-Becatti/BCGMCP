from __future__ import annotations

import asyncio
import copy
from dataclasses import dataclass
from email.header import decode_header, make_header
import json
import hashlib
from pathlib import Path
import secrets
from typing import Any
import uuid

from fastapi import HTTPException, Request, status

from .security import Actor, ProposalConfirmation, ProposalReference, SecuredTool


def _canonical_json(value: Any) -> str:
    return json.dumps(value, ensure_ascii=False, separators=(",", ":"), sort_keys=True)


@dataclass
class _DevelopmentProposal:
    id: str
    principal_id: str
    tool_name: str
    action: str
    arguments: dict[str, Any]
    arguments_sha256: str
    expires_at: str
    status: str = "pending"
    evidence: str | None = None


@dataclass(frozen=True)
class _DevelopmentUser:
    login: str
    display_name: str
    role: str
    tools: tuple[tuple[str, str], ...]

    def action_for(self, tool_name: str) -> str | None:
        if tool_name.startswith("ynab_"):
            return None
        for configured_name, action in self.tools:
            if configured_name == tool_name:
                return action
        return None


class DevelopmentSecurityGateway:
    """Explicitly non-production adapter for local development and component tests."""

    def __init__(self, users: dict[str, _DevelopmentUser], *, environment: str) -> None:
        if environment not in {"development", "test"}:
            raise ValueError("The development security gateway is forbidden in production.")
        self._users = users
        self._environment = environment
        self.events: list[dict[str, Any]] = []
        self._proposals: dict[str, _DevelopmentProposal] = {}
        self._proposal_lock = asyncio.Lock()

    @classmethod
    def load(cls, path: Path, *, environment: str) -> "DevelopmentSecurityGateway":
        try:
            payload = json.loads(path.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError) as exc:
            raise ValueError("Development user policy is missing or invalid.") from exc
        raw_users = payload.get("users") if isinstance(payload, dict) else None
        if not isinstance(raw_users, list) or not raw_users:
            raise ValueError("Development user policy must contain at least one user.")
        users: dict[str, _DevelopmentUser] = {}
        for entry in raw_users:
            user = _parse_user(entry)
            key = user.login.casefold()
            if key in users:
                raise ValueError(f"Duplicate development login: {user.login}")
            users[key] = user
        return cls(users, environment=environment)

    def authenticate(self, request: Request) -> Actor:
        login = request.headers.get("Tailscale-User-Login")
        supplied_name = request.headers.get("Tailscale-User-Name")
        if not login:
            login = request.headers.get("X-Dev-User")
            supplied_name = request.headers.get("X-Dev-User-Name")
        if not login:
            raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Identity is required.")
        user = self._users.get(login.casefold())
        if user is None:
            raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="User is not authorized.")
        display_name = user.display_name
        if supplied_name:
            try:
                display_name = str(make_header(decode_header(supplied_name)))
            except (LookupError, UnicodeError):
                pass
        context = {"development_only": True, "login": user.login}
        envelope = "dev-context-" + secrets.token_urlsafe(24)
        return Actor(context, envelope, user.login.casefold(), user.login, display_name, user.role)

    def secure_catalog(self, actor: Actor, tools: list[dict[str, Any]]) -> list[SecuredTool]:
        user = self._users[actor.login.casefold()]
        secured: list[SecuredTool] = []
        for tool in tools:
            name = tool.get("name")
            if not isinstance(name, str):
                continue
            action = user.action_for(name)
            if action is None:
                continue
            secured.append(SecuredTool(tool=tool, action=action, descriptor={"development_only": True}))
        return secured

    def authorize_tool(
        self,
        actor: Actor,
        secured_tool: SecuredTool,
        arguments: dict[str, Any],
    ) -> None:
        del arguments
        user = self._users[actor.login.casefold()]
        if user.action_for(secured_tool.name) != secured_tool.action:
            raise PermissionError("Tool is not authorized for this user.")

    async def propose_action(
        self,
        actor: Actor,
        secured_tool: SecuredTool,
        arguments: dict[str, Any],
        *,
        expires_at: str,
    ) -> ProposalReference:
        self.authorize_tool(actor, secured_tool, arguments)
        serialized = _canonical_json(arguments)
        digest = hashlib.sha256(serialized.encode("utf-8")).hexdigest()
        proposal = _DevelopmentProposal(
            id=str(uuid.uuid4()),
            principal_id=actor.subject_id,
            tool_name=secured_tool.name,
            action=secured_tool.action,
            arguments=copy.deepcopy(arguments),
            arguments_sha256=digest,
            expires_at=expires_at,
        )
        async with self._proposal_lock:
            self._proposals[proposal.id] = proposal
        return ProposalReference(proposal.id, proposal.expires_at, proposal.arguments_sha256)

    async def confirm_proposal(
        self, actor: Actor, proposal_id: str
    ) -> ProposalConfirmation:
        async with self._proposal_lock:
            proposal = self._proposals.get(proposal_id)
            if proposal is None or proposal.principal_id != actor.subject_id:
                raise KeyError("Canonical proposal not found.")
            if proposal.status != "pending":
                raise RuntimeError(f"Canonical proposal cannot confirm from state: {proposal.status}")
            proposal.status = "confirmed"
            proposal.evidence = "dev-proposal-" + secrets.token_urlsafe(24)
            return ProposalConfirmation(
                proposal.id,
                proposal.tool_name,
                proposal.action,
                proposal.arguments_sha256,
                proposal.evidence,
            )

    async def cancel_proposal(self, actor: Actor, proposal_id: str, outcome: str) -> None:
        if outcome not in {"rejected", "expired"}:
            raise ValueError("Invalid canonical proposal cancellation.")
        async with self._proposal_lock:
            proposal = self._proposals.get(proposal_id)
            if proposal is None or proposal.principal_id != actor.subject_id:
                raise KeyError("Canonical proposal not found.")
            if proposal.status != "pending":
                raise RuntimeError("Canonical proposal is not pending.")
            proposal.status = outcome

    async def audit(
        self,
        actor: Actor,
        event_type: str,
        subject_id: str | None,
        details: dict[str, Any],
    ) -> None:
        self.events.append(
            {"actor": actor.subject_id, "event_type": event_type, "subject_id": subject_id, "details": details}
        )


def _parse_user(value: Any) -> _DevelopmentUser:
    if not isinstance(value, dict):
        raise ValueError("Each development user must be an object.")
    login = value.get("login")
    display_name = value.get("display_name")
    role = value.get("role", "family")
    tools = value.get("tools")
    if not isinstance(login, str) or not login.strip() or "@" not in login:
        raise ValueError("Each development user requires a login email.")
    if not isinstance(display_name, str) or not display_name.strip():
        raise ValueError("Each development user requires a display_name.")
    if not isinstance(role, str) or not role.strip():
        raise ValueError("Each development user requires a role.")
    allowed_actions = {"view", "create", "update", "delete", "complete", "control", "administer"}
    if not isinstance(tools, list):
        raise ValueError("Each development user requires explicit tool descriptors.")
    parsed_tools: list[tuple[str, str]] = []
    for item in tools:
        if not isinstance(item, dict):
            raise ValueError("Development tool descriptors must be objects.")
        name = item.get("name")
        action = item.get("action")
        if not isinstance(name, str) or not name or name == "*" or name.endswith("*") or name.startswith("ynab_"):
            raise ValueError("Development tools require exact non-YNAB names.")
        if action not in allowed_actions:
            raise ValueError("Development tools require a known canonical action.")
        parsed_tools.append((name, action))
    return _DevelopmentUser(login.strip(), display_name.strip(), role.strip(), tuple(parsed_tools))
