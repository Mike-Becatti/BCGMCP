from __future__ import annotations

from dataclasses import dataclass
import importlib
from datetime import datetime
from typing import Any, Protocol

from fastapi import HTTPException, Request, Response, status


@dataclass(frozen=True)
class Actor:
    """PWA view over an opaque canonical RequestContext."""

    request_context: object
    context_envelope: str
    subject_id: str
    login: str
    display_name: str
    role: str


@dataclass(frozen=True)
class SecuredTool:
    """PWA projection of a tool plus its canonical ToolSecurityDescriptor."""

    tool: dict[str, Any]
    action: str
    descriptor: object

    @property
    def name(self) -> str:
        return str(self.tool["name"])

    @property
    def read_only(self) -> bool:
        return self.action == "view"


@dataclass(frozen=True)
class ProposalReference:
    id: str
    expires_at: str
    arguments_sha256: str


@dataclass(frozen=True)
class ProposalConfirmation:
    id: str
    tool_name: str
    action: str
    arguments_sha256: str
    evidence: str


class LoginChallenge(Protocol):
    challenge_id: str
    expires_at: datetime


class LoginSession(Protocol):
    token: str
    expires_at: datetime


class SecurityGateway(Protocol):
    """Adapter implemented by the canonical Family Identity & Permissions workstream."""

    def verify_ingress(self, request: Request) -> object: ...

    def authenticate(self, request: Request) -> Actor: ...

    async def begin_login(self, request: Request, email: str) -> LoginChallenge: ...

    async def complete_login(
        self,
        request: Request,
        challenge_id: str,
        code: str,
    ) -> LoginSession: ...

    def write_session_cookie(self, response: Response, session: LoginSession) -> None: ...

    async def logout(self, request: Request, response: Response) -> None: ...

    def secure_catalog(self, actor: Actor, tools: list[dict[str, Any]]) -> list[SecuredTool]: ...

    def authorize_tool(
        self,
        actor: Actor,
        secured_tool: SecuredTool,
        arguments: dict[str, Any],
    ) -> None: ...

    async def propose_action(
        self,
        actor: Actor,
        secured_tool: SecuredTool,
        arguments: dict[str, Any],
        *,
        expires_at: str,
    ) -> ProposalReference: ...

    async def confirm_proposal(
        self, actor: Actor, proposal_id: str
    ) -> ProposalConfirmation: ...

    async def cancel_proposal(self, actor: Actor, proposal_id: str, outcome: str) -> None: ...

    async def preview_prepared(self, actor: Actor, proposal_id: str) -> Any: ...

    async def status_prepared(self, actor: Actor, proposal_id: str) -> Any: ...

    async def confirm_prepared(self, actor: Actor, proposal_id: str, expected_binding_sha256: str) -> Any: ...

    async def cancel_prepared(self, actor: Actor, proposal_id: str) -> Any: ...

    async def audit(
        self,
        actor: Actor,
        event_type: str,
        subject_id: str | None,
        details: dict[str, Any],
    ) -> None: ...


def load_security_gateway(settings: Any) -> SecurityGateway:
    factory_path = settings.security_factory
    if factory_path:
        module_name, separator, attribute = factory_path.partition(":")
        if not separator or not module_name or not attribute:
            raise ValueError("HOME_PWA_SECURITY_FACTORY must use module:function syntax.")
        try:
            factory = getattr(importlib.import_module(module_name), attribute)
            gateway = factory(settings)
        except (ImportError, AttributeError, TypeError) as exc:
            raise ValueError("Unable to load the canonical security gateway.") from exc
        return gateway
    if settings.environment not in {"development", "test"}:
        raise ValueError("Production requires the canonical HOME_PWA_SECURITY_FACTORY.")
    from .dev_security import DevelopmentSecurityGateway

    if settings.users_file is None:
        raise ValueError("Development security requires HOME_PWA_USERS_FILE.")
    return DevelopmentSecurityGateway.load(settings.users_file, environment=settings.environment)


def require_csrf_header(request: Request) -> None:
    if request.method in {"POST", "PUT", "PATCH", "DELETE"}:
        if request.headers.get("X-Home-PWA-CSRF") != "1":
            raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="Missing same-origin request header.")
