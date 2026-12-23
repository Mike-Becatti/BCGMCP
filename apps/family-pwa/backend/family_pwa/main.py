from __future__ import annotations

from contextlib import asynccontextmanager
from datetime import date
import os
import time
from pathlib import Path
from typing import Any, AsyncIterator, Literal
from uuid import UUID

from fastapi import Depends, FastAPI, HTTPException, Query, Request, Response, status
from fastapi.responses import FileResponse, JSONResponse
from fastapi.staticfiles import StaticFiles
from fastapi.security import APIKeyCookie
from pydantic import BaseModel, ConfigDict, Field

from .chat import (
    ActionConflict,
    ChatService,
    OpenAIResponses,
    ModelBudgetExceeded,
    ToolExecutionFailed,
    ToolOutcomeAmbiguous,
)
from home_mcp_server.finance import workflow_contract as flow
from . import finance
from .calendar_chat import ask_calendar
from .source_reads import _identity
from .config import Settings
from .database import Database
from .mcp import McpError, StdioMcpClient
from .publication import apply_active_publication
from .security import Actor, SecurityGateway, load_security_gateway, require_csrf_header
from .tasks import TaskActions
from .source_reads import SourceReads, SourceView, CalendarRead, DeviceSourceView, DeviceRead


class HomeStaticFiles(StaticFiles):
    """Revalidate the shell by serving its current contents even on old conditional requests."""

    def file_response(self, full_path, stat_result, scope, status_code=200):
        if Path(full_path).name not in {"index.html", "sw.js"}:
            return super().file_response(full_path, stat_result, scope, status_code)
        # Docker can give different equal-length builds identical mtimes. Starlette's
        # default size/mtime ETag can then point to a previous release's JS bundle.
        response = FileResponse(full_path, stat_result=stat_result, status_code=status_code,
                                headers={"Cache-Control": "no-store"})
        del response.headers["etag"]
        del response.headers["last-modified"]
        return response


class OwnerEntry(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True)
    event_id: str = Field(pattern=r"^[a-f0-9-]{36}$")
    version: str = Field(pattern=r"^[a-f0-9]{64}$")
    title: str = Field(max_length=65536)
    start: str = Field(max_length=64)
    end: str = Field(max_length=64)
    all_day: bool
    recurring: bool


class OwnerDay(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True)
    events: list[OwnerEntry] = Field(max_length=2000)
    timezone: str = Field(min_length=1, max_length=128)


class SharedEntry(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True)
    calendar: str = Field(max_length=256)
    title: str = Field(max_length=65536)
    start: str = Field(max_length=64)
    end: str = Field(max_length=64)
    timezone: str = Field(min_length=1, max_length=128)
    all_day: bool
    mine: bool


class SharedDay(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True)
    events: list[SharedEntry] = Field(max_length=6000)


class ChatRequest(BaseModel):
    conversation_id: str | None = None
    message: str = Field(min_length=1, max_length=8_000)


class ActionResponse(BaseModel):
    conversation_id: str
    message: str
    pending_action: dict[str, Any] | None = None
    action_status: dict[str, Any] | None = None


class LoginRequest(BaseModel):
    email: str = Field(min_length=3, max_length=320)


class LoginVerifyRequest(BaseModel):
    challenge_id: str = Field(min_length=1, max_length=128)
    code: str = Field(min_length=1, max_length=32)


class TaskProposalRequest(BaseModel):
    model_config = ConfigDict(extra='forbid')
    tool_name: str = Field(min_length=1, max_length=128)
    arguments: dict[str, Any]


class TaskConfirmationRequest(BaseModel):
    model_config = ConfigDict(extra='forbid')
    binding_sha256: str = Field(pattern=r'^[a-f0-9]{64}$')


class ChatConfirmationRequest(BaseModel):
    model_config = ConfigDict(extra='forbid')
    binding_sha256: str | None = Field(default=None, pattern=r'^[a-f0-9]{64}$')


def create_app(
    settings: Settings | None = None,
    *,
    database: Database | None = None,
    security: SecurityGateway | None = None,
    mcp: Any = None,
    finance_mcp: Any = None,
    finance_approver: Any = None,
    model: Any = None,
) -> FastAPI:
    settings = settings or Settings.from_env()
    if settings.mode != "chat" or settings.tool_access != "canonical":
        finance_mcp = None
    if finance_mcp is not None and finance_mcp is mcp:
        raise ValueError("Use a dedicated finance peer.")
    if settings.google_reads not in {'off', 'read-only'}:
        raise ValueError('HOME_MCP_GOOGLE_READS must be off or read-only.')
    if settings.ha_reads not in {'off', 'read-only'}:
        raise ValueError('HOME_MCP_HA_READS must be off or read-only.')
    if 'read-only' in (settings.google_reads, settings.ha_reads):
        settings.validate()
    settings.data_directory.mkdir(parents=True, exist_ok=True)
    database = database or Database(settings.data_directory / "family-pwa.sqlite3")
    security = security or load_security_gateway(settings)
    if 'read-only' in (settings.google_reads, settings.ha_reads):
        from home_mcp_server.security.factories import CanonicalPwaSecurityGateway
        if type(security) is not CanonicalPwaSecurityGateway:
            raise ValueError('Source reads require the canonical security gateway.')
    if settings.mode == "login-only":
        mcp = None
        model = None
    else:
        mcp = mcp or StdioMcpClient(settings.mcp_command)
    if settings.mode != "login-only" and model is None and settings.openai_api_key:
        model = OpenAIResponses(
            api_key=settings.openai_api_key, model=settings.openai_model,
            max_output_tokens=settings.model_max_output_tokens,
            max_input_bytes=settings.model_max_input_bytes,
            timeout_seconds=settings.model_timeout_seconds,
            request_limit=settings.model_request_limit,
            usage_path=settings.data_directory / "chat-usage.sqlite3",
        )

    @asynccontextmanager
    async def lifespan(_: FastAPI) -> AsyncIterator[None]:
        yield
        close = getattr(mcp, "close", None)
        if close:
            await close()
        close_finance = getattr(finance_mcp, "close", None)
        if close_finance:
            await close_finance()

    app = FastAPI(title="BCG Home Family PWA", version="0.1.0", lifespan=lifespan)
    app.state.settings = settings
    app.state.database = database
    app.state.security = security
    app.state.mcp = mcp
    app.state.model = model
    active_chats = 0
    # Only questions and query plans, scoped to one authenticated session.
    calendar_turns: dict[tuple, tuple[float, list]] = {}

    @asynccontextmanager
    async def chat_slot():
        nonlocal active_chats
        if active_chats >= settings.chat_concurrency:
            raise HTTPException(status_code=429, detail="Another chat request is running; wait for it to finish.")
        active_chats += 1
        try:
            yield
        finally:
            active_chats -= 1

    @app.middleware("http")
    async def trusted_ingress(request: Request, call_next):
        if settings.environment == "production":
            try:
                security.verify_ingress(request)
                # Starlette's HTTP middleware creates a different Request for
                # routes. Reuse this exact verified request for gateway calls
                # so its canonical one-use cache is not consumed a second time.
                request.scope["family_pwa.security_request"] = request
            except HTTPException as exc:
                return JSONResponse(
                    status_code=exc.status_code,
                    content={"detail": exc.detail},
                )
            except PermissionError:
                return JSONResponse(
                    status_code=status.HTTP_401_UNAUTHORIZED,
                    content={"detail": "Trusted ingress assertion is required."},
                )
        return await call_next(request)

    @app.middleware("http")
    async def private_responses(request: Request, call_next):
        path = request.url.path
        financial = path.startswith("/api/finance/")
        if not financial and path not in {"/api/me", "/api/auth/session"}:
            return await call_next(request)
        try:
            response = await call_next(request)
        except Exception:
            if not financial:
                raise
            response = Response(status_code=503)
        if financial and response.status_code >= 400:
            # In particular, never reflect rejected request values from FastAPI validation.
            response = JSONResponse({"detail": "Finance request failed."}, status_code=response.status_code)
        response.headers["Cache-Control"] = "private, no-store"
        return response

    def security_request(request: Request) -> Request:
        return request.scope.get("family_pwa.security_request", request)

    def current_actor(request: Request) -> Actor:
        return security.authenticate(security_request(request))

    def mutation_guard(request: Request) -> None:
        require_csrf_header(request)

    def chat_service() -> ChatService:
        require_chat_enabled()
        if model is None:
            raise HTTPException(status_code=status.HTTP_503_SERVICE_UNAVAILABLE, detail="OpenAI is not configured.")
        return ChatService(
            database=database,
            mcp=mcp,
            model=model,
            security=security,
            confirmation_ttl_seconds=settings.confirmation_ttl_seconds,
            max_tool_rounds=settings.max_tool_rounds,
            tool_access=settings.tool_access,
        )

    def require_chat_enabled() -> None:
        if settings.mode == "login-only":
            raise HTTPException(status_code=503, detail="Chat and tools are disabled for this login test.")

    def task_service(*, write: bool = False, connector: str | None = None) -> TaskActions:
        require_chat_enabled()
        if settings.tool_access == 'todoist-view-only' and (write or connector == 'trello'):
            raise HTTPException(status_code=403, detail='This deployment permits routine reads only.')
        return TaskActions(database, mcp, security)

    def icloud_enabled():
        return (settings.mode == "chat" and settings.tool_access == "canonical"
                and getattr(security, "icloud_enabled", lambda: False)() is True)

    def can_manage_icloud(actor):
        return (settings.mode == "chat" and settings.tool_access == "canonical"
                and getattr(security, "can_manage_icloud", lambda _: False)(actor) is True)

    async def identity_response(actor: Actor) -> dict[str, Any]:
        return {
            "login": actor.login, "display_name": actor.display_name, "role": actor.role,
            "capabilities": {"chat": settings.mode != "login-only", "tools": settings.mode != "login-only",
                             **await finance.capabilities(finance_mcp, actor, finance_approver),
                             **({"icloud_shared": True} if icloud_enabled() else {}),
                             **({"icloud": True} if can_manage_icloud(actor) else {})},
        }

    @app.exception_handler(KeyError)
    async def not_found(_: Request, exc: KeyError) -> JSONResponse:
        return JSONResponse(status_code=404, content={"detail": str(exc).strip("'")})

    @app.exception_handler(PermissionError)
    async def forbidden(_: Request, exc: PermissionError) -> JSONResponse:
        return JSONResponse(status_code=403, content={"detail": str(exc)})

    @app.exception_handler(ValueError)
    async def bad_request(_: Request, exc: ValueError) -> JSONResponse:
        return JSONResponse(status_code=400, content={"detail": str(exc)})

    @app.exception_handler(ActionConflict)
    async def action_conflict(_: Request, exc: ActionConflict) -> JSONResponse:
        return JSONResponse(status_code=409, content={"detail": str(exc)})

    @app.exception_handler(ModelBudgetExceeded)
    async def model_budget(_: Request, exc: ModelBudgetExceeded) -> JSONResponse:
        return JSONResponse(status_code=429, content={"detail": str(exc)})

    @app.exception_handler(ToolExecutionFailed)
    async def tool_failed(_: Request, exc: ToolExecutionFailed) -> JSONResponse:
        return JSONResponse(status_code=502, content={"detail": str(exc)})

    @app.exception_handler(ToolOutcomeAmbiguous)
    async def tool_ambiguous(_: Request, exc: ToolOutcomeAmbiguous) -> JSONResponse:
        return JSONResponse(status_code=409, content={"detail": str(exc), "outcome": "ambiguous"})

    @app.exception_handler(McpError)
    async def task_unavailable(_: Request, exc: McpError) -> JSONResponse:
        return JSONResponse(status_code=502, content={'detail': 'The task service is unavailable. No automatic retry was made.'})

    @app.get("/health/live")
    async def live() -> dict[str, str]:
        return {"status": "ok"}

    @app.get("/health/ready")
    async def ready() -> JSONResponse:
        checks: dict[str, str] = {}
        if os.getenv("HOME_PWA_ACTIVATION_MARKER", "").strip():
            try:
                apply_active_publication("app", health=True)
                checks["activation"] = "ok"
            except (Exception, SystemExit):
                checks["activation"] = "failed"
        try:
            database.check()
            checks["database"] = "ok"
        except Exception:
            checks["database"] = "failed"
        if settings.mode == "login-only":
            checks["mcp"] = "disabled"
            checks["openai"] = "disabled"
        else:
            try:
                await mcp.ping()
                checks["mcp"] = "ok"
            except Exception:
                checks["mcp"] = "failed"
            checks["openai"] = "configured" if model is not None else "missing"
        ready_state = (
            checks.get("activation", "ok") == "ok"
            and checks["database"] == "ok"
            and (settings.mode == "login-only" or (checks["mcp"] == "ok" and model is not None))
        )
        return JSONResponse(status_code=200 if ready_state else 503, content={"status": "ready" if ready_state else "not_ready", "checks": checks})

    @app.get("/api/me")
    async def me(actor: Actor = Depends(current_actor)) -> dict[str, Any]:
        return await identity_response(actor)

    @app.get("/api/auth/session")
    async def auth_session(actor: Actor = Depends(current_actor)) -> dict[str, Any]:
        return await identity_response(actor)

    @app.post("/api/auth/request-code", dependencies=[Depends(mutation_guard)])
    async def request_code(body: LoginRequest, request: Request) -> dict[str, str]:
        receipt = await security.begin_login(security_request(request), body.email.strip())
        return {
            "challenge_id": receipt.challenge_id,
            "expires_at": receipt.expires_at.isoformat(),
        }

    @app.post("/api/auth/verify-code", dependencies=[Depends(mutation_guard)])
    async def verify_code(
        body: LoginVerifyRequest,
        request: Request,
        response: Response,
    ) -> dict[str, str]:
        session = await security.complete_login(
            security_request(request),
            body.challenge_id.strip(),
            body.code.strip(),
        )
        security.write_session_cookie(response, session)
        return {"status": "authenticated"}

    @app.post("/api/auth/logout", dependencies=[Depends(mutation_guard)])
    async def logout(request: Request, response: Response) -> dict[str, str]:
        await security.logout(security_request(request), response)
        return {"status": "signed_out"}

    @app.get("/api/conversations/{conversation_id}/messages")
    async def messages(conversation_id: str, actor: Actor = Depends(current_actor)) -> dict[str, Any]:
        require_chat_enabled()
        return {"messages": database.messages(conversation_id, actor.subject_id)}

    @app.post("/api/chat", response_model=ActionResponse, dependencies=[Depends(mutation_guard)])
    async def chat(body: ChatRequest, request: Request, response: Response,
                   actor: Actor = Depends(current_actor)) -> ActionResponse:
        async with chat_slot():
            require_chat_enabled()
            conversation = body.conversation_id
            if settings.google_reads == "read-only":
                if conversation is not None:
                    database.require_conversation(conversation, actor.subject_id)
                identity = _identity(actor)
                if identity is None:
                    raise HTTPException(401, "Application session is required.")
                key = (identity, conversation)
                for stale, (expires, _) in list(calendar_turns.items()):
                    if expires <= time.monotonic():
                        calendar_turns.pop(stale, None)
                previous = calendar_turns.get(key, (0, []))[1]
                answer = await ask_calendar(SourceReads(settings, security, mcp),
                                            security_request(request), actor, model, body.message, previous,
                                            manage_icloud=can_manage_icloud(actor))
                if _identity(current_actor(request)) != identity:
                    raise HTTPException(401, "Application session changed or expired.")
                calendar_turns.pop(key, None)
                if answer is not None:
                    message, turns = answer
                    if conversation is None:
                        conversation = database.create_conversation(actor.subject_id, "Home")
                    if len(calendar_turns) >= 128:
                        calendar_turns.pop(next(iter(calendar_turns)))
                    if turns:
                        calendar_turns[identity, conversation] = (time.monotonic() + 900, turns)
                    response.headers["Cache-Control"] = "no-store"
                    response.headers["X-Home-Calendar"] = "1"
                    return ActionResponse(conversation_id=conversation, message=message)
            result = await chat_service().send(actor, body.conversation_id, body.message.strip())
        return ActionResponse(**result.__dict__)

    @app.post("/api/actions/{action_id}/confirm", response_model=ActionResponse, dependencies=[Depends(mutation_guard)])
    async def confirm(action_id: str, body: ChatConfirmationRequest, actor: Actor = Depends(current_actor)) -> ActionResponse:
        async with chat_slot():
            result = await chat_service().confirm(actor, action_id, body.binding_sha256)
        return ActionResponse(**result.__dict__)

    @app.post("/api/actions/{action_id}/reject", response_model=ActionResponse, dependencies=[Depends(mutation_guard)])
    async def reject(action_id: str, actor: Actor = Depends(current_actor)) -> ActionResponse:
        result = await chat_service().reject(actor, action_id)
        return ActionResponse(**result.__dict__)

    source_cookie = APIKeyCookie(name='home_mcp_session', auto_error=False)

    def source_query(request: Request, allowed: set[str]) -> None:
        names = [key for key, _ in request.query_params.multi_items()]
        if set(names) - allowed or len(names) != len(set(names)):
            raise HTTPException(422, 'Invalid source read parameters.')

    @app.get("/api/finance/dashboard", dependencies=[Depends(source_cookie)])
    async def finance_dashboard(request: Request, actor: Actor = Depends(current_actor)) -> finance.Dashboard:
        source_query(request, set())
        return await finance.read(finance_mcp, actor, lambda: current_actor(request), finance.DASHBOARD, {})

    @app.get("/api/finance/explain", dependencies=[Depends(source_cookie)])
    async def finance_explain(request: Request, revision: int = Query(ge=1, le=finance.MAX_SAFE),
                              actor: Actor = Depends(current_actor)) -> finance.Explanation:
        source_query(request, {"revision"})
        return await finance.read(finance_mcp, actor, lambda: current_actor(request), finance.EXPLAIN,
                                  {"revision": revision})

    @app.post("/api/finance/preview", dependencies=[Depends(source_cookie), Depends(mutation_guard)])
    async def finance_preview(request: Request, body: finance.Purchase,
                              actor: Actor = Depends(current_actor)) -> finance.Quote:
        source_query(request, set())
        return await finance.read(finance_mcp, actor, lambda: current_actor(request), finance.PREVIEW,
                                  body.model_dump())

    async def workflow(request, actor, tool, body):
        source_query(request, set())
        args = body.model_dump()
        proof = None
        if tool == flow.CONFIRM:
            if finance_approver is None or _identity(current_actor(request)) != _identity(actor):
                raise HTTPException(403)
            proof = finance_approver.sign(actor.request_context, args.pop("review_sha256"))
        return await finance.read(finance_mcp, actor, lambda: current_actor(request), tool, args, approval=proof)

    @app.post("/api/finance/plan", dependencies=[Depends(source_cookie), Depends(mutation_guard)])
    async def finance_plan(request: Request, body: flow.Query, actor: Actor = Depends(current_actor)) -> flow.Plan:
        return await workflow(request, actor, flow.PLAN, body)

    @app.post("/api/finance/statement", dependencies=[Depends(source_cookie), Depends(mutation_guard)])
    async def finance_statement(request: Request, body: flow.Period, actor: Actor = Depends(current_actor)) -> flow.Statement:
        return await workflow(request, actor, flow.STATEMENT, body)

    @app.post("/api/finance/prepare", dependencies=[Depends(source_cookie), Depends(mutation_guard)])
    async def finance_prepare(request: Request, body: flow.Prepare, actor: Actor = Depends(current_actor)) -> flow.Review:
        return await workflow(request, actor, flow.PREPARE, body)

    @app.post("/api/finance/review", dependencies=[Depends(source_cookie), Depends(mutation_guard)])
    async def finance_review(request: Request, body: flow.Reference, actor: Actor = Depends(current_actor)) -> flow.Review:
        return await workflow(request, actor, flow.REVIEW, body)

    @app.post("/api/finance/cancel", dependencies=[Depends(source_cookie), Depends(mutation_guard)])
    async def finance_cancel(request: Request, body: flow.Reference, actor: Actor = Depends(current_actor)) -> flow.Cancelled:
        return await workflow(request, actor, flow.CANCEL, body)

    @app.post("/api/finance/confirm", dependencies=[Depends(source_cookie), Depends(mutation_guard)])
    async def finance_confirm(request: Request, body: flow.Approval, actor: Actor = Depends(current_actor)) -> flow.Receipt:
        return await workflow(request, actor, flow.CONFIRM, body)

    @app.post("/api/finance/receipt", dependencies=[Depends(source_cookie), Depends(mutation_guard)])
    async def finance_receipt(request: Request, body: flow.Reference, actor: Actor = Depends(current_actor)) -> flow.Receipt:
        return await workflow(request, actor, flow.RECEIPT, body)

    @app.get("/api/icloud/events", response_model=OwnerDay, dependencies=[Depends(source_cookie)])
    async def icloud_events(day: date, request: Request, response: Response,
                            actor: Actor = Depends(current_actor)) -> OwnerDay:
        if not can_manage_icloud(actor):
            raise HTTPException(403, "Calendar unavailable.")
        return await read_icloud(day, request, response, actor, "home_icloud_list_my_events", OwnerDay)

    @app.get("/api/icloud/shared", response_model=SharedDay, dependencies=[Depends(source_cookie)])
    async def shared_events(day: date, request: Request, response: Response,
                            actor: Actor = Depends(current_actor)) -> SharedDay:
        return await read_icloud(day, request, response, actor, "home_icloud_list_shared_events", SharedDay)

    async def read_icloud(day, request, response, actor, tool, schema):
        source_query(request, {"day"})
        identity = _identity(actor)
        if identity is None or not icloud_enabled():
            raise HTTPException(403, "Calendar unavailable.")
        result = await mcp.call_tool(tool, {"date": day.isoformat()}, actor.context_envelope)
        if _identity(current_actor(request)) != identity:
            raise HTTPException(401, "Application session changed or expired.")
        if result.get("isError") is not False:
            raise HTTPException(403, "Calendar unavailable.")
        try:
            agenda = schema.model_validate(result["structuredContent"])
        except Exception:
            raise HTTPException(503, "Calendar response unavailable.") from None
        response.headers["Cache-Control"] = "no-store"
        return agenda

    @app.get('/api/source-reads/google/view', response_model=SourceView, dependencies=[Depends(source_cookie)])
    async def source_view(request: Request, source_id: UUID | None = None) -> Response:
        source_query(request, {'source_id'})
        if source_id is not None and not source_id.int:
            raise HTTPException(422, 'Invalid source read parameters.')
        return await SourceReads(settings, security, mcp).read(
            security_request(request), source_id=str(source_id) if source_id is not None else None)

    @app.get('/api/source-reads/google/{source_id}/calendar', response_model=CalendarRead, dependencies=[Depends(source_cookie)])
    async def source_calendar(request: Request, source_id: UUID, chosen_date: date,
                              kind: Literal['day', 'week'],
                              ceiling: Literal['freebusy', 'summary', 'details']) -> Response:
        source_query(request, {'chosen_date', 'kind', 'ceiling'})
        if not source_id.int or request.query_params['chosen_date'] != chosen_date.isoformat():
            raise HTTPException(422, 'Invalid source read parameters.')
        return await SourceReads(settings, security, mcp).read(
            security_request(request), source_id=str(source_id), chosen_date=chosen_date.isoformat(),
            kind=kind, ceiling=ceiling)

    @app.get('/api/source-reads/home-assistant/view', response_model=DeviceSourceView, dependencies=[Depends(source_cookie)])
    async def device_view(request: Request, source_id: UUID | None = None) -> Response:
        source_query(request, {'source_id'})
        if source_id is not None and (not source_id.int or request.query_params['source_id'] != str(source_id)):
            raise HTTPException(422, 'Invalid source read parameters.')
        return await SourceReads(settings, security, mcp).read_device(
            security_request(request), source_id=str(source_id) if source_id is not None else None)

    @app.get('/api/source-reads/home-assistant/{source_id}/devices/{binding_id}', response_model=DeviceRead, dependencies=[Depends(source_cookie)])
    async def device_state(request: Request, source_id: UUID, binding_id: UUID) -> Response:
        source_query(request, set())
        if (not source_id.int or not binding_id.int or request.path_params['source_id'] != str(source_id)
                or request.path_params['binding_id'] != str(binding_id)):
            raise HTTPException(422, 'Invalid source read parameters.')
        return await SourceReads(settings, security, mcp).read_device(
            security_request(request), source_id=str(source_id), binding_id=str(binding_id))

    @app.get('/api/tasks/catalog')
    async def task_catalog(actor: Actor = Depends(current_actor)) -> dict[str, Any]:
        task_service()
        tools = security.secure_catalog(actor, await mcp.list_tools(actor.context_envelope))
        def operation_label(tool: dict[str, Any]) -> str:
            title = tool.get('title')
            if isinstance(title, str):
                title = title.strip()
                if 0 < len(title) <= 80 and all(ord(character) >= 32 for character in title):
                    return title
            return 'Task action'
        return {'operations': [
            {'tool_name': item.name, 'label': operation_label(item.tool)}
            for item in tools
            if not item.read_only and getattr(item.descriptor, 'requires_prepared_mutation', False)
            and settings.tool_access == 'canonical'
        ]}

    @app.get('/api/tasks')
    async def task_list(
        connector: str,
        cursor: str | None = None,
        calendar_timezone: str | None = Query(default=None, max_length=128),
        actor: Actor = Depends(current_actor),
    ) -> dict[str, Any]:
        return await task_service(connector=connector).list(
            actor, connector, cursor, calendar_timezone=calendar_timezone,
        )

    @app.get('/api/tasks/options')
    async def task_options(tool_name: str, target_id: str | None = None, actor: Actor = Depends(current_actor)) -> dict[str, Any]:
        return await task_service(write=True).options(actor, tool_name, target_id)

    @app.post('/api/task-proposals', dependencies=[Depends(mutation_guard)])
    async def task_propose(body: TaskProposalRequest, actor: Actor = Depends(current_actor)) -> dict[str, Any]:
        from .database import canonical_json
        if len(canonical_json(body.arguments).encode()) > 32000:
            raise HTTPException(status_code=413, detail='The task change is too large.')
        return await task_service(write=True).propose(actor, body.tool_name, body.arguments)

    @app.get('/api/task-proposals')
    async def task_recent(actor: Actor = Depends(current_actor)) -> dict[str, Any]:
        return await task_service(write=True).recent(actor)

    @app.get('/api/task-proposals/{proposal_id}')
    async def task_preview(proposal_id: str, actor: Actor = Depends(current_actor)) -> dict[str, Any]:
        return await task_service(write=True).preview(actor, proposal_id)

    @app.get('/api/task-proposals/{proposal_id}/status')
    async def task_status(proposal_id: str, actor: Actor = Depends(current_actor)) -> dict[str, Any]:
        return await task_service(write=True).status(actor, proposal_id)

    @app.post('/api/task-proposals/{proposal_id}/confirm', dependencies=[Depends(mutation_guard)])
    async def task_confirm(proposal_id: str, body: TaskConfirmationRequest, actor: Actor = Depends(current_actor)) -> dict[str, Any]:
        return await task_service(write=True).confirm(actor, proposal_id, body.binding_sha256)

    @app.post('/api/task-proposals/{proposal_id}/cancel', dependencies=[Depends(mutation_guard)])
    async def task_cancel(proposal_id: str, actor: Actor = Depends(current_actor)) -> dict[str, Any]:
        return await task_service(write=True).cancel(actor, proposal_id)

    static_directory = settings.static_directory
    if static_directory and static_directory.is_dir():
        app.mount("/", HomeStaticFiles(directory=static_directory, html=True), name="pwa")

    return app
