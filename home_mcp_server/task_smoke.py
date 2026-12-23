"""Finite operator TEST workflow. Never imported by the app or registered as tools.

No IO occurs on import. The CLI requires a protected, hash-bound approval and an
explicit execution flag. TEST confirmations exercise canonical binding; they do
not represent a human PWA login, click, production session, or general approval.
"""
from __future__ import annotations

import argparse
from dataclasses import dataclass, replace
from datetime import datetime, timedelta, timezone
import hashlib
from io import StringIO
import json
import os
from pathlib import Path
import re
import subprocess
from typing import Any, Mapping
from urllib.error import HTTPError
from urllib.parse import urlencode
from urllib.request import HTTPRedirectHandler, ProxyHandler, Request, build_opener
from uuid import UUID, uuid4

from .integrations.tasks.domain import TaskDomainAdapter
from .integrations.tasks.marker_evidence import _ignored, _safe_operation
from .runtime import FamilySecurityDependencies, ServerRuntime, _family_bindings
from .security import (
    Action, AuthorizedToolCall, ConnectorDirectoryRegistry, DescriptorRegistry,
    HmacContextEnvelopeCodec, OwnershipScope, PolicyEngine, PolicyRule,
    PolicySecurityKernel, PolicySnapshot, ResourceRef, RuleEffect, SharingScope,
    StartupProfile, ToolAuthorizationResult, ToolSecurityDescriptor,
)
from .security.factories import (
    DISPATCHER_AUDIENCE, DurableContextVerifier, SqliteAuditAdapter,
    SqliteProposalCoordinator, _validate_registry,
)
from .security.factory_config import load_factory_config
from .security.mutation_plans import CanonicalPreparedMutation, CreatedResourceReceipt, TargetFacts
from .security.proposals import MutationState, arguments_digest, canonical_arguments, canonical_task_digest
from .security.sqlite_store import SqliteSecurityStore
from .server import serve
from .task_broker import FamilyTaskBroker
from .todoist import TodoistClient, TodoistSettings
from .trello import TrelloReadClient, TrelloSettings


PLAN_ID = "home-task-smoke-v1"
POSITIVE_LIMIT = 12
CLEANUP_ORDER = ("CI", "CL", "CA", "CS", "TA")
SLOT_TYPES = {"TA": "todoist.task", "CA": "trello.card", "CS": "trello.card",
              "CL": "trello.checklist", "CI": "trello.checklist.item"}
ID = re.compile(r"^[A-Za-z0-9_-]{8,64}$")


class SmokeError(ValueError):
    """Stable diagnostics only. Never interpolate provider data or credentials."""


class SmokeHTTPError(SmokeError):
    def __init__(self, status):
        super().__init__("smoke.upstream_http")
        self.status = status


def utc():
    return datetime.now(timezone.utc)


def digest(value):
    return canonical_task_digest({"schema_version": 1, "purpose": PLAN_ID, "value": value})


def plain(value):
    return json.loads(canonical_arguments(value))


def require(condition, code="smoke.guard_denied"):
    if not condition:
        raise SmokeError(code)


@dataclass(frozen=True)
class Step:
    name: str
    tool: str
    intent_json: str
    creates: str | None = None

    @property
    def intent(self):
        return json.loads(self.intent_json)


class FixedPlan:
    def __init__(self, nonce, source_list, destination_list, due):
        require(re.fullmatch(r"[0-9a-f]{32}", nonce) is not None)
        require(ID.fullmatch(source_list) and ID.fullmatch(destination_list) and source_list != destination_list)
        self.nonce, self.source_list, self.destination_list, self.due = nonce, source_list, destination_list, due

    def title(self, suffix):
        return f"[Home MCP Test] {self.nonce} {suffix}"

    def step(self, number, receipts):
        def rid(slot):
            require(slot in receipts, "smoke.receipt_required")
            return receipts[slot].resource_id
        definitions = (
            lambda: ("TA-create", "todoist_create_daily_routine", {"content": self.title("TA"), "due_string": "every day"}, "TA"),
            lambda: ("CA-create", "trello_create_home_card", {"list_id": self.source_list, "name": self.title("CA"), "sharing": "private", "due": self.due}, "CA"),
            lambda: ("CS-create", "trello_create_home_card", {"list_id": self.source_list, "name": self.title("CS"), "sharing": "household", "assignee_option_id": None}, "CS"),
            lambda: ("TA-edit", "todoist_update_daily_routine", {"task_id": rid("TA"), "content": self.title("TA edited")}, None),
            lambda: ("TA-complete", "todoist_complete_daily_routine", {"task_id": rid("TA")}, None),
            lambda: ("CA-edit", "trello_update_home_card", {"card_id": rid("CA"), "name": self.title("CA edited")}, None),
            lambda: ("CA-move", "trello_move_home_card", {"card_id": rid("CA"), "list_id": self.destination_list}, None),
            lambda: ("CA-complete", "trello_complete_home_card", {"card_id": rid("CA")}, None),
            lambda: ("CL-create", "trello_create_home_checklist", {"card_id": rid("CA"), "name": self.title("CL")}, "CL"),
            lambda: ("CI-create", "trello_add_home_checklist_item", {"card_id": rid("CA"), "checklist_id": rid("CL"), "name": self.title("CI")}, "CI"),
            lambda: ("CI-edit", "trello_update_home_check_item", {"card_id": rid("CA"), "checklist_id": rid("CL"), "check_item_id": rid("CI"), "name": self.title("CI edited")}, None),
            lambda: ("CI-complete", "trello_complete_home_check_item", {"card_id": rid("CA"), "checklist_id": rid("CL"), "check_item_id": rid("CI")}, None),
        )
        require(type(number) is int and 0 <= number < POSITIVE_LIMIT, "smoke.step_bound")
        name, tool, intent, creates = definitions[number]()
        return Step(name, tool, canonical_arguments(intent).decode(), creates)


class FileJournal:
    """Fresh directory is the exclusive per-run latch; existing runs never resume."""
    def __init__(self, root, nonce):
        self.root = Path(root).resolve()
        require(re.fullmatch(r"[0-9a-f]{32}", nonce) is not None)
        private = self.root / ".mcp-auth"
        if not private.exists():
            _safe_operation(self.root, "new-directory", private)
        base = private / "task-smoke"
        self.directory = base / nonce
        _ignored(self.root, self.directory / "start.json")
        if not base.exists():
            _safe_operation(self.root, "new-directory", base)
        _safe_operation(self.root, "assert-directory", base)
        require(not self.directory.exists(), "smoke.run_already_exists")
        _safe_operation(self.root, "new-directory", self.directory)
        _safe_operation(self.root, "assert-directory", self.directory)

    def write_once(self, name, value):
        require(re.fullmatch(r"[A-Za-z0-9_.-]+\.json", name) is not None)
        path = self.directory / name
        _safe_operation(self.root, "assert-directory", self.directory)
        _safe_operation(self.root, "guard", path)
        with path.open("xb") as stream:
            stream.write(canonical_arguments(value))
            stream.flush()
            os.fsync(stream.fileno())
        _safe_operation(self.root, "protect-file", path)
        _safe_operation(self.root, "assert-file", path)


class NoRedirect(HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        raise SmokeError("smoke.redirect_denied")


class FixedHTTP:
    """Fixed HTTPS origins, bounded response/timeout, no redirects/proxies/retries."""
    def __init__(self, todoist, trello):
        self._origins = {"todoist": "https://api.todoist.com/api/v1", "trello": "https://api.trello.com/1"}
        self._headers = {
            "todoist": {"Authorization": f"Bearer {todoist.token}"},
            "trello": {"Authorization": f'OAuth oauth_consumer_key="{trello.api_key}", oauth_token="{trello.token}"'},
        }
        self._opener = build_opener(ProxyHandler({}), NoRedirect())

    def __call__(self, provider, method, path, query=None, payload=None):
        url = self._origins[provider] + path
        if query:
            url += "?" + urlencode(query)
        headers = {"Accept": "application/json", **self._headers[provider]}
        data = None
        if payload is not None:
            data = canonical_arguments(payload)
            headers["Content-Type"] = "application/json"
        try:
            with self._opener.open(Request(url, data=data, headers=headers, method=method), timeout=10) as response:
                raw = response.read(8 * 1024 * 1024 + 1)
        except HTTPError as exc:
            raise SmokeHTTPError(exc.code) from None
        except Exception:
            raise SmokeError("smoke.upstream_uncertain") from None
        require(len(raw) <= 8 * 1024 * 1024, "smoke.response_bound")
        if not raw:
            return None
        try:
            return json.loads(raw)
        except (ValueError, UnicodeError):
            raise SmokeError("smoke.invalid_upstream_json") from None


class ReceiptGuard:
    """A reduction guard, never an authorization engine. No disk IO after arm."""
    def __init__(self, plan, directories, actor, journal, backend):
        self.plan, self.directories, self.actor, self.journal, self.backend = plan, directories, actor, journal, backend
        self.receipts = {}
        self.deleted = set()
        self.provisional = set()
        self.old_ids = {"todoist": set(), "trello": set()}
        self.reads = self.writes = self.write_attempts = self.positive = self.cleanup = 0
        self.permit = None
        self.last_returned = None
        self.label_names = {}
        self.stopped = False
        self.started_at = utc()
        self.history_since = (self.started_at - timedelta(days=1)).isoformat()
        self.deadline = self.started_at + timedelta(minutes=45)

    def _id(self, slot):
        require(slot in self.receipts and slot not in self.deleted, "smoke.receipt_required")
        return self.receipts[slot].resource_id

    def expected_payload(self, step):
        a, b = step.intent, self.plan
        td, tr = self.directories["todoist"], self.directories["trello"]
        if step.name == "TA-create":
            labels = [key for key, owner in td.person_by_label_id.items() if owner == self.actor]
            require(len(labels) == 1 and labels[0] in self.label_names)
            return "todoist", "POST", "/tasks", {"content": a["content"], "description": "", "project_id": td.collection_id,
                "labels": [self.label_names[labels[0]]], "due_string": "every day", "due_lang": "en", "priority": 1}
        if step.name in {"CA-create", "CS-create"}:
            scope = SharingScope.PRIVATE if step.creates == "CA" else SharingScope.HOUSEHOLD
            markers = [key for key, value in tr.visibility_by_label_id.items() if value is scope]
            require(len(markers) == 1)
            labels = markers + ([key for key, owner in tr.person_by_label_id.items() if owner == self.actor] if step.creates == "CA" else [])
            require(len(labels) == (2 if step.creates == "CA" else 1))
            body = {"name": a["name"], "desc": "", "idList": b.source_list, "idLabels": sorted(labels), "idMembers": []}
            if step.creates == "CA":
                body["due"] = b.due
            return "trello", "POST", "/cards", body
        ta = self._id("TA")
        if step.name == "TA-edit":
            return "todoist", "POST", f"/tasks/{ta}", {"content": a["content"]}
        if step.name == "TA-complete":
            return "todoist", "POST", f"/tasks/{ta}/close", {}
        ca = self._id("CA")
        if step.name == "CA-edit": return "trello", "PUT", f"/cards/{ca}", {"name": a["name"]}
        if step.name == "CA-move": return "trello", "PUT", f"/cards/{ca}", {"idList": b.destination_list}
        if step.name == "CA-complete": return "trello", "PUT", f"/cards/{ca}", {"dueComplete": True}
        if step.name == "CL-create": return "trello", "POST", f"/cards/{ca}/checklists", {"name": a["name"], "pos": "bottom"}
        cl = self._id("CL")
        if step.name == "CI-create": return "trello", "POST", f"/checklists/{cl}/checkItems", {"name": a["name"], "checked": False, "pos": "bottom"}
        ci = self._id("CI")
        return "trello", "PUT", f"/cards/{ca}/checkItem/{ci}", ({"name": a["name"]} if step.name == "CI-edit" else {"state": "complete"})

    def arm(self, step, prepared, binding):
        require(self.permit is None and self.positive < POSITIVE_LIMIT)
        expected = self.plan.step(self.positive, self.receipts)
        require(step == expected and prepared.tool_name == step.tool and plain(prepared.intent_arguments) == step.intent)
        provider, method, path, body = self.expected_payload(step)
        require(plain(prepared.effective_payload) == {"method": method, "path": path, "body": body})
        self._arm(step.name, provider, method, path, body, binding, step.creates)
        self.positive += 1

    def _arm(self, name, provider, method, path, body, binding, creates=None):
        require(not self.stopped and self.permit is None and self.writes < 17 and utc() < self.deadline)
        require(re.fullmatch(r"[0-9a-f]{64}", binding) is not None)
        fingerprint = canonical_arguments({"provider": provider, "method": method, "path": path, "body": body or {}})
        # Durable dispatch-possible barrier BEFORE tools/call/final GETs/gate.
        self.journal.write_once(name + ".armed.json", {"kind": "TEST", "plan": PLAN_ID, "run_nonce": self.plan.nonce,
            "step": name, "binding_sha256": binding, "payload_sha256": hashlib.sha256(fingerprint).hexdigest()})
        self.permit = (fingerprint, creates)
        self.last_returned = None

    def cleanup_path(self, slot):
        identifier = self._id(slot)
        if slot == "TA": return "todoist", f"/tasks/{identifier}"
        if slot == "CI": return "trello", f"/cards/{self._id('CA')}/checkItem/{identifier}"
        return "trello", (f"/checklists/{identifier}" if slot == "CL" else f"/cards/{identifier}")

    def arm_cleanup(self, slot, prepared, binding):
        require(self.positive == POSITIVE_LIMIT and self.cleanup < 5 and slot == CLEANUP_ORDER[self.cleanup])
        provider, path = self.cleanup_path(slot)
        require(prepared.primary.resource.resource_id == self._id(slot))
        require(prepared.primary.resource.resource_type == SLOT_TYPES[slot])
        require(prepared.tool_name == "smoke_cleanup_" + slot and prepared.operation == "smoke.cleanup." + slot.casefold())
        require(plain(prepared.intent_arguments) == {"run_nonce": self.plan.nonce, "receipt_sha256": digest(self.receipts[slot].to_json())})
        require(plain(prepared.effective_payload) == {"method": "DELETE", "path": path, "body": {}})
        self._arm("cleanup-" + slot, provider, "DELETE", path, {}, binding)
        self.cleanup += 1

    def _allow_get(self, provider, path, query):
        directory = self.directories[provider]
        def ids(kind):
            return ({r.resource_id for slot, r in self.receipts.items() if slot not in self.deleted and r.resource_type == kind}
                    | {identifier for p, slot, identifier in self.provisional if p == provider and SLOT_TYPES[slot] == kind})
        if provider == "todoist":
            if path == "/comments":
                return ("TA" in self.receipts and "TA" not in self.deleted
                    and query == {"task_id": self._id("TA"), "limit": "1"})
            if path == "/tasks/completed/by_completion_date":
                try:
                    until = datetime.fromisoformat(query["until"])
                    return (self.positive == POSITIVE_LIMIT and 4 <= self.cleanup <= 5
                        and "TA" in self.receipts and "TA" not in self.deleted
                        and {key: value for key, value in query.items() if key != "cursor"} == {
                            "project_id": directory.collection_id, "since": self.history_since,
                            "until": query["until"], "limit": "100"}
                        and ("cursor" not in query or isinstance(query["cursor"], str) and 0 < len(query["cursor"]) <= 1024)
                        and self.started_at <= until <= self.deadline + timedelta(seconds=1))
                except (KeyError, TypeError, ValueError):
                    return False
            if path == f"/projects/{directory.collection_id}": return True
            if path.startswith("/labels/"): return path[8:] in directory.person_by_label_id
            if path == "/tasks": return query.get("project_id") == directory.collection_id and set(query) <= {"project_id", "cursor", "limit"}
            return path.startswith("/tasks/") and path[7:] in ids("todoist.task")
        if path in {f"/boards/{directory.collection_id}" + suffix for suffix in ("", "/labels", "/members", "/lists", "/cards/open")}:
            return True
        if path == "/members/me": return True
        if path.startswith("/labels/"):
            return path[8:] in (set(directory.person_by_label_id) | set(directory.visibility_by_label_id) | set(directory.category_by_label_id))
        if path.startswith("/lists/"): return path[7:] in {self.plan.source_list, self.plan.destination_list}
        if path.startswith("/checklists/"): return path[12:] in ids("trello.checklist")
        match = re.fullmatch(r"/cards/([A-Za-z0-9_-]+)(?:/(checklists|actions|attachments|checkItem/[A-Za-z0-9_-]+))?", path)
        return bool(match and match[1] in ids("trello.card") and (not match[2] or not match[2].startswith("checkItem/")
            or ("CA" in self.receipts and match[1] == self._id("CA") and match[2][10:] in ids("trello.checklist.item"))))

    def request(self, provider, method, path, query=None, payload=None):
        require(provider in self.directories and utc() < self.deadline)
        require(isinstance(path, str) and re.fullmatch(r"/[A-Za-z0-9_/-]+", path) and "//" not in path)
        query = query or {}
        require(not ({"key", "token", "authorization"} & {str(key).casefold() for key in query}))
        if method == "GET":
            require(payload is None and self.reads < 2500 and self._allow_get(provider, path, query), "smoke.read_denied")
            self.reads += 1
            result = self.backend(provider, method, path, query=query)
            if path.startswith("/labels/") and isinstance(result, dict):
                self.label_names[result.get("id")] = result.get("name")
            return result
        self.write_attempts += 1
        try:
            require(not self.stopped and not query and self.permit is not None and self.writes < 17, "smoke.write_denied")
            expected, creates = self.permit
            actual = canonical_arguments({"provider": provider, "method": method, "path": path, "body": payload or {}})
            require(actual == expected, "smoke.payload_denied")
        except Exception:
            self.stopped, self.permit = True, None
            raise
        self.permit = None  # Consume BEFORE the one network attempt; never retry.
        self.writes += 1
        try:
            result = self.backend(provider, method, path, payload=payload)
        except Exception:
            self.stopped = True
            raise
        if creates:
            identifier = result.get("id") if isinstance(result, dict) else None
            require(isinstance(identifier, str) and ID.fullmatch(identifier) and identifier not in self.old_ids[provider], "smoke.create_identity_invalid")
            require(identifier not in {r.resource_id for r in self.receipts.values()}, "smoke.create_identity_reused")
            self.last_returned = identifier
            self.provisional.add((provider, creates, identifier))  # Typed readback only.
        return result

    def adopt(self, slot, receipt, proposal_id):
        require(slot not in self.receipts and isinstance(receipt, CreatedResourceReceipt))
        provider = "todoist" if slot == "TA" else "trello"
        parent = self._id("CA") if slot == "CL" else self._id("CL") if slot == "CI" else None
        require(receipt.resource_type == SLOT_TYPES[slot] and receipt.resource_id == self.last_returned)
        require(receipt.collection_id == self.directories[provider].collection_id and receipt.parent_resource_id == parent)
        require(receipt.owner_principal_id == (None if slot == "CS" else self.actor))
        require(receipt.sharing_scope is (SharingScope.HOUSEHOLD if slot == "CS" else SharingScope.PRIVATE))
        self.journal.write_once(slot + ".receipt.json", {"run_nonce": self.plan.nonce, "proposal_id": proposal_id, "receipt": receipt.to_json()})
        self.receipts[slot] = receipt
        self.provisional.discard((provider, slot, receipt.resource_id))


class OutcomeTap:
    def __init__(self, adapter, harness):
        self.adapter, self.harness = adapter, harness

    def __getattr__(self, name):
        return getattr(self.adapter, name)

    def execute_once(self, prepared, *, before_effect):
        outcome = self.adapter.execute_once(prepared, before_effect=before_effect)
        self.harness.last_outcome = outcome
        return outcome


class SmokeHarness:
    def __init__(self, config, bindings, clients, guard, journal, database_path, key, actor_a, actor_b):
        self.config, self.bindings, self.clients, self.guard, self.journal = config, bindings, clients, guard, journal
        self.actor_a, self.actor_b, self.last_outcome = actor_a, actor_b, None
        require(not Path(database_path).exists(), "smoke.database_exists")
        self.store = SqliteSecurityStore(Path(database_path), config, key, session_lifetime=timedelta(hours=1), idle_lifetime=timedelta(hours=1))
        self.codec = HmacContextEnvelopeCodec(key)
        kernel = PolicySecurityKernel(config.descriptors, PolicyEngine(config.policy), person_labels=config.person_labels, connector_directories=config.connector_directories)
        self.coordinator = SqliteProposalCoordinator(self.store, kernel)
        deps = FamilySecurityDependencies(DurableContextVerifier(self.codec, self.store), kernel, SqliteAuditAdapter(self.store, config.descriptors), self.coordinator)
        runtime = ServerRuntime(StartupProfile.FAMILY, bindings, config.descriptors, deps)
        self.broker = FamilyTaskBroker(runtime, {provider: lambda ctx, preflight, p=provider: self.adapter(ctx, p) for provider in clients})
        self.runtime = replace(runtime, task_broker=self.broker)
        self.contexts = {m.principal_id: self.store.context_for_login(m.login, now=utc()) for m in config.members if m.principal_id in {actor_a, actor_b}}
        self.expected_revisions = {}
        self.action_baselines = {}
        self.used_evidence = None

    def adapter(self, context, provider):
        directory = self.config.connector_directories.for_collection(provider, self.guard.directories[provider].collection_id)
        return OutcomeTap(TaskDomainAdapter(todoist=self.clients.get("todoist"), trello=self.clients.get("trello"),
            directory=directory, canonical_digest=canonical_task_digest, context=context), self)

    def rpc(self, context, method, params, *, evidence=None, envelope=None):
        artifact = envelope if envelope is not None else self.codec.mint(context, audience=DISPATCHER_AUDIENCE, now=utc(), lifetime=timedelta(minutes=5))
        metadata = {"com.becatti.bcgmcp/request-context": artifact}
        if evidence is not None: metadata["com.becatti.bcgmcp/proposal"] = evidence
        output = StringIO()
        serve(StringIO(json.dumps({"jsonrpc": "2.0", "id": 1, "method": method, "params": {**params, "_meta": metadata}}) + "\n"), output, self.runtime)
        return json.loads(output.getvalue())

    def _read_root(self, slot, context=None):
        ctx = context or self.contexts[self.actor_a]
        provider = "todoist" if slot == "TA" else "trello"
        name = "todoist_list_daily_routines" if slot == "TA" else "trello_list_home_cards"
        binding = self.bindings[name]
        adapter = self.broker._adapter(ctx, binding, {}, utc())
        facts = adapter.get_target(name, self.guard._id(slot))
        receipt = self.guard.receipts[slot]
        require(facts.primary.owner_principal_id == receipt.owner_principal_id
            and facts.primary.sharing is receipt.sharing_scope and facts.primary.collection_id == receipt.collection_id,
            "smoke.classification_changed")
        resource = self.broker._actual_resource(ctx, binding, facts.primary, adapter.directory.collection_id)
        decision = self.runtime.security.kernel.batch_authorize(ctx, name, (resource,), utc())[0]
        call = AuthorizedToolCall(ctx, binding.descriptor, resource, {}, decision) if decision.allowed else None
        self.runtime.security.audit.record_authorization(ctx, name, ToolAuthorizationResult(decision, call), now=utc())
        require(decision.allowed, "smoke.read_not_authorized")
        return adapter, facts

    def check_current(self, *, update_slot=None, action_types=(), slots=("TA", "CA", "CS")):
        for slot in slots:
            if slot not in self.guard.receipts or slot in self.guard.deleted: continue
            adapter, facts = self._read_root(slot)
            if slot != update_slot and slot in self.expected_revisions:
                require(self.expected_revisions[slot] == facts.revision_digest, "smoke.external_change")
            self.expected_revisions[slot] = facts.revision_digest
            if slot == "TA":
                comments = self.guard.request("todoist", "GET", "/comments", query={"task_id": self.guard._id("TA"), "limit": "1"})
                require(isinstance(comments, dict) and comments.get("results") == [] and comments.get("next_cursor") is None,
                        "smoke.external_comment")
            else:
                # Known available metadata: detect added attachments/comments or
                # action history drift. No claim to enumerate all Butler rules.
                card = self.guard._id(slot)
                require(self.guard.request("trello", "GET", f"/cards/{card}/attachments") == [], "smoke.external_attachment")
                actions = self.guard.request("trello", "GET", f"/cards/{card}/actions", query={"limit": "100", "filter": "all"})
                require(isinstance(actions, list) and len(actions) < 100, "smoke.action_bound")
                require(not any(action.get("type") in {"commentCard", "addAttachmentToCard", "moveCardFromBoard", "moveCardToBoard"} for action in actions), "smoke.observed_automation_or_edit")
                previous = self.action_baselines.get(slot)
                if slot != update_slot and previous is not None:
                    require(digest(actions) == digest(previous), "smoke.external_activity")
                elif previous is not None:
                    old_ids = {action["id"] for action in previous}
                    new_ids = {action["id"] for action in actions}
                    require(old_ids <= new_ids and len(new_ids - old_ids) <= 1, "smoke.external_activity")
                    initial = next((value for value in previous if value.get("type") == "createCard"), None)
                    require(initial is not None, "smoke.action_metadata_unavailable")
                    for action in actions:
                        if action["id"] not in old_ids:
                            require(action.get("type") in action_types
                                and action.get("idMemberCreator") == initial.get("idMemberCreator")
                                and action.get("appCreator") == initial.get("appCreator"), "smoke.observed_automation_or_edit")
                else:
                    require(len(actions) == 1 and actions[0].get("type") == "createCard"
                            and actions[0].get("idMemberCreator"), "smoke.action_metadata_unavailable")
                self.action_baselines[slot] = plain(actions)

    def test_confirmation(self, step, preview, prepared):
        require(step == self.guard.plan.step(self.guard.positive, self.guard.receipts))
        require(preview.tool_name == step.tool and preview.operation == prepared.operation)
        require(preview.arguments_sha256 == arguments_digest(step.intent) and plain(preview.preview) == plain(prepared.confirmation_summary))
        proof = self.coordinator.confirm_prepared(self.contexts[self.actor_a], preview.id, preview.binding_sha256, now=utc())
        self.journal.write_once(step.name + ".confirmed.json", {"kind": "TEST", "step": step.name,
            "proposal_id": preview.id, "binding_sha256": preview.binding_sha256, "intent_sha256": preview.arguments_sha256})
        return proof

    def positive_step(self):
        try:
            self._positive_step()
        except Exception:
            self.guard.stopped = True
            self.guard.permit = None
            raise

    def _positive_step(self):
        require(not self.guard.stopped, "smoke.run_stopped")
        step = self.guard.plan.step(self.guard.positive, self.guard.receipts)
        self.check_current()
        ctx = self.contexts[self.actor_a]
        response = self.rpc(ctx, "home/proposals/create", {"tool_name": step.tool, "arguments": step.intent})
        require("result" in response, "smoke.proposal_denied")
        preview = self.coordinator.get_preview(ctx, response["result"]["proposal_id"], now=utc())
        binding, intent = self.broker._intent(step.tool, step.intent)
        _, _, fresh = self.broker._prepare(ctx, binding, intent, utc())
        proof = self.test_confirmation(step, preview, fresh)
        stored = self.coordinator.load_prepared_for_dispatch(ctx, proof.evidence, step.tool, step.intent, now=utc())
        self.guard.arm(step, stored, preview.binding_sha256)
        self.last_outcome = None
        result = self.rpc(ctx, "tools/call", {"name": step.tool, "arguments": step.intent}, evidence=proof.evidence)
        require(not result.get("result", {}).get("isError", True), "smoke.effect_not_verified")
        require(self.guard.permit is None and self.last_outcome is not None and self.last_outcome.state == "succeeded")
        if step.name == "TA-complete": require(self.last_outcome.effect == "occurrence_advanced", "smoke.recurrence_not_verified")
        if step.creates:
            require(len(self.last_outcome.created_receipts) == 1)
            self.guard.adopt(step.creates, self.last_outcome.created_receipts[0], preview.id)
        self.journal.write_once(step.name + ".outcome.json", {"kind": "TEST", "state": "succeeded", "proposal_id": preview.id})
        self.used_evidence = (step.tool, step.intent, proof.evidence)
        root = "TA" if step.tool.startswith("todoist_") else "CS" if step.creates == "CS" else "CA"
        action_types = {"CA-edit": ("updateCard",), "CA-move": ("updateCard",), "CA-complete": ("updateCard",),
                        "CL-create": ("addChecklistToCard",), "CI-create": ("createCheckItem",),
                        "CI-edit": ("updateCheckItem",), "CI-complete": ("updateCheckItemStateOnCard",)}
        self.check_current(update_slot=root, action_types=action_types.get(step.name, ()))

    def negatives(self):
        before = self.guard.write_attempts
        b = self.contexts[self.actor_b]
        for tool, intent in (
            ("todoist_update_daily_routine", {"task_id": self.guard._id("TA"), "content": self.guard.plan.title("forbidden")}),
            ("trello_update_home_card", {"card_id": self.guard._id("CA"), "name": self.guard.plan.title("forbidden")}),
        ):
            require("error" in self.rpc(b, "home/proposals/create", {"tool_name": tool, "arguments": intent}), "smoke.negative_failed")
        reads = self.guard.reads
        require("error" in self.rpc(b, "home/tasks/list", {"connector": "trello"}, envelope="not-a-context"))
        require(self.guard.reads == reads, "smoke.context_reached_provider")
        require(self.used_evidence is not None)
        tool, intent, evidence = self.used_evidence
        replay = self.rpc(self.contexts[self.actor_a], "tools/call", {"name": tool, "arguments": intent}, evidence=evidence)
        require(replay.get("result", {}).get("isError") is True, "smoke.replay_failed")
        adapter, facts = self._read_root("CS", b)
        projection = adapter.project_authorized(facts)
        require(projection["id"] == self.guard._id("CS") and facts.primary.sharing is SharingScope.HOUSEHOLD)
        require(self.guard.write_attempts == before, "smoke.negative_reached_transport")

    def unknown_negatives(self, database_path, key):
        """Deliberately unbound directory fixture, never upstream retagging."""
        directories = tuple(replace(directory, person_by_label_id={identifier: None if owner == self.actor_a else owner
            for identifier, owner in directory.person_by_label_id.items()}) for directory in (
                self.config.connector_directories.for_collection(provider, value.collection_id)
                for provider, value in self.guard.directories.items()))
        config = replace(self.config, household_id=uuid4(), connector_directories=ConnectorDirectoryRegistry(directories))
        negative = SmokeHarness(config, self.bindings, self.clients, self.guard, self.journal, database_path, key, self.actor_a, self.actor_b)
        before = self.guard.write_attempts
        for tool, intent in (("todoist_update_daily_routine", {"task_id": self.guard._id("TA"), "content": self.guard.plan.title("unknown")}),
                             ("trello_update_home_card", {"card_id": self.guard._id("CA"), "name": self.guard.plan.title("unknown")})):
            require("error" in negative.rpc(negative.contexts[self.actor_a], "home/proposals/create", {"tool_name": tool, "arguments": intent}), "smoke.unknown_failed")
        require(self.guard.write_attempts == before, "smoke.unknown_reached_transport")

    def cleanup_facts(self, slot, context, coordinator):
        receipt = self.guard.receipts[slot]
        tool = "smoke_cleanup_" + slot
        intent = {"run_nonce": self.guard.plan.nonce, "receipt_sha256": digest(receipt.to_json())}
        grant = coordinator.authorize_preflight(context, tool, intent, now=utc())
        coordinator.validate_preflight(context, grant.token, tool, intent, now=utc())
        root = "TA" if slot == "TA" else "CS" if slot == "CS" else "CA"
        self.check_current(slots=(root,))
        adapter, facts = self._read_root(root)
        if root in self.expected_revisions:
            require(facts.revision_digest == self.expected_revisions[root], "smoke.external_change")
        if slot == "TA":
            # Project filter is documented. Do not rely on a server parent filter:
            # validate scope/parent fields and discard unrelated content in memory.
            query = {"project_id": self.guard.directories["todoist"].collection_id,
                     "since": self.guard.history_since, "until": (utc() + timedelta(seconds=1)).isoformat(), "limit": "100"}
            cursors = set()
            for _ in range(10):
                completed = self.guard.request("todoist", "GET", "/tasks/completed/by_completion_date", query=query)
                require(isinstance(completed, dict) and isinstance(completed.get("items"), list)
                    and len(completed["items"]) <= 100, "smoke.unknown_history")
                for item in completed["items"]:
                    require(isinstance(item, dict) and isinstance(item.get("id"), str) and ID.fullmatch(item["id"])
                        and item.get("project_id") == query["project_id"] and "parent_id" in item
                        and (item["parent_id"] is None or isinstance(item["parent_id"], str) and ID.fullmatch(item["parent_id"])),
                        "smoke.unknown_history")
                    require(item["parent_id"] != self.guard._id("TA"), "smoke.completed_child")
                cursor = completed.get("next_cursor")
                if cursor is None:
                    break
                require(isinstance(cursor, str) and 0 < len(cursor) <= 1024 and cursor not in cursors, "smoke.unknown_history")
                cursors.add(cursor)
                query["cursor"] = cursor
            else:
                raise SmokeError("smoke.history_bound")
        else:
            projection = adapter.project_authorized(facts)
            actual = {entry["id"]: {item["id"] for item in entry["items"]} for entry in projection["checklists"]}
            expected = {}
            if root == "CA" and "CL" not in self.guard.deleted:
                expected[self.guard._id("CL")] = {self.guard._id("CI")} if "CI" not in self.guard.deleted else set()
            require(actual == expected, "smoke.unreceipted_collateral")
            require(self.guard.request("trello", "GET", f"/cards/{self.guard._id(root)}/attachments") == [], "smoke.external_attachment")
        resource = ResourceRef(context.household_id, receipt.resource_type, receipt.resource_id,
            owner_principal_id=receipt.owner_principal_id, collection_id=receipt.collection_id, sharing_scope=receipt.sharing_scope)
        _, path = self.guard.cleanup_path(slot)
        cleanup_digest = digest({"root_revision": facts.revision_digest, "slot": slot,
                                 "run_nonce": self.guard.plan.nonce, "collateral": "checked_empty"})
        return CanonicalPreparedMutation(tool, "smoke.cleanup." + slot.casefold(), intent,
            {"method": "DELETE", "path": path, "body": {}}, TargetFacts(resource, None, cleanup_digest), (),
            {"schema_version": 1, "summary": "Delete this run's test artifact", "changes": {"Test slot": slot}}, cleanup_digest, utc())

    def cleanup_all(self, database_path, key):
        require(self.guard.positive == POSITIVE_LIMIT and set(self.guard.receipts) == set(SLOT_TYPES))
        descriptors, rules = [], []
        for slot, receipt in self.guard.receipts.items():
            def resolve(ctx, args, r=receipt):
                return ResourceRef(ctx.household_id, r.resource_type, r.resource_id, owner_principal_id=r.owner_principal_id,
                                   collection_id=r.collection_id, sharing_scope=r.sharing_scope)
            descriptor = ToolSecurityDescriptor("operator." + slot, 1, "smoke_cleanup_" + slot, Action.DELETE,
                "smoke.cleanup." + slot.casefold(), receipt.resource_type, "todoist" if slot == "TA" else "trello", resolve,
                requires_prepared_mutation=True)
            descriptors.append(descriptor)
            rules.append(PolicyRule(uuid4(), RuleEffect.ALLOW, Action.DELETE, descriptor.operation, receipt.resource_type,
                principal_id=self.actor_a, resource_id=receipt.resource_id, collection_id=receipt.collection_id,
                ownership_scope=OwnershipScope.SHARED if slot == "CS" else OwnershipScope.SELF))
        config = replace(self.config, household_id=uuid4(), descriptors=DescriptorRegistry(descriptors), policy=PolicySnapshot.create(1, rules))
        require(not Path(database_path).exists(), "smoke.database_exists")
        store = SqliteSecurityStore(Path(database_path), config, key, session_lifetime=timedelta(hours=1), idle_lifetime=timedelta(hours=1))
        kernel = PolicySecurityKernel(config.descriptors, PolicyEngine(config.policy), connector_directories=config.connector_directories)
        coordinator = SqliteProposalCoordinator(store, kernel)
        context = store.context_for_login(config.members[0].login, now=utc())
        require(context.principal_id == self.actor_a)
        for slot in CLEANUP_ORDER:
            self.check_current()
            lease = None
            before = self.guard.writes
            try:
                first = self.cleanup_facts(slot, context, coordinator)
                preview = coordinator.create_prepared(context, first, now=utc())
                require(preview.arguments_sha256 == arguments_digest(first.intent_arguments) and plain(preview.preview) == plain(first.confirmation_summary))
                proof = coordinator.confirm_prepared(context, preview.id, preview.binding_sha256, now=utc())
                self.journal.write_once("cleanup-" + slot + ".confirmed.json", {"kind": "TEST", "proposal_id": preview.id, "binding_sha256": preview.binding_sha256})
                self.guard.arm_cleanup(slot, first, preview.binding_sha256)
                lease = coordinator.claim_prepared(context, proof.evidence, self.cleanup_facts(slot, context, coordinator), now=utc())
                executing_facts = self.cleanup_facts(slot, context, coordinator)
                coordinator.mark_executing(lease, now=utc(), current_prepared=executing_facts)
                fresh = self.cleanup_facts(slot, context, coordinator)
                provider, path = self.guard.cleanup_path(slot)
                coordinator.validate_before_effect(context, lease, fresh, now=utc())
                self.guard.request(provider, "DELETE", path)
                if slot in {"TA", "CA", "CS"}:
                    try:
                        self.guard.request(provider, "GET", path)
                    except SmokeHTTPError as exc:
                        require(exc.status == 404, "smoke.cleanup_uncertain")
                    else: raise SmokeError("smoke.cleanup_uncertain")
                else:
                    adapter, facts = self._read_root("CA")
                    projected = adapter.project_authorized(facts)
                    remaining = {entry["id"] for entry in projected["checklists"]} | {item["id"] for entry in projected["checklists"] for item in entry["items"]}
                    require(self.guard._id(slot) not in remaining, "smoke.cleanup_uncertain")
                coordinator.record_prepared_outcome(lease, MutationState.SUCCEEDED, now=utc())
                self.guard.deleted.add(slot)
                self.journal.write_once("cleanup-" + slot + ".outcome.json", {"kind": "TEST", "state": "succeeded", "proposal_id": preview.id})
                self.check_current(update_slot="CA" if slot in {"CI", "CL"} else None,
                                   action_types=("deleteCheckItem",) if slot == "CI" else ("removeChecklistFromCard",))
            except Exception:
                self.guard.stopped = True
                self.guard.permit = None
                if lease is not None:
                    try:
                        coordinator.record_prepared_outcome(lease, MutationState.AMBIGUOUS_AFTER_DISPATCH if self.guard.writes != before else MutationState.FAILED_BEFORE_EFFECT, now=utc())
                    except Exception:
                        pass  # A terminal result is never overwritten on journal failure.
                raise SmokeError("smoke.cleanup_stopped") from None


def isolated_config(source, bindings, actor_a, actor_b):
    registry = DescriptorRegistry(binding.descriptor for binding in bindings.values())
    _validate_registry(source.descriptors, registry)
    require(actor_a != actor_b and {actor_a, actor_b} <= {m.principal_id for m in source.members})
    members = tuple(replace(member, membership_id=uuid4(), login=f"member{index}@smoke.test", display_name=f"Smoke member {index}",
        tailscale_subject="", tailscale_login="") for index, member in enumerate(sorted(source.members, key=lambda m: m.principal_id != actor_a)))
    allowed = {descriptor.operation for descriptor in registry.list() if descriptor.resource_type in {"todoist.task", "trello.card", "todoist.option", "trello.option"}}
    # Preserve applicable DENY/role rules too. Filtering only principal ALLOWs
    # could widen authority; the fixed transport plan supplies further reduction.
    rules = tuple(replace(rule, rule_id=uuid4()) for rule in source.policy.rules if rule.operation in allowed)
    return replace(source, household_id=uuid4(), household_name="Isolated operator smoke", members=members,
                   descriptors=registry, policy=PolicySnapshot.create(1, rules))


def _bindings_for(settings):
    keys = {key: value for key, value in os.environ.items() if key.startswith("HOME_MCP_")}
    try:
        for key in keys: del os.environ[key]
        os.environ.update(settings)
        return _family_bindings()
    finally:
        for key in tuple(os.environ):
            if key.startswith("HOME_MCP_"): del os.environ[key]
        os.environ.update(keys)


def _read_protected(root, path, expected=None):
    path = Path(path).resolve()
    _ignored(root, path)
    _safe_operation(root, "assert-file", path)
    require(path.stat().st_size <= 4 * 1024 * 1024, "smoke.input_bound")
    raw = path.read_bytes()
    if expected is not None:
        require(isinstance(expected, str) and re.fullmatch(r"[0-9a-f]{64}", expected)
                and hashlib.sha256(raw).hexdigest() == expected, "smoke.input_hash")
    return raw


def _verify_runtime(root, commit):
    """Offline cohort check; no fetch/config writes and no private Git output."""
    require(isinstance(commit, str) and re.fullmatch(r"[0-9a-f]{40}", commit), "smoke.runtime_revision")
    env = {key: value for key, value in os.environ.items()
           if key != "GIT_CONFIG_COUNT" and not key.startswith(("GIT_CONFIG_KEY_", "GIT_CONFIG_VALUE_"))}

    def git(*args):
        return subprocess.check_output(["git", "-C", str(root), *args], env=env, stderr=subprocess.DEVNULL).decode().strip()

    paths = {path for path in git("ls-tree", "-r", "--name-only", commit, "--", "home_mcp_server").splitlines()
             if path.endswith((".py", ".sql")) and path != "home_mcp_server/task_smoke.py"}
    actual = {path.relative_to(root).as_posix() for pattern in ("*.py", "*.sql")
              for path in (root / "home_mcp_server").rglob(pattern) if path.name != "task_smoke.py"}
    require(paths and actual == paths, "smoke.runtime_scope_changed")
    paths.update({"apps/family-pwa/deploy/local-secret-file.ps1", "apps/family-pwa/deploy/save-openai-key.ps1"})
    for path in sorted(paths):
        require(git("rev-parse", f"{commit}:{path}") == git("hash-object", "--path=" + path, path), "smoke.runtime_changed")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--approval")
    parser.add_argument("--approval-sha256")
    parser.add_argument("--execute-operator-test-plan", action="store_true")
    args = parser.parse_args()
    if not args.execute_operator_test_plan:
        print(json.dumps({"plan": PLAN_ID, "state": "not_executed"}))
        return
    journal = guard = None
    try:
        root = Path(__file__).resolve().parent.parent
        path = Path(args.approval).resolve()
        require(args.approval_sha256 is not None, "smoke.approval_hash")
        raw = _read_protected(root, path, args.approval_sha256)
        approval = json.loads(raw)
        expected_keys = {"schema_version", "plan", "run_nonce", "harness_sha256", "runtime_commit", "policy_path", "policy_sha256", "metadata_files", "actor_a", "actor_b", "todoist_project_id", "trello_board_id", "root_env_path", "todoist_token_path"}
        require(set(approval) == expected_keys and approval["schema_version"] == 1 and approval["plan"] == PLAN_ID)
        require(re.fullmatch(r"[0-9a-f]{24}", approval["trello_board_id"]) is not None, "smoke.full_board_required")
        require(approval["harness_sha256"] == hashlib.sha256(Path(__file__).read_bytes()).hexdigest(), "smoke.source_hash")
        _verify_runtime(root, approval["runtime_commit"])
        for entry in [{"path": approval["policy_path"], "sha256": approval["policy_sha256"]}, *approval["metadata_files"]]:
            require(set(entry) == {"path", "sha256"})
            _read_protected(root, entry["path"], entry["sha256"])
        require(len(approval["metadata_files"]) == 2)
        source = load_factory_config(Path(approval["policy_path"]))
        a, b = UUID(approval["actor_a"]), UUID(approval["actor_b"])
        directories = {provider: source.connector_directories.for_collection(provider, approval[provider + ("_project_id" if provider == "todoist" else "_board_id")]) for provider in ("todoist", "trello")}
        require(all(directories.values()))
        credentials = {}
        env_path, token_path = Path(approval["root_env_path"]), Path(approval["todoist_token_path"])
        for line in _read_protected(root, env_path).decode("utf-8-sig").splitlines():
            key, separator, value = line.partition("=")
            if separator and key.strip() in {"HOME_MCP_TRELLO_API_KEY", "HOME_MCP_TRELLO_TOKEN"}:
                credentials[key.strip()] = value.strip().strip("\"'")
        ts = TodoistSettings(_read_protected(root, token_path).decode("utf-8-sig").strip(), approval["todoist_project_id"], access="read-write")
        tr = TrelloSettings(credentials["HOME_MCP_TRELLO_API_KEY"], credentials["HOME_MCP_TRELLO_TOKEN"], approval["trello_board_id"], access="read-write")
        ts.validate(); tr.validate()
        bindings = _bindings_for({"HOME_MCP_TODOIST_TOKEN": "syntheticToken000000000000", "HOME_MCP_TODOIST_PROJECT_ID": ts.project_id,
            "HOME_MCP_TODOIST_ACCESS": "read-write", "HOME_MCP_TRELLO_API_KEY": "syntheticKey", "HOME_MCP_TRELLO_TOKEN": "syntheticToken",
            "HOME_MCP_TRELLO_BOARD_SHORT_LINK": tr.board_short_link, "HOME_MCP_TRELLO_ACCESS": "read-write"})
        config = isolated_config(source, bindings, a, b)
        journal = FileJournal(root, approval["run_nonce"])
        journal.write_once("start.json", {"plan": PLAN_ID, "kind": "TEST", "approval_sha256": args.approval_sha256,
            "harness_sha256": approval["harness_sha256"], "runtime_commit": approval["runtime_commit"]})
        backend = FixedHTTP(ts, tr)
        due = (utc() + timedelta(days=7)).strftime("%Y-%m-%dT%H:%M:00.000Z")
        # Placeholders have no authority: only the canonical options RPC below
        # can select real lists. No provider IO bypasses collection preflight.
        plan = FixedPlan(approval["run_nonce"], "unselectedlist01", "unselectedlist02", due)
        guard = ReceiptGuard(plan, directories, a, journal, backend)
        clients = {"todoist": TodoistClient(ts), "trello": TrelloReadClient(tr)}
        for provider, client in clients.items():
            client._request = lambda method, path, query=None, payload=None, p=provider: guard.request(p, method, path, query, payload)
        key = os.urandom(32)
        harness = SmokeHarness(config, bindings, clients, guard, journal, journal.directory / "security.sqlite3", key, a, b)
        # Database keys retained privately for exact-ID reconciliation, never stdout.
        for name, value in (("context-key.json", {"key_hex": key.hex()}),): journal.write_once(name, value)
        # Canonical collection gate before baseline inventory GETs.
        ctx = harness.contexts[a]
        options = harness.rpc(ctx, "home/tasks/options", {"tool_name": "trello_create_home_card"})
        require("result" in options, "smoke.options_denied")
        selected = sorted(value["id"] for value in options["result"]["destinations"])
        require(len(set(selected)) == len(selected) and len(selected) >= 2 and all(ID.fullmatch(value) for value in selected), "smoke.two_lists_required")
        guard.plan = FixedPlan(approval["run_nonce"], selected[0], selected[1], due)
        for provider, tool in (("todoist", "todoist_list_daily_routines"), ("trello", "trello_list_home_cards")):
            harness.broker._adapter(ctx, bindings[tool], {}, utc())
            values = clients[provider].list_tasks()["tasks"] if provider == "todoist" else clients[provider].list_cards()["cards"]
            require(len(values) < 1000, "smoke.inventory_bound")
            guard.old_ids[provider] = {value["id"] for value in values}
        for _ in range(POSITIVE_LIMIT): harness.positive_step()
        harness.negatives()
        unknown_key = os.urandom(32)
        journal.write_once("negative-key.json", {"key_hex": unknown_key.hex()})
        harness.unknown_negatives(journal.directory / "negative.sqlite3", unknown_key)
        cleanup_key = os.urandom(32)
        journal.write_once("cleanup-key.json", {"key_hex": cleanup_key.hex()})
        harness.cleanup_all(journal.directory / "cleanup.sqlite3", cleanup_key)
        receipt_hashes = {slot: digest(receipt.to_json()) for slot, receipt in guard.receipts.items()}
        journal.write_once("done.json", {"kind": "TEST", "state": "succeeded", "positive_effects": guard.positive, "cleanup_effects": guard.cleanup, "receipt_hashes": receipt_hashes})
        print(json.dumps({"plan": PLAN_ID, "kind": "TEST", "state": "succeeded", "positive_effects": guard.positive, "cleanup_effects": guard.cleanup,
                          "receipt_directory": journal.directory.relative_to(root).as_posix(), "receipt_sha256": digest(receipt_hashes)}))
    except Exception as exc:
        code = str(exc) if isinstance(exc, SmokeError) and re.fullmatch(r"smoke\.[a-z_]+", str(exc)) else "smoke.review_required"
        if journal is not None:
            try:
                journal.write_once("stopped.json", {"kind": "TEST", "state": "stopped", "code": code,
                    "provider_write_attempts": guard.writes if guard is not None else 0, "automatic_retry": False})
            except Exception:
                pass  # The existing exclusive run barrier still prevents rerun.
        print(json.dumps({"plan": PLAN_ID, "state": "stopped", "code": code, "automatic_retry": False}))
        raise SystemExit(1) from None


if __name__ == "__main__":
    main()
