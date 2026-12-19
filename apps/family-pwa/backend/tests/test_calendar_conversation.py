"""Calendar planning and disclosure boundaries with synthetic Google and model peers."""
import json
from types import SimpleNamespace

from fastapi.testclient import TestClient
import pytest

from family_pwa.main import create_app
from family_pwa.chat import ModelBudgetExceeded, OpenAIResponses
from test_source_reads import settings, Peer, gateway, view, calendar, SOURCE, READ


def plan(**overrides):
    return dict({"mode": "agenda", "start": "2026-01-03", "end": "2026-01-03",
                 "from_minute": 0, "until_minute": 1440, "minimum": 1, "term": ""}, **overrides)


def event(name, hour, **kwargs):
    return {"id": f"00000000-0000-4000-8000-{hour:012}", "busy": True, "title": name,
            "projection": "summary", "span": {"kind": "timed", "start": f"2026-01-03T{hour:02}:00:00Z",
            "end": f"2026-01-03T{hour+1:02}:00:00Z", "event_timezone": "UTC"}, **kwargs}


class Model:
    def __init__(self):
        self.calls = []
        self.plan = plan()
        self.after = lambda: None

    async def calendar_text(self, instructions, data, schema=None):
        self.calls.append(json.loads(json.dumps(data)))
        if schema:
            assert schema["additionalProperties"] is False
            return json.dumps(self.plan)
        self.after()
        return "Practice is at noon."


@pytest.fixture
def chat(tmp_path):
    peer, model, security = Peer(), Model(), gateway()
    events = [event("Practice", 12, ordinary=True)]
    def answer():
        peer.reply = view() if peer.calls[-1][0].endswith("/view") else dict(calendar(), items=events)
    peer.hook = answer
    app = create_app(settings(tmp_path), security=security, mcp=peer, model=model)
    with TestClient(app, base_url="https://synthetic.test") as client:
        def send(question, cid=None):
            return client.post("/api/chat", headers={"X-Home-PWA-CSRF": "1"},
                               json={"conversation_id": cid, "message": question})
        yield SimpleNamespace(send=send, client=client, peer=peer, model=model, security=security, events=events)


def test_natural_flow_and_session_scoping(chat):
    r = chat.send("How hectic is my Saturday shaping up to be?")
    assert r.status_code == 200 and r.headers["X-Home-Calendar"] == "1"
    assert r.json()["message"] == "Practice is at noon."
    data = chat.model.calls[-1]
    assert list(data["events"][0]) == ["title", "start", "end", "all_day"]
    assert all(s not in json.dumps(data) for s in (SOURCE, READ, "public-envelope", "Public calendar"))
    cid = r.json()["conversation_id"]
    chat.model.plan = plan(mode="free", from_minute=660, until_minute=840, minimum=45)
    r = chat.send("Could we squeeze in 45 minutes for lunch between eleven and two?", cid)
    assert "11:00 AM to 12:00 PM" in r.text and "1:00 PM to 2:00 PM" in r.text
    assert "hectic" in chat.model.calls[-1]["previous"][0]["question"]
    assert "Practice" not in json.dumps(chat.model.calls[-1])
    assert chat.client.get(f"/api/conversations/{cid}/messages").json()["messages"] == []
    chat.security.version += 1
    assert chat.send("What about later?", cid).status_code == 200
    assert chat.model.calls[-1]["previous"] == []
    assert len([x for x in chat.peer.calls if x[0].endswith("summary")]) == 3


@pytest.mark.parametrize("name,flags", [("AW", {}), ("Renamed exception", {"ordinary": False}),
                                         ("Sensitive", {}), ("AW", {"ordinary": True})])
def test_protected_events_and_mixed_windows_never_enter_model(chat, name, flags):
    chat.events.append(event(name, 17, **flags))
    r = chat.send("Can you walk me through my day?")
    assert name in r.text and "Practice" in r.text
    cid = r.json()["conversation_id"]
    chat.model.plan = plan(mode="last")
    assert name in chat.send("Which one is last?", cid).text
    assert len(chat.model.calls) == 2
    for marker in (name, "17:00", "18:00", "Practice", "events"):
        assert marker not in json.dumps(chat.model.calls)


def test_classification_is_internal_only(chat):
    r = chat.client.get(f"/api/source-reads/google/{SOURCE}/calendar?kind=day&chosen_date=2026-01-03&ceiling=summary")
    assert r.status_code == 200 and "ordinary" not in r.text
    chat.events[0]["ordinary"] = "true"
    assert chat.send("What am I doing?").status_code == 503
    assert len(chat.model.calls) == 1


def test_after_model_recheck_and_no_invented_tool(chat):
    chat.model.plan = plan(mode="write")
    assert "Google Calendar" in chat.send("Cancel my meeting").text
    chat.model.plan = plan(tool="delete")
    assert chat.send("Delete my calendar").status_code == 503
    chat.model.plan = plan(end="2026-01-31")
    assert "seven days" in chat.send("Tell me about January").text
    assert all(x[0].endswith("view") for x in chat.peer.calls)
    chat.model.plan = plan()
    chat.model.after = lambda: setattr(chat.security, "active", False)
    r = chat.send("What do I have going on?")
    assert r.status_code == 401 and "Practice" not in r.text


def test_shared_rolling_limit_survives_restarts(tmp_path, monkeypatch):
    monkeypatch.setattr("family_pwa.chat.time", SimpleNamespace(time=lambda: 10000))
    def client():
        return OpenAIResponses(api_key="synthetic", model="fake", request_limit=30,
                               usage_path=tmp_path / "usage.sqlite3")
    instances = [client(), client()]
    for i in range(30):
        instances[i % 2]._reserve()
    with pytest.raises(ModelBudgetExceeded):
        client()._reserve()
    monkeypatch.setattr("family_pwa.chat.time", SimpleNamespace(time=lambda: 13600))
    client()._reserve()


@pytest.mark.asyncio
async def test_calendar_model_payload_disables_tools_and_storage(monkeypatch):
    captured = []
    async def create(**payload):
        captured.append(payload)
        return SimpleNamespace(status="completed", model_dump=lambda **_: {"output": [
            {"type":"message","content":[{"type":"output_text","text":"test"}]}]})
    monkeypatch.setattr("family_pwa.chat.AsyncOpenAI", lambda **_: SimpleNamespace(responses=SimpleNamespace(create=create)))
    ai = OpenAIResponses(api_key="fake", model="fake", request_limit=1)
    assert await ai.calendar_text("read", {"question":"test"}, {"type":"object"}) == "test"
    assert captured[0]["store"] is False and "tools" not in captured[0]
    assert captured[0]["text"]["format"]["strict"] is True
    with pytest.raises(ModelBudgetExceeded):
        await ai.respond(input_items=[], tools=[])


def test_reserved_title_question_redacted_even_on_followup(chat):
    chat.events.append(event("AW", 17))
    chat.model.plan = plan(term="LocalTitle")
    response = chat.send("When is AW?")
    assert "AW" in response.text and "Practice" not in response.text
    cid = response.json()["conversation_id"]
    chat.send("Any others?", cid)
    assert "AW" not in json.dumps(chat.model.calls)
    assert len(chat.model.calls) == 2


def test_summary_failure_falls_back_to_local_result(chat):
    chat.model.after = lambda: (_ for _ in ()).throw(ModelBudgetExceeded())
    r = chat.send("Do we have much on?")
    assert "Practice" in r.text and "12:00 PM" in r.text
    assert len(chat.model.calls) == 2
