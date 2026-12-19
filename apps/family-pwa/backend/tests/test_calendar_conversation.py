"""Calendar planning and disclosure boundaries with synthetic Google and model peers."""
import json
from types import SimpleNamespace

from fastapi.testclient import TestClient
import pytest

from family_pwa.main import create_app
from family_pwa.chat import ModelBudgetExceeded, OpenAIResponses
from test_source_reads import settings, Peer, gateway, view, calendar, SOURCE, READ


def plan(**overrides):
    return dict({"time_only": False, "mode": "agenda", "start": "2026-01-03", "end": "2026-01-03",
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
    assert r.json()["message"].startswith("Practice is at noon.\n\n")
    assert r.json()["message"].endswith("12:00 PM to 1:00 PM \u2014 Practice")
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


def test_afternoon_followup_keeps_all_day_and_repeated_titles_despite_partial_intro(chat):
    # The simulated model only mentions Practice, omitting all other events.
    chat.events.extend([event("Early", 11, ordinary=True), event("Practice", 15, ordinary=True),
                        event("Evening", 18, ordinary=True)])
    for i in range(4):
        item = event(f"All-day event {i}", i, ordinary=True)
        item["span"] = {"kind": "date", "start": "2026-01-03", "end_exclusive": "2026-01-04"}
        chat.events.append(item)
    first = chat.send("How busy is Saturday?").json()
    assert len(first["message"].split("\n\n")[-1].splitlines()[1:]) == 8
    # Even a proposed switch to openings and a different date cannot drop agenda rows.
    chat.model.plan = plan(time_only=True, mode="free", start="2026-01-04", end="2026-01-04",
                           from_minute=720, until_minute=1080)
    second = chat.send("What about just the afternoons?", first["conversation_id"]).json()
    header, *rows = second["message"].split("\n\n")[-1].splitlines()
    assert header.endswith("6 events")
    assert len(rows) == 6
    assert [row.split(" \u2014 ", 1)[1] for row in rows] == [
        "All-day event 0", "All-day event 1", "All-day event 2", "All-day event 3", "Practice", "Practice"]
    assert "12:00 PM" in rows[4] and "3:00 PM" in rows[5]


@pytest.mark.parametrize("count", [26, 41])
def test_complete_agenda_even_above_previous_cutoff_or_summary_budget(chat, count):
    chat.events[:] = [dict(event(f"Session {i}", 13, ordinary=True),
                           id=f"00000000-0000-4000-8000-{i+1:012}") for i in range(count)]
    result = chat.send("How packed is today?").json()["message"]
    rows = result.split("\n\n")[-1].splitlines()[1:]
    assert [row.split(" \u2014 ", 1)[1] for row in rows] == [f"Session {i}" for i in range(count)]
    assert len(chat.model.calls) == (2 if count <= 40 else 1)


def test_hours_only_followup_preserves_free_time_and_duration(chat):
    chat.model.plan = plan(mode="free", minimum=60)
    cid = chat.send("Where can I fit in an hour?").json()["conversation_id"]
    chat.model.plan = plan(mode="agenda", time_only=True, from_minute=720, until_minute=810)
    reply = chat.send("Limit that to noon through 1:30", cid).json()["message"]
    assert "No matching opening" in reply
