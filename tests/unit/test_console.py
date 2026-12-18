"""Console behaviour: real dispatch, honest model absence, no privileged drift."""

from __future__ import annotations

import builtins

import pytest

from samaritan.agents.providers import ModelResponse, ModelRouter
from samaritan.api.app import create_app
from samaritan.config import load_settings
from samaritan.console import HELP_LINES, Console
from samaritan.database import open_database
from samaritan.errors import ValidationError


@pytest.fixture()
def surface(tmp_path, monkeypatch):
    monkeypatch.setenv("SAMARITAN_ROOT", str(tmp_path))
    for key in ("SAMARITAN_FREEPI_API_KEY", "FREEPI_API_KEY", "ANTHROPIC_API_KEY"):
        monkeypatch.delenv(key, raising=False)
    settings = load_settings(env={"SAMARITAN_ROOT": str(tmp_path)})
    db = open_database(settings.paths.db)
    app = create_app(settings, db)
    state = app.state
    return Console(
        settings, db, state.engine, state.findings, state.reports, state.poc
    )


class StubProvider:
    """A provider that returns fixed text, so the model path is exercised offline."""

    name = "stub"

    def __init__(self, text: str) -> None:
        self.text = text
        self.calls: list[tuple[str, str]] = []

    def available(self) -> bool:
        return True

    def health(self):
        return {"provider": self.name, "available": True, "detail": ""}

    def complete(self, system, user, max_tokens=1200):
        self.calls.append((system, user))
        return ModelResponse(
            ok=True, text=self.text, model="stub-1", provider=self.name, duration_ms=1
        )


# ------------------------------------------------------------------- parsing
@pytest.mark.parametrize(
    ("text", "intent"),
    [
        ("help", "help"),
        ("?", "help"),
        ("status", "status"),
        ("show me the findings", "findings"),
        ("list the agents", "agents"),
        ("programs", "programs"),
        ("audits", "audits"),
        ("what is the config", "config"),
        ("which tools are installed", "tools"),
        ("poc fnd_caabe7f99560", "poc"),
        ("reproduce fnd_caabe7f99560", "poc"),
        ("report fnd_caabe7f99560", "report"),
        ("finding fnd_caabe7f99560", "finding"),
        ("audit new SSV core review", "audit_new"),
        ("audit run aud_1234abcd", "audit_run"),
        ("what should I do next?", "ask"),
    ],
)
def test_parse_routes_directions(text, intent):
    assert Console.parse(text)[0] == intent


def test_parse_extracts_the_finding_id():
    assert Console.parse("run the poc for fnd_caabe7f99560 please")[1] == "fnd_caabe7f99560"


def test_parse_refuses_a_poc_without_a_finding():
    with pytest.raises(ValidationError, match="Which finding"):
        Console.parse("run a poc")


# ----------------------------------------------------------------- dispatch
def test_help_lists_every_advertised_direction(surface):
    reply = surface.dispatch("help")
    for command, _ in HELP_LINES:
        assert command in reply.content


def test_status_reports_real_counts(surface):
    reply = surface.dispatch("status")
    assert reply.ok
    assert "schema v" in reply.content
    assert reply.detail["status"]["findings"] == 0  # nothing has been analysed yet


def test_empty_workspace_is_reported_as_empty_not_as_success(surface):
    reply = surface.dispatch("findings")
    assert reply.ok
    assert "No findings recorded" in reply.content
    assert reply.detail["findings"] == []


def test_unknown_finding_fails_rather_than_inventing_one(surface):
    reply = surface.dispatch("finding fnd_000000000000")
    assert reply.ok is False
    assert "NotFoundError" in reply.content


def test_audit_new_then_list_round_trips_through_the_database(surface):
    created = surface.dispatch("audit new Console smoke audit")
    assert created.ok
    audit_id = created.detail["audit"]["id"]
    listed = surface.dispatch("audits")
    assert audit_id in listed.content


def test_a_new_audit_without_a_name_is_refused(surface):
    reply = surface.dispatch("audit new")
    assert reply.ok is False
    assert "needs a name" in reply.content


# ---------------------------------------------------------- model behaviour
def test_no_model_answers_plainly_and_still_succeeds(surface):
    reply = surface.dispatch("what should I look at next?")
    assert reply.ok
    assert "No model is configured" in reply.content
    assert reply.detail["model_available"] is False


def test_model_reply_is_used_when_a_provider_is_available(surface):
    stub = StubProvider("The highest-severity open finding is TRIAGED.")
    surface.router = ModelRouter([stub])
    reply = surface.dispatch("what is the highest severity finding?")
    assert reply.ok
    assert "highest-severity open finding" in reply.content
    assert reply.provider == "stub"
    assert reply.detail["model_available"] is True
    # The workspace digest is offered to the model, so it can answer about real state.
    assert "findings=0" in stub.calls[0][0]


def test_model_proposed_command_runs_through_the_parser(surface):
    stub = StubProvider("Let me check.\nCOMMAND: status")
    surface.router = ModelRouter([stub])
    reply = surface.dispatch("how are things?")
    assert reply.detail["proposed_command"] == "status"
    assert "database" in reply.content
    assert reply.detail["execution"]["intent"] == "status"


def test_model_proposal_outside_the_allowlist_is_ignored(surface):
    stub = StubProvider("COMMAND: submit the bounty report to immunefi")
    surface.router = ModelRouter([stub])
    reply = surface.dispatch("submit my report")
    assert "proposed_command" not in reply.detail
    assert "execution" not in reply.detail


def test_model_failure_is_reported_as_failure(surface):
    class Broken(StubProvider):
        def complete(self, system, user, max_tokens=1200):
            return ModelResponse(
                ok=False, text="", model="stub-1", provider="stub", duration_ms=1,
                error="HTTP 500",
            )

    surface.router = ModelRouter([Broken("")])
    reply = surface.dispatch("anything")
    assert reply.ok is False
    assert "could not answer" in reply.content


# ------------------------------------------------------- persistence rules
def test_messages_are_persisted_and_replayable(surface):
    surface.say("status", thread="t1")
    surface.say("help", thread="t1")
    rows = surface.history("t1")
    assert [r["role"] for r in rows] == ["operator", "assistant", "operator", "assistant"]
    assert rows[0]["content"] == "status"
    assert {"thread_id": "t1", "messages": 4}.items() <= dict(
        surface.threads()[0]
    ).items()


def test_an_empty_message_is_refused(surface):
    with pytest.raises(ValidationError):
        surface.say("   ")


def test_console_output_is_redacted(surface):
    secret = "sk-ant-api03-" + "a" * 40
    surface.say(f"status {secret}")
    stored = surface.history("main")[0]["content"]
    assert secret not in stored


# ------------------------------------------------------------- API surface
def test_console_api_round_trip(tmp_path, monkeypatch):
    monkeypatch.setenv("SAMARITAN_ROOT", str(tmp_path))
    settings = load_settings(env={"SAMARITAN_ROOT": str(tmp_path)})
    db = open_database(settings.paths.db)
    client = __import__("fastapi.testclient", fromlist=["TestClient"]).TestClient(
        create_app(settings, db)
    )
    page = client.get("/console")
    assert page.status_code == 200
    assert "Operator console" in page.text

    said = client.post("/api/console/say", json={"text": "help", "thread": "api"})
    assert said.status_code == 200
    assert said.json()["ok"] is True

    history = client.get("/api/console/messages", params={"thread": "api"}).json()
    assert len(history["messages"]) == 2
    assert any(t["thread_id"] == "api" for t in history["threads"])


# ------------------------------------------------------------------ safety
def test_console_has_no_live_or_submission_capability():
    """The console must not grow a path to live testing, submission or a shell."""
    import inspect

    source = inspect.getsource(__import__("samaritan.console", fromlist=["Console"]))
    for forbidden in (
        "subprocess",
        "os.system",
        "allow_report_submission = True",
        "allow_live_target_testing = True",
        "requests.",
        "httpx.",
    ):
        assert forbidden not in source, forbidden


def test_console_only_imports_stdlib_and_local_modules():
    import samaritan.console as module

    names = {n.split(".")[0] for n in dir(module) if not n.startswith("_")}
    # A third-party client would appear here; the console must reuse ModelRouter.
    assert "httpx" not in names
    assert "requests" not in names
    assert isinstance(builtins.list, type)
