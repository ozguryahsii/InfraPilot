"""AI adaptörleri yerel sahte HTTP sunucusuyla sınanır. Gerçek model çağrısı YAPILMAZ."""

import json
import threading
from http.server import BaseHTTPRequestHandler, HTTPServer

import httpx
import pytest

from app.ai.anthropic_provider import AnthropicProvider
from app.ai.openai_compatible import OpenAICompatibleProvider
from app.ai.schema import JSON_SCHEMA
from app.core.errors import ProcessingError, RetryableError

CASE = {"case": {"case_id": "VK-1"}, "evidence": []}


def openai(handler):  # noqa: ANN001, ANN201
    return OpenAICompatibleProvider("https://llm.kurum/v1", "m", "KEY", 5, 100, httpx.MockTransport(handler))


def test_openai_compatible_success_and_errors():
    seen = []

    def ok(r: httpx.Request) -> httpx.Response:
        seen.append(json.loads(r.content))
        return httpx.Response(
            200,
            json={
                "choices": [{"message": {"content": '{"a":1}'}, "finish_reason": "stop"}],
                "usage": {"prompt_tokens": 3, "completion_tokens": 4},
            },
        )

    r = openai(ok).analyze(CASE, JSON_SCHEMA)
    assert (r.raw, r.input_tokens, r.output_tokens) == ({"a": 1}, 3, 4)
    assert "tools" not in seen[0] and seen[0]["response_format"]["type"] == "json_schema"
    for status, exc, code in (
        (429, RetryableError, "AI_RATE_LIMIT"),
        (503, RetryableError, "AI_SERVER"),
        (401, ProcessingError, "AI_AUTH"),
        (302, ProcessingError, "AI_REQUEST"),
    ):
        with pytest.raises(exc) as e:
            openai(lambda _, s=status: httpx.Response(s, headers={"retry-after": "9"})).analyze(CASE, JSON_SCHEMA)
        assert e.value.code == code


def test_openai_compatible_timeout_and_garbage():
    def slow(r: httpx.Request) -> httpx.Response:
        raise httpx.ReadTimeout("x", request=r)

    with pytest.raises(RetryableError):
        openai(slow).analyze(CASE, JSON_SCHEMA)
    assert openai(lambda _: httpx.Response(200, text="<html>")).analyze(CASE, JSON_SCHEMA).raw is None


@pytest.fixture
def server():
    state = {"status": 200, "body": {}, "seen": []}

    class H(BaseHTTPRequestHandler):
        def do_POST(self) -> None:
            state["seen"].append(json.loads(self.rfile.read(int(self.headers["content-length"]))))
            out = json.dumps(state["body"]).encode()
            self.send_response(state["status"])
            self.send_header("content-type", "application/json")
            self.send_header("content-length", str(len(out)))
            self.end_headers()
            self.wfile.write(out)

        def log_message(self, *a) -> None:  # noqa: ANN002
            pass

    srv = HTTPServer(("127.0.0.1", 0), H)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    state["url"] = f"http://127.0.0.1:{srv.server_port}"
    yield state
    srv.shutdown()


def reply(stop: str, text: str = '{"a": 1}') -> dict:
    return {
        "id": "m",
        "type": "message",
        "role": "assistant",
        "model": "claude-opus-5-6",
        "content": [{"type": "text", "text": text}],
        "stop_reason": stop,
        "stop_sequence": None,
        "usage": {"input_tokens": 1000, "output_tokens": 100},
    }


def test_anthropic_request_shape_and_stop_reasons(server, monkeypatch):
    monkeypatch.setenv("NO_PROXY", "127.0.0.1")
    p = AnthropicProvider("claude-opus-5-6", "KEY", 5, 1000, server["url"])
    server["body"] = reply("end_turn")
    r = p.analyze(CASE, JSON_SCHEMA)
    assert r.raw == {"a": 1} and r.cost_usd == pytest.approx(0.006)
    sent = server["seen"][0]
    assert (
        sent["output_config"]["format"]["type"] == "json_schema"
        and not {"tools", "fallbacks", "temperature"} & sent.keys()
    )
    for stop, code in (("refusal", "AI_REFUSED"), ("max_tokens", "AI_TRUNCATED")):
        server["body"] = reply(stop)
        with pytest.raises(ProcessingError) as e:
            p.analyze(CASE, JSON_SCHEMA)
        assert e.value.code == code
    server["status"], server["body"] = 401, {"type": "error", "error": {"type": "authentication_error", "message": "x"}}
    with pytest.raises(ProcessingError) as e:
        p.analyze(CASE, JSON_SCHEMA)
    assert e.value.code == "AI_AUTH"
