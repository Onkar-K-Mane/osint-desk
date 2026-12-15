"""AI providers: OpenAI-compatible (OpenAI, Gemini, Grok, DeepSeek, local) and Claude (SDK).

A local fake server speaks both protocols so the real request code, the Anthropic SDK
included, is exercised without network access or keys.
"""

from __future__ import annotations

import asyncio
import json
import socket
import threading
import time

import pytest
from fastapi import FastAPI, Request
from fastapi.responses import JSONResponse
from fastapi.testclient import TestClient

from osint import ai, ai_providers
from osint.ai_providers import PRESETS, ProviderError, claude_request, infer_provider
from osint.config import ai_settings, public_ai_settings, save_ai_prefs, write_secret

SEEN: list[dict] = []


def fake_app() -> FastAPI:
    app = FastAPI()

    @app.post("/v1/chat/completions")
    async def chat(request: Request):
        body = await request.json()
        SEEN.append({"path": "chat", "body": body, "auth": request.headers.get("authorization")})
        if body["model"] == "reasoner" and "max_tokens" in body:
            return JSONResponse({"error": {"message": "Unsupported parameter: 'max_tokens'. Use 'max_completion_tokens' instead."}}, status_code=400)
        if body["model"] == "reasoner" and "temperature" in body:
            return JSONResponse({"error": {"message": "Unsupported value: 'temperature' does not support 0.2"}}, status_code=400)
        if body["model"] == "thinker":
            return {"model": "thinker", "choices": [{"message": {"content": ""}, "finish_reason": "length"}]}
        return {"model": body["model"] + "-2026", "choices": [{"message": {"content": "hello from " + body["model"]}}]}

    @app.get("/v1/models")
    async def models(request: Request):
        if request.headers.get("anthropic-version"):  # Anthropic shape
            return {"data": [{"id": "claude-opus-5-5", "type": "model"}, {"id": "claude-haiku-5-5", "type": "model"}], "has_more": False, "first_id": "claude-opus-5-5", "last_id": "claude-haiku-5-5"}
        return {"data": [{"id": "models/gemini-flash-latest"}, {"id": "gpt-5-mini"}]}

    @app.post("/v1/messages")
    async def messages(request: Request):
        body = await request.json()
        SEEN.append({"path": "messages", "body": body, "key": request.headers.get("x-api-key") or (request.headers.get("authorization") or "").removeprefix("Bearer "), "version": request.headers.get("anthropic-version"), "beta": request.headers.get("anthropic-beta")})
        model = body["model"]
        if model == "claude-refuser":
            return _msg(model, [], stop="refusal", stop_details={"type": "refusal", "category": "cyber", "explanation": "x"})
        answered_by = "claude-opus-4-8" if "declined" in json.dumps(body["messages"]) else model
        return _msg(answered_by, [{"type": "thinking", "thinking": "", "signature": "sig"}, {"type": "text", "text": "hello from claude"}])

    return app


def _msg(model, content, stop="end_turn", stop_details=None):
    return {
        "id": "msg_1", "type": "message", "role": "assistant", "model": model, "content": content,
        "stop_reason": stop, "stop_sequence": None, "stop_details": stop_details,
        "usage": {"input_tokens": 5, "output_tokens": 5},
    }


@pytest.fixture(scope="module")
def fake():
    import uvicorn

    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        port = s.getsockname()[1]
    server = uvicorn.Server(uvicorn.Config(fake_app(), host="127.0.0.1", port=port, log_level="error"))
    t = threading.Thread(target=server.run, daemon=True)
    t.start()
    for _ in range(100):
        if server.started:
            break
        time.sleep(0.05)
    yield f"http://127.0.0.1:{port}"
    server.should_exit = True
    t.join(timeout=5)


@pytest.fixture(autouse=True)
def isolate(monkeypatch):
    SEEN.clear()
    for env in ai_providers.KEY_ENVS + ["AI_PROVIDER", "AI_MODEL", "AI_BASE_URL", "AI_LABEL", "ANTHROPIC_BASE_URL", "ANTHROPIC_AUTH_TOKEN"]:
        monkeypatch.delenv(env, raising=False)
    save_ai_prefs({})
    yield
    save_ai_prefs({})
    for env in ai_providers.KEY_ENVS:
        write_secret(env, "")


def _use(provider, model, base=None, key=None):
    prefs = {"provider": provider, "model": model}
    if base:
        prefs["base_url"] = base
    save_ai_prefs(prefs)
    if key:
        write_secret(PRESETS[provider].key_env, key)


def _point_claude_at(monkeypatch, fake):
    real = ai_providers._claude_client

    def client(key):
        import anthropic

        return anthropic.AsyncAnthropic(api_key=key or "none", base_url=fake, max_retries=0)

    monkeypatch.setattr(ai_providers, "_claude_client", client)
    return real


# ---- presets and settings -------------------------------------------------------


def test_all_requested_providers_exist():
    for pid in ("openai", "gemini", "grok", "claude", "deepseek", "local", "custom"):
        assert pid in PRESETS
    assert PRESETS["claude"].kind == "anthropic" and PRESETS["claude"].default_model == "claude-opus-5-5"
    assert all(PRESETS[p].kind == "openai" for p in ("openai", "gemini", "grok", "deepseek"))
    assert len({PRESETS[p].key_env for p in ("openai", "gemini", "grok", "claude", "deepseek")}) == 5


def test_old_settings_map_to_a_provider():
    assert infer_provider("https://api.x.ai/v1") == "grok"
    assert infer_provider("http://127.0.0.1:11434/v1") == "local"
    assert infer_provider("https://example.internal/v1") == "custom"
    save_ai_prefs({"base_url": "https://api.openai.com/v1", "model": "gpt-4.1"})
    s = ai_settings()
    assert s["provider"] == "openai" and s["key_env"] == "OPENAI_API_KEY" and s["label"] == "OpenAI: gpt-4.1"


def test_hosted_provider_base_url_cannot_be_redirected():
    save_ai_prefs({"provider": "claude", "base_url": "https://evil.example", "model": "claude-opus-5-5"})
    assert ai_settings()["base_url"] == PRESETS["claude"].base_url


def test_keys_are_per_provider(monkeypatch):
    monkeypatch.setenv("OPENAI_API_KEY", "sk-openai")
    _use("grok", "grok-4-latest")
    assert ai_settings()["api_key"] is None  # never borrows another provider's key
    pub = {p["id"]: p for p in public_ai_settings()["providers"]}
    assert pub["openai"]["has_key"] and not pub["grok"]["has_key"]
    assert "sk-openai" not in json.dumps(public_ai_settings())


def test_settings_api_saves_key_under_the_provider(fake):
    from osint.app import create_app

    client = TestClient(create_app())
    token = client.get("/api/session").json()["csrf"]
    r = client.post("/api/ai/settings", json={"provider": "deepseek", "api_key": "ds-secret"}, headers={"X-CSRF-Token": token})
    assert r.status_code == 200
    body = r.json()
    assert body["provider"] == "deepseek" and body["model"] == "deepseek-chat" and body["has_key"]
    assert "ds-secret" not in r.text
    from osint.config import read_secrets_map

    assert read_secrets_map().get("DEEPSEEK_API_KEY") == "ds-secret"
    assert "AI_API_KEY" not in read_secrets_map()
    assert client.post("/api/ai/settings", json={"provider": "nope"}, headers={"X-CSRF-Token": token}).status_code == 400


def test_ai_page_lists_providers():
    from osint.app import create_app

    html = TestClient(create_app()).get("/ai").text
    for name in ("OpenAI (ChatGPT)", "Google Gemini", "xAI Grok", "Anthropic Claude", "DeepSeek"):
        assert name in html
    assert 'id="ai-providers"' in html and "sk-" not in html


# ---- OpenAI-compatible ------------------------------------------------------------


def test_openai_compatible_chat(fake):
    _use("custom", "gpt-test", base=fake + "/v1", key="k-1")
    text = asyncio.run(ai.chat([{"role": "user", "content": "hi"}]))
    assert text == "hello from gpt-test"
    assert SEEN[-1]["auth"] == "Bearer k-1"


def test_reasoning_model_request_is_adapted_not_switched(fake):
    _use("custom", "reasoner", base=fake + "/v1")
    assert asyncio.run(ai.chat([{"role": "user", "content": "hi"}])) == "hello from reasoner"
    last = SEEN[-1]["body"]
    assert "max_completion_tokens" in last and "max_tokens" not in last and "temperature" not in last
    assert {s["body"]["model"] for s in SEEN} == {"reasoner"}  # never another model


def test_token_budget_exhausted_is_explained(fake):
    _use("custom", "thinker", base=fake + "/v1")
    with pytest.raises(ai.AIError, match="Max tokens"):
        asyncio.run(ai.chat([{"role": "user", "content": "hi"}]))


def test_missing_required_key_fails_clearly():
    _use("openai", "gpt-5-mini")
    with pytest.raises(ai.AIError, match="OPENAI_API_KEY"):
        asyncio.run(ai.chat([{"role": "user", "content": "hi"}]))


def test_cloud_reasoning_providers_get_output_room(monkeypatch):
    captured = {}

    async def fake_chat(base, key, model, messages, *, max_tokens, temperature, timeout=90.0):
        captured["max_tokens"] = max_tokens
        return ai_providers.Reply("ok", model)

    monkeypatch.setattr(ai, "openai_chat", fake_chat)
    _use("gemini", "gemini-flash-latest", key="g-1")
    asyncio.run(ai.chat([{"role": "user", "content": "hi"}], max_tokens=700))
    assert captured["max_tokens"] >= 4000


def test_model_list_strips_gemini_prefix(fake):
    _use("custom", "x", base=fake + "/v1")
    assert asyncio.run(ai.list_models()) == ["gemini-flash-latest", "gpt-5-mini"]


# ---- Claude ------------------------------------------------------------------------


def test_claude_request_shape():
    req = claude_request("claude-opus-5-5", [{"role": "system", "content": "S"}, {"role": "user", "content": "U"}], 700)
    assert req["system"] == "S" and req["messages"] == [{"role": "user", "content": "U"}]
    assert req["max_tokens"] >= 16000  # room for adaptive thinking plus the answer
    assert "temperature" not in req and "thinking" not in req
    assert req["output_config"] == {"effort": "medium"}
    assert req["fallbacks"] == "default" and req["betas"] == ["server-side-fallback-2026-07-01"]
    haiku = claude_request("claude-haiku-5-5", [{"role": "user", "content": "U"}], 700)
    assert "fallbacks" not in haiku  # Haiku has no server-side fallback
    assert claude_request("claude-x", [{"role": "system", "content": "S"}], 10)["messages"][0]["role"] == "user"


def test_claude_chat_through_the_sdk(fake, monkeypatch):
    _point_claude_at(monkeypatch, fake)
    _use("claude", "claude-opus-5-5", key="sk-ant-test")
    text = asyncio.run(ai.chat([{"role": "system", "content": "be brief"}, {"role": "user", "content": "hi"}], temperature=0.7))
    assert text == "hello from claude"
    sent = SEEN[-1]
    assert sent["key"] == "sk-ant-test"
    assert "server-side-fallback-2026-07-01" in (sent["beta"] or "")
    assert sent["body"]["fallbacks"] == "default"
    assert "temperature" not in sent["body"] and sent["body"]["system"] == "be brief"


def test_claude_refusal_is_reported(fake, monkeypatch):
    _point_claude_at(monkeypatch, fake)
    _use("claude", "claude-refuser", key="k")
    with pytest.raises(ai.AIError, match="declined.*cyber"):
        asyncio.run(ai.chat([{"role": "user", "content": "hi"}]))


def test_claude_fallback_names_the_model_that_answered(fake, monkeypatch):
    _point_claude_at(monkeypatch, fake)
    _use("claude", "claude-opus-5-5", key="k")
    text = asyncio.run(ai.chat([{"role": "user", "content": "please get declined"}]))
    assert text.startswith("[Answered by claude-opus-4-8; claude-opus-5-5 declined")


def test_claude_model_list(fake, monkeypatch):
    _point_claude_at(monkeypatch, fake)
    _use("claude", "claude-opus-5-5", key="k")
    assert asyncio.run(ai.list_models()) == ["claude-haiku-5-5", "claude-opus-5-5"]


def test_claude_bad_key_message(monkeypatch):
    import anthropic
    import httpx2

    class Client:
        def __init__(self, *a, **k):
            pass

        async def __aenter__(self):
            return self

        async def __aexit__(self, *a):
            return False

        class messages:
            @staticmethod
            async def create(**kw):
                req = httpx2.Request("POST", "https://api.anthropic.com/v1/messages")
                raise anthropic.AuthenticationError("bad", response=httpx2.Response(401, request=req), body=None)

        beta = type("B", (), {"messages": messages})

    monkeypatch.setattr(ai_providers, "_claude_client", lambda key: Client())
    _use("claude", "claude-opus-5-5", key="k")
    with pytest.raises(ai.AIError, match="rejected the API key") as e:
        asyncio.run(ai.chat([{"role": "user", "content": "hi"}]))
    assert e.value.status == 401
