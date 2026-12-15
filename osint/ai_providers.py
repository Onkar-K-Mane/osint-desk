"""AI provider presets and the two wire protocols they use.

- ``openai``: OpenAI-compatible ``/chat/completions`` over httpx (OpenAI/ChatGPT, Google
  Gemini's OpenAI endpoint, xAI Grok, DeepSeek, Ollama, any custom compatible server).
- ``anthropic``: Claude through the official Anthropic SDK (Messages API).

Exactly one provider is configured at a time and only that one is ever called: there is no
silent fallback to another provider (hard rule 4). Each hosted provider has its own key in
secrets.env, so a key is never sent to the wrong service.
"""

from __future__ import annotations

import json
from dataclasses import dataclass

import httpx


@dataclass(frozen=True)
class Preset:
    id: str
    name: str
    kind: str  # "openai" | "anthropic"
    base_url: str
    key_env: str
    default_model: str
    models: tuple[str, ...]
    key_required: bool = True
    base_editable: bool = False
    # Reasoning models spend output tokens thinking before they answer; give them room.
    min_output_tokens: int = 0
    console_url: str = ""


PRESETS: dict[str, Preset] = {
    p.id: p
    for p in (
        Preset(
            "local", "Local (Ollama)", "openai", "http://127.0.0.1:11434/v1", "AI_API_KEY", "llama3.1",
            ("llama3.1", "llama3.2", "llama3.2:1b", "qwen2.5", "mistral"), key_required=False, base_editable=True,
            console_url="https://ollama.com/library",
        ),
        Preset(
            "openai", "OpenAI (ChatGPT)", "openai", "https://api.openai.com/v1", "OPENAI_API_KEY", "gpt-5-mini",
            ("gpt-5", "gpt-5-mini", "gpt-5-nano", "gpt-4.1", "gpt-4.1-mini"), min_output_tokens=4000,
            console_url="https://platform.openai.com/api-keys",
        ),
        Preset(
            "gemini", "Google Gemini", "openai", "https://generativelanguage.googleapis.com/v1beta/openai", "GEMINI_API_KEY",
            "gemini-flash-latest", ("gemini-flash-latest", "gemini-pro-latest", "gemini-2.5-flash", "gemini-2.5-pro"),
            min_output_tokens=4000, console_url="https://aistudio.google.com/apikey",
        ),
        Preset(
            "grok", "xAI Grok", "openai", "https://api.x.ai/v1", "XAI_API_KEY", "grok-4-latest",
            ("grok-4-latest", "grok-4", "grok-3-mini"), min_output_tokens=4000, console_url="https://console.x.ai",
        ),
        Preset(
            "claude", "Anthropic Claude", "anthropic", "https://api.anthropic.com", "ANTHROPIC_API_KEY", "claude-opus-5-5",
            ("claude-opus-5-5", "claude-sonnet-5-5", "claude-haiku-5-5", "claude-fable-5-2"),
            console_url="https://platform.claude.com/settings/keys",
        ),
        Preset(
            "deepseek", "DeepSeek", "openai", "https://api.deepseek.com", "DEEPSEEK_API_KEY", "deepseek-chat",
            ("deepseek-chat", "deepseek-reasoner"), min_output_tokens=4000, console_url="https://platform.deepseek.com/api_keys",
        ),
        Preset(
            "custom", "Custom (OpenAI-compatible)", "openai", "http://127.0.0.1:8000/v1", "AI_API_KEY", "",
            (), key_required=False, base_editable=True,
        ),
    )
}

KEY_ENVS = sorted({p.key_env for p in PRESETS.values()})

# Claude: non-streaming requests up to ~16k output tokens stay inside HTTP timeouts, and
# adaptive thinking (always on for current models) shares this budget with the answer.
CLAUDE_MAX_TOKENS = 16000
# Models that take output_config.effort and adaptive thinking (Claude 5 family).
CLAUDE_EFFORT_PREFIXES = ("claude-opus-5", "claude-sonnet-5", "claude-haiku-5", "claude-fable-5", "claude-mythos-5")
# Models that support the server-side refusal fallback (the API re-runs a declined request
# on a related Claude model inside the same call; the reply names the model that answered).
CLAUDE_FALLBACK_MODELS = ("claude-fable-5-2", "claude-fable-5-1", "claude-opus-5-5", "claude-opus-5", "claude-sonnet-5-5")
CLAUDE_FALLBACK_BETA = "server-side-fallback-2026-07-01"


class ProviderError(Exception):
    def __init__(self, message: str, *, status: int = 502) -> None:
        super().__init__(message)
        self.status = status


def preset_for(provider_id: str | None) -> Preset:
    return PRESETS.get(str(provider_id or ""), PRESETS["custom"])


def infer_provider(base_url: str) -> str:
    """Older settings had only a base URL: map it to the matching preset."""
    base = (base_url or "").rstrip("/")
    for p in PRESETS.values():
        if p.id not in ("local", "custom") and base == p.base_url.rstrip("/"):
            return p.id
    if "127.0.0.1:11434" in base or "localhost:11434" in base:
        return "local"
    return "custom"


@dataclass
class Reply:
    text: str
    model: str  # the model that actually answered (may differ after a Claude refusal fallback)


# ---------------------------------------------------------------- OpenAI-compatible


async def openai_chat(
    base: str, key: str | None, model: str, messages: list[dict[str, str]], *, max_tokens: int, temperature: float | None, timeout: float = 90.0
) -> Reply:
    headers = {"Content-Type": "application/json"}
    if key:
        headers["Authorization"] = f"Bearer {key}"
    payload: dict = {"model": model, "messages": messages, "max_tokens": max_tokens}
    if temperature is not None:
        payload["temperature"] = temperature
    url = base.rstrip("/") + "/chat/completions"
    async with httpx.AsyncClient(timeout=timeout) as client:
        for _attempt in range(3):
            try:
                resp = await client.post(url, headers=headers, json=payload)
            except httpx.ConnectError as exc:
                raise ProviderError(f"AI backend unreachable at {base}. ({exc.__class__.__name__})", status=503) from exc
            except httpx.HTTPError as exc:
                raise ProviderError(f"AI backend error: {exc.__class__.__name__}", status=503) from exc
            if resp.status_code == 400 and _adapt_payload(payload, resp.text):
                continue  # same provider, same model: only the request shape changes
            break
    if resp.status_code >= 400:
        raise ProviderError(
            f"AI backend returned HTTP {resp.status_code}: {resp.text[:240]}",
            status=resp.status_code if resp.status_code in {401, 403, 404, 429} else 502,
        )
    try:
        data = resp.json()
    except json.JSONDecodeError as exc:
        raise ProviderError("AI backend returned non-JSON.") from exc
    choices = data.get("choices") or []
    if not choices:
        raise ProviderError("AI backend returned no choices.")
    content = str((choices[0].get("message") or {}).get("content") or "").strip()
    if not content:
        if choices[0].get("finish_reason") == "length":
            raise ProviderError("The model used its whole token budget before answering. Raise Max tokens on the AI page.")
        raise ProviderError("AI backend returned an empty reply.")
    return Reply(content, str(data.get("model") or model))


def _adapt_payload(payload: dict, error_text: str) -> bool:
    """Reasoning models (OpenAI gpt-5/o-series, ...) reject `max_tokens` and custom
    temperatures. Rewrite the request once for those errors; returns True if changed."""
    low = error_text.lower()
    changed = False
    if "max_tokens" in payload and "max_completion_tokens" in low:
        payload["max_completion_tokens"] = payload.pop("max_tokens")
        changed = True
    if "temperature" in payload and "temperature" in low:
        payload.pop("temperature")
        changed = True
    return changed


async def openai_models(base: str, key: str | None) -> list[str]:
    headers = {"Authorization": f"Bearer {key}"} if key else {}
    try:
        async with httpx.AsyncClient(timeout=20.0) as client:
            resp = await client.get(base.rstrip("/") + "/models", headers=headers)
    except httpx.HTTPError as exc:
        raise ProviderError(f"Could not reach {base}: {exc.__class__.__name__}", status=503) from exc
    if resp.status_code >= 400:
        raise ProviderError(f"Model list returned HTTP {resp.status_code}: {resp.text[:200]}", status=502)
    data = resp.json() if resp.content else {}
    rows = data.get("data") or data.get("models") or []
    ids = []
    for row in rows:
        mid = str(row.get("id") or row.get("name") or "") if isinstance(row, dict) else str(row)
        if mid:
            ids.append(mid.removeprefix("models/"))
    return sorted(set(ids))


# ---------------------------------------------------------------- Claude (Anthropic SDK)


def _claude_client(key: str | None):
    import anthropic

    # With no key in secrets.env the SDK resolves its own credentials (ANTHROPIC_API_KEY,
    # ANTHROPIC_AUTH_TOKEN, or an `ant auth login` profile).
    return anthropic.AsyncAnthropic(api_key=key) if key else anthropic.AsyncAnthropic()


def claude_request(model: str, messages: list[dict[str, str]], max_tokens: int) -> dict:
    """Build the Messages API request. Pure, so it is unit-tested without the network."""
    system = "\n\n".join(m["content"] for m in messages if m.get("role") == "system" and m.get("content"))
    turns = [{"role": m["role"], "content": m["content"]} for m in messages if m.get("role") in ("user", "assistant")]
    if not turns or turns[0]["role"] != "user":
        turns.insert(0, {"role": "user", "content": "Go ahead."})
    req: dict = {"model": model, "max_tokens": max(max_tokens, CLAUDE_MAX_TOKENS), "messages": turns}
    if system:
        req["system"] = system
    # No temperature/top_p: current Claude models reject sampling parameters. Thinking is
    # adaptive by default; effort sets its depth (medium suits explaining a source's data).
    if model.startswith(CLAUDE_EFFORT_PREFIXES):
        req["output_config"] = {"effort": "medium"}
    if model in CLAUDE_FALLBACK_MODELS:
        req["betas"] = [CLAUDE_FALLBACK_BETA]
        req["fallbacks"] = "default"
    return req


def claude_reply(response) -> Reply:
    if getattr(response, "stop_reason", None) == "refusal":
        details = getattr(response, "stop_details", None)
        category = getattr(details, "category", None) if details else None
        raise ProviderError("Claude declined this request" + (f" ({category})." if category else "."), status=422)
    text = "\n".join(b.text for b in response.content if getattr(b, "type", "") == "text").strip()
    if not text:
        if getattr(response, "stop_reason", None) == "max_tokens":
            raise ProviderError("Claude used its whole token budget before answering.")
        raise ProviderError("Claude returned an empty reply.")
    return Reply(text, str(getattr(response, "model", "") or ""))


async def claude_chat(key: str | None, model: str, messages: list[dict[str, str]], *, max_tokens: int) -> Reply:
    import anthropic

    req = claude_request(model, messages, max_tokens)
    try:
        async with _claude_client(key) as client:
            if "fallbacks" in req:
                response = await client.beta.messages.create(**req)
            else:
                response = await client.messages.create(**req)
    except anthropic.AuthenticationError as exc:
        raise ProviderError("Claude rejected the API key (401). Check ANTHROPIC_API_KEY on the AI page.", status=401) from exc
    except anthropic.PermissionDeniedError as exc:
        raise ProviderError("This Anthropic key cannot use that model (403).", status=403) from exc
    except anthropic.NotFoundError as exc:
        raise ProviderError(f"Claude model not found: {model}.", status=404) from exc
    except anthropic.RateLimitError as exc:
        raise ProviderError("Claude rate limit reached; try again shortly.", status=429) from exc
    except anthropic.BadRequestError as exc:
        raise ProviderError(f"Claude rejected the request: {exc.message}", status=400) from exc
    except anthropic.APIStatusError as exc:
        raise ProviderError(f"Claude API error HTTP {exc.status_code}.", status=502) from exc
    except anthropic.APIConnectionError as exc:
        raise ProviderError("Could not reach the Claude API.", status=503) from exc
    except anthropic.AnthropicError as exc:  # e.g. no credentials found at all
        raise ProviderError(f"Claude is not configured: {exc}", status=400) from exc
    return claude_reply(response)


async def claude_models(key: str | None) -> list[str]:
    import anthropic

    try:
        async with _claude_client(key) as client:
            return sorted([m.id async for m in client.models.list()])
    except anthropic.AuthenticationError as exc:
        raise ProviderError("Claude rejected the API key (401).", status=401) from exc
    except anthropic.APIStatusError as exc:
        raise ProviderError(f"Claude model list failed: HTTP {exc.status_code}.", status=502) from exc
    except anthropic.APIConnectionError as exc:
        raise ProviderError("Could not reach the Claude API.", status=503) from exc
    except anthropic.AnthropicError as exc:
        raise ProviderError(f"Claude is not configured: {exc}", status=400) from exc
