import asyncio
import json
import os
import sqlite3
import time
from copy import deepcopy
from pathlib import Path
from typing import Any, Iterator
from urllib.error import HTTPError, URLError
from urllib.request import Request as URLRequest
from urllib.request import urlopen

import uvicorn
from fastapi import FastAPI, HTTPException, Request
from fastapi.responses import StreamingResponse
from pydantic import BaseModel, Field

from guardrails import detect_prompt_injection, redact_pii

BASE_DIR = Path(__file__).resolve().parent
app = FastAPI(
    title="LLM Guardrail Proxy",
    description="Detect prompt injection, redact PII, and proxy chat completions.",
    version="0.2.0",
)


class AnalyzeRequest(BaseModel):
    text: str = Field(min_length=1, max_length=100_000)


class AnalyzeResponse(BaseModel):
    redacted_text: str
    prompt_injection_detected: bool
    matched_patterns: list[str]


def _database_path() -> Path:
    return Path(os.getenv("GUARDRAIL_DB_PATH", BASE_DIR / "guardrail_logs.sqlite3"))


def _log_safety_status(
    status: str, reason: str | None = None, model: str | None = None
) -> None:
    with sqlite3.connect(_database_path(), timeout=5) as connection:
        connection.execute(
            """
            CREATE TABLE IF NOT EXISTS request_logs (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
                safety_status TEXT NOT NULL,
                reason TEXT,
                model TEXT
            )
            """
        )
        connection.execute(
            "INSERT INTO request_logs (safety_status, reason, model) VALUES (?, ?, ?)",
            (status, reason, model),
        )


def _message_text(content: Any) -> str:
    if isinstance(content, str):
        return content
    if isinstance(content, list):
        return "\n".join(
            part["text"]
            for part in content
            if isinstance(part, dict) and isinstance(part.get("text"), str)
        )
    return ""


def _redact_content(value: Any) -> Any:
    if isinstance(value, str):
        return redact_pii(value)
    if isinstance(value, list):
        return [_redact_content(item) for item in value]
    if isinstance(value, dict):
        return {key: _redact_content(item) for key, item in value.items()}
    return value


def _mock_completion(model: str) -> dict[str, Any]:
    return {
        "id": "chatcmpl-mock",
        "object": "chat.completion",
        "created": int(time.time()),
        "model": model,
        "choices": [
            {
                "index": 0,
                "message": {
                    "role": "assistant",
                    "content": "Mock response: OPENAI_API_KEY is not configured.",
                },
                "finish_reason": "stop",
            }
        ],
    }


def _open_upstream(payload: dict[str, Any], api_key: str) -> Any:
    base_url = os.getenv("OPENAI_BASE_URL", "https://api.openai.com/v1").rstrip("/")
    try:
        upstream_request = URLRequest(
            f"{base_url}/chat/completions",
            data=json.dumps(payload).encode("utf-8"),
            headers={
                "Authorization": f"Bearer {api_key}",
                "Content-Type": "application/json",
            },
            method="POST",
        )
        return urlopen(
            upstream_request,
            timeout=float(os.getenv("OPENAI_TIMEOUT_SECONDS", "30")),
        )
    except HTTPError as error:
        raise HTTPException(
            status_code=502,
            detail=f"OpenAI-compatible endpoint returned HTTP {error.code}.",
        ) from error
    except (URLError, TimeoutError, ValueError) as error:
        raise HTTPException(
            status_code=502,
            detail="OpenAI-compatible endpoint request failed.",
        ) from error


def _forward_completion(payload: dict[str, Any], api_key: str) -> dict[str, Any]:
    try:
        with _open_upstream(payload, api_key) as response:
            result = json.loads(response.read())
    except (OSError, ValueError) as error:
        raise HTTPException(
            status_code=502,
            detail="OpenAI-compatible endpoint request failed.",
        ) from error
    if not isinstance(result, dict):
        raise HTTPException(
            status_code=502,
            detail="OpenAI-compatible endpoint returned an invalid response.",
        )
    return result


def _relay_stream(response: Any) -> Iterator[bytes]:
    """Pass server-sent events through as they arrive."""
    with response:
        while chunk := response.read1(65536):
            yield chunk


def _mock_stream(model: str) -> Iterator[str]:
    completion = _mock_completion(model)
    content = completion["choices"][0]["message"]["content"]
    for delta, finish_reason in (({"role": "assistant", "content": content}, None), ({}, "stop")):
        chunk = {
            **completion,
            "object": "chat.completion.chunk",
            "choices": [{"index": 0, "delta": delta, "finish_reason": finish_reason}],
        }
        yield f"data: {json.dumps(chunk)}\n\n"
    yield "data: [DONE]\n\n"


@app.get("/health")
async def health() -> dict[str, str]:
    return {"status": "ok"}


@app.post("/analyze", response_model=AnalyzeResponse)
async def analyze(request: AnalyzeRequest) -> AnalyzeResponse:
    matched_patterns = detect_prompt_injection(request.text)
    return AnalyzeResponse(
        redacted_text=redact_pii(request.text),
        prompt_injection_detected=bool(matched_patterns),
        matched_patterns=matched_patterns,
    )


@app.post("/v1/chat/completions", response_model=None)
async def chat_completions(request: Request) -> dict[str, Any] | StreamingResponse:
    try:
        payload = await request.json()
    except (json.JSONDecodeError, UnicodeDecodeError) as error:
        _log_safety_status("invalid", "invalid_json")
        raise HTTPException(status_code=400, detail="Request body must be valid JSON.") from error

    if not isinstance(payload, dict):
        _log_safety_status("invalid", "invalid_request_body")
        raise HTTPException(status_code=400, detail="Request body must be a JSON object.")

    model = payload.get("model")
    messages = payload.get("messages")
    if not isinstance(model, str) or not model.strip():
        _log_safety_status("invalid", "missing_model")
        raise HTTPException(status_code=400, detail="A non-empty model is required.")
    if not isinstance(messages, list) or not messages or any(
        not isinstance(message, dict) or not isinstance(message.get("role"), str)
        for message in messages
    ):
        _log_safety_status("invalid", "invalid_messages", model)
        raise HTTPException(
            status_code=400,
            detail="messages must be a non-empty list of objects with a role.",
        )
    if not any(message["role"] == "user" for message in messages):
        _log_safety_status("invalid", "missing_user_message", model)
        raise HTTPException(status_code=400, detail="At least one user message is required.")

    user_prompt = "\n".join(
        _message_text(message.get("content"))
        for message in messages
        if message["role"] == "user"
    )
    matched_patterns = detect_prompt_injection(user_prompt)
    if matched_patterns:
        reason = ", ".join(matched_patterns)
        _log_safety_status("blocked", reason, model)
        raise HTTPException(
            status_code=400,
            detail={
                "code": "prompt_injection_detected",
                "message": "Request blocked by guardrails.",
                "reason": matched_patterns,
            },
        )

    sanitized_payload = deepcopy(payload)
    sanitized_payload["messages"] = [
        {**message, "content": _redact_content(message.get("content"))}
        if "content" in message
        else message
        for message in sanitized_payload["messages"]
    ]
    _log_safety_status("clean", model=model)

    api_key = os.getenv("OPENAI_API_KEY", "").strip()
    if sanitized_payload.get("stream") is True:
        if not api_key:
            events = _mock_stream(model)
        else:
            response = await asyncio.to_thread(_open_upstream, sanitized_payload, api_key)
            events = _relay_stream(response)
        return StreamingResponse(events, media_type="text/event-stream")
    if not api_key:
        return _mock_completion(model)
    return await asyncio.to_thread(_forward_completion, sanitized_payload, api_key)


if __name__ == "__main__":
    uvicorn.run(
        "main:app",
        host=os.getenv("APP_HOST", "127.0.0.1"),
        port=int(os.getenv("APP_PORT", "8000")),
        reload=False,
    )
