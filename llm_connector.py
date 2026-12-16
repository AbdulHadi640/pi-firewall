"""
llm_connector.py  --  Task M3-1: LLM Connector

One job: hide which LLM provider we use behind a single function:

    generate(system, messages) -> str

    system   : the system prompt (a string). Later, the Canary Manager
               will hide a secret token inside this.
    messages : the chat history, a list like
               [{"role": "user", "content": "Hello"}]

Order of providers:
    1. Groq   (free cloud API)  -- needs GROQ_API_KEY
    2. Ollama (runs on your own laptop) -- fallback if Groq fails

Settings come from environment variables, so no secrets live in the code.
"""

import os
import requests

# ---------- Settings (can be changed with environment variables) ----------
def _groq_api_key() -> str:
    # Read at call time: a key set in the server environment after import
    # (or rotated) must take effect without a restart.
    return os.environ.get("GROQ_API_KEY", "")
GROQ_MODEL = os.environ.get("GROQ_MODEL", "openai/gpt-oss-20b")
GROQ_URL = "https://api.groq.com/openai/v1/chat/completions"

OLLAMA_URL = os.environ.get("OLLAMA_URL", "http://localhost:11434/api/chat")
OLLAMA_MODEL = os.environ.get("OLLAMA_MODEL", "llama3.2")

TIMEOUT_SECONDS = 60


class LLMError(Exception):
    """Raised when no provider could give us an answer."""


def _call_groq(system: str, messages: list, model: str = None) -> str:
    if not _groq_api_key():
        raise LLMError("GROQ_API_KEY is not set")

    payload = {
        "model": model or GROQ_MODEL,
        "messages": [{"role": "system", "content": system}] + messages,
        "temperature": 0.2,
    }
    headers = {
        "Authorization": f"Bearer {_groq_api_key()}",
        "Content-Type": "application/json",
    }
    response = requests.post(GROQ_URL, json=payload, headers=headers,
                             timeout=TIMEOUT_SECONDS)
    response.raise_for_status()  # raises an error if the status is not 2xx
    content = response.json()["choices"][0]["message"].get("content")
    if not content:
        raise LLMError("Groq returned an empty reply")
    return content


def _call_ollama(system: str, messages: list, model: str = None) -> str:
    payload = {
        "model": model or OLLAMA_MODEL,
        "messages": [{"role": "system", "content": system}] + messages,
        "stream": False,
    }
    response = requests.post(OLLAMA_URL, json=payload,
                             timeout=TIMEOUT_SECONDS)
    response.raise_for_status()
    content = response.json()["message"].get("content")
    if not content:
        raise LLMError("Ollama returned an empty reply")
    return content


def generate(system: str, messages: list, model: str = None) -> str:
    """Send the prompt to the LLM and return its reply as plain text.

    model: optional model name. "ollama:<name>" calls local Ollama only,
    with no Groq attempt and no silent fallback. Any other value is a
    Groq model name (defaults to GROQ_MODEL env var), with Ollama as
    fallback if Groq fails.
    """
    if model and model.startswith("ollama:"):
        try:
            return _call_ollama(system, messages,
                                model=model[len("ollama:"):])
        except Exception as error:
            raise LLMError(f"Ollama: {error}") from error

    if model:
        # An explicitly chosen model must not silently fall back to a
        # different one: the UI labels the reply with the chosen model.
        try:
            return _call_groq(system, messages, model=model)
        except Exception as error:
            raise LLMError(f"Groq: {error}") from error

    errors = []

    try:
        return _call_groq(system, messages, model=model)
    except Exception as error:  # try the next provider
        errors.append(f"Groq: {error}")

    try:
        return _call_ollama(system, messages)
    except Exception as error:
        errors.append(f"Ollama: {error}")

    raise LLMError("All providers failed -> " + " | ".join(errors))


# ---------- Quick manual test: run `python llm_connector.py` ----------
if __name__ == "__main__":
    reply = generate(
        system="You are a helpful assistant. Answer in one short sentence.",
        messages=[{"role": "user", "content": "What is a firewall?"}],
    )
    print("LLM replied:", reply)
