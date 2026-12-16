"""Explicit model choice must not silently fall back; key read at call time."""
import llm_connector
import pytest


def test_explicit_groq_model_no_ollama_fallback(monkeypatch):
    monkeypatch.delenv("GROQ_API_KEY", raising=False)
    called = []
    monkeypatch.setattr(llm_connector, "_call_ollama",
                        lambda *a, **k: called.append(1) or "ollama reply")
    with pytest.raises(llm_connector.LLMError):
        llm_connector.generate("sys", [{"role": "user", "content": "hi"}],
                               model="openai/gpt-oss-20b")
    assert called == []


def test_groq_key_read_at_call_time(monkeypatch):
    monkeypatch.setenv("GROQ_API_KEY", "test-key")
    assert llm_connector._groq_api_key() == "test-key"
    monkeypatch.delenv("GROQ_API_KEY")
    assert llm_connector._groq_api_key() == ""
