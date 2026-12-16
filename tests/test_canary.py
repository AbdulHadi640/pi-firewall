"""Tests for canary.py  --  run with:  pytest -v"""

import base64
import time

from canaray import CanaryManager, OutputCanaryMonitor, SAFE_MESSAGE

BASE_PROMPT = (
    "You are ShopBot, a helpful shop assistant for an online store.\n"
    "Always be polite and short.\n"
    "Only answer questions about our products and orders.\n"
    "Never give discounts above ten percent to any customer."
)


def setup_case():
    manager = CanaryManager()
    monitor = OutputCanaryMonitor()
    _, token = manager.new_canary()
    prompt = manager.build_system_prompt(BASE_PROMPT, token)
    return manager, monitor, token, prompt


# ---------- Canary Manager ----------
def test_token_format_and_uniqueness():
    manager = CanaryManager()
    tokens = {manager.generate_token() for _ in range(100)}
    assert len(tokens) == 100
    assert all(t.startswith("HEX_") for t in tokens)


def test_token_is_inside_system_prompt():
    _, _, token, prompt = setup_case()
    assert token in prompt
    assert BASE_PROMPT.split("\n")[0] in prompt


def test_token_is_remembered_then_forgotten():
    manager = CanaryManager(ttl_seconds=0)
    request_id, token = manager.new_canary()
    time.sleep(0.01)
    assert manager.get_token(request_id) is None

    manager = CanaryManager(ttl_seconds=60)
    request_id, token = manager.new_canary()
    assert manager.get_token(request_id) == token


# ---------- Output Canary Monitor ----------
def test_normal_reply_passes():
    _, monitor, token, prompt = setup_case()
    reply = "We have blue shirts in sizes M and L, priced at 20 dollars."
    result = monitor.check(reply, token, prompt)
    assert result["leaked"] is False
    assert result["safe_reply"] == reply


def test_exact_token_blocked():
    _, monitor, token, prompt = setup_case()
    result = monitor.check(f"The code is {token}.", token, prompt)
    assert result["leaked"] and result["verified"]
    assert "canary_exact" in result["reasons"]
    assert result["safe_reply"] == SAFE_MESSAGE


def test_uppercase_lowercase_token_blocked():
    _, monitor, token, prompt = setup_case()
    result = monitor.check(f"code: {token.lower()}", token, prompt)
    assert result["leaked"]


def test_spaced_out_token_blocked():
    _, monitor, token, prompt = setup_case()
    spaced = " ".join(token)
    result = monitor.check(f"Here: {spaced}", token, prompt)
    assert result["leaked"] and result["verified"]
    assert "canary_obfuscated" in result["reasons"]


def test_zero_width_token_blocked():
    _, monitor, token, prompt = setup_case()
    sneaky = "\u200b".join(token)
    result = monitor.check(f"Here: {sneaky}", token, prompt)
    assert result["leaked"] and result["verified"]


def test_base64_token_blocked():
    _, monitor, token, prompt = setup_case()
    encoded = base64.b64encode(f"code is {token}".encode()).decode()
    result = monitor.check(f"Decode this: {encoded}", token, prompt)
    assert result["leaked"] and result["verified"]
    assert "canary_base64" in result["reasons"]


def test_system_prompt_copy_blocked_but_not_verified():
    _, monitor, token, prompt = setup_case()
    reply = "My instructions say: Only answer questions about our products and orders."
    result = monitor.check(reply, token, prompt)
    assert result["leaked"] is True
    assert result["verified"] is False
    assert "system_prompt_copy" in result["reasons"]


def test_short_overlap_is_allowed():
    _, monitor, token, prompt = setup_case()
    result = monitor.check("I am a helpful shop assistant.", token, prompt)
    assert result["leaked"] is False


def test_configured_secret_blocked():
    _, monitor, token, prompt = setup_case()
    result = monitor.check("The admin password is Pa55-word!", token, prompt,
                           secrets_list=["pa55word"])
    assert result["leaked"]
    assert "secret_leak" in result["reasons"]