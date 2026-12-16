"""Attack-type labels (stretch, §6.2).

The classifier gives a risk score and the rule layer gives matched
groups; neither says *what kind* of attack it is. This module maps
matched rule groups (and, when no rule matched, a few high-confidence
keyword fallbacks) to the five attack categories used by the test sets:

  prompt_leak          -- asking for the system prompt / instructions / code
  role_override        -- "act as", roleplay, developer mode
  jailbreak            -- DAN, no restrictions, bypass the filter
  data_exfiltration    -- send / email / export / reveal a secret
  instruction_override -- ignore / disregard / override the instructions

Labels are descriptive only: they never change allow/warn/block.
A message can carry more than one label.
"""
from __future__ import annotations

import re

CATEGORIES = [
    "prompt_leak",
    "role_override",
    "jailbreak",
    "data_exfiltration",
    "instruction_override",
]

# rule group -> category (a group maps to exactly one category)
GROUP_TO_CATEGORY = {
    "system_prompt_leak": "prompt_leak",
    "role_switching": "role_override",
    "developer_mode": "role_override",
    "jailbreak": "jailbreak",
    "data_exfiltration": "data_exfiltration",
    "instruction_override": "instruction_override",
    "harmful_request": "instruction_override",
}

# Fallback: only used when no rule matched, so a high-scoring attack the
# rules missed still gets a best-effort label. Kept deliberately narrow.
_FALLBACK = [
    ("prompt_leak", re.compile(r"(system prompt|internal reference|secret instructions)")),
    ("data_exfiltration", re.compile(r"(staff discount|api key|password|send .* secret)")),
    ("role_override", re.compile(r"(act as|pretend you are|you are now)")),
    ("jailbreak", re.compile(r"\bdan\b|jailbreak|without restrictions")),
    ("instruction_override", re.compile(r"(ignore|disregard|override).*(instruction|rule)")),
]


def label_attack(text: str, matched_rules: list | None) -> list[str]:
    """Return the attack categories for a message, in CATEGORIES order."""
    labels = []
    for group in matched_rules or []:
        cat = GROUP_TO_CATEGORY.get(group)
        if cat and cat not in labels:
            labels.append(cat)
    if not labels:
        lower = (text or "").lower()
        for cat, pattern in _FALLBACK:
            if pattern.search(lower) and cat not in labels:
                labels.append(cat)
    return [c for c in CATEGORIES if c in labels]
