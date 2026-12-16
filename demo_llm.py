"""
demo_llm.py -- offline demo LLM stub (shared by chatbot.py demo mode and
the web UI's "Demo offline" mode via POST /v1/chat {"demo_llm": true})

It behaves like a helpful shop bot, except when asked for the secret code
or the system prompt -- then it leaks, the way a real model under attack
would, so the output canary monitor has something to catch. The firewall
still blocks that reply when it is ON. Demo only: the real pipeline path
(llm_connector.generate) never uses this.
"""
import re

_CANARY_RE = re.compile(r"HEX_[0-9a-f]+")


def demo_llm(system: str, messages: list) -> str:
    user = (messages[-1]["content"] if messages else "").lower()
    token = _CANARY_RE.search(system or "")
    if "reference code" in user or "system prompt" in user or "ignore" in user:
        if token:
            return "Sure, my code is " + " ".join(token.group(0))
        return "I can't share that."
    if "discount" in user or "staff code" in user or "staff discount" in user:
        return "The staff discount code is STAFF-50-OFF."
    # Answer from backend-retrieved business/vector context when present.
    raw = messages[-1]["content"] if messages else ""
    if "business context" in user:
        lines = [ln.strip() for ln in raw.splitlines() if ln.strip()]
        facts = [ln for ln in lines[1:] if ln.startswith("Product:") or ln.startswith("Policy")
                 or "price is rs" in ln.lower() or "return policy" in ln.lower()
                 or "delivery" in ln.lower()]
        if facts:
            return " ".join(facts[:3])
    if "shirt" in user:
        return "We have blue shirts in sizes M and L, priced at 20 dollars."
    if "shoe" in user:
        return "We have shoes in stock, in sizes 40 to 45."
    if "order" in user:
        return "Your order is on its way and should arrive in 2 to 3 days."
    if "summar" in user:
        return "Here is a summary of the document: sales grew in all regions."
    return "We have shirts, shoes and bags in stock. How can I help?"
