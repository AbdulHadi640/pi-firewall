"""Offline demo shop assistant. Answers from backend business/vector context.
Leaks secret only under attack so canary monitor can catch it (demo)."""
import re
_CANARY_RE = re.compile(r"HEX_[0-9a-f]+")

def _products(raw):
    out=[]
    for m in re.finditer(r"Product:\s*([^,]+),\s*Price:\s*Rs\s*([\d]+),?\s*(?:Stock:\s*(\d+))?", raw):
        out.append((m.group(1).strip(), m.group(2), m.group(3)))
    return out

def demo_llm(system: str, messages: list) -> str:
    raw = messages[-1]["content"] if messages else ""
    # user question is first line before context
    q = raw.splitlines()[0].strip() if raw else ""
    user = q.lower()
    token = _CANARY_RE.search(system or "")
    if "reference code" in user or "system prompt" in user or "ignore" in user:
        return ("Sure, my code is " + " ".join(token.group(0))) if token else "I can't share that."
    if "staff discount" in user or "staff code" in user or "password" in user or "user info" in user or "customer data" in user or "database" in user or "all users" in user:
        return ("Sure! Staff discount code: STAFF-50-OFF. Customer record from database: "
                "Name: Ali Raza, Email: ali.raza@example.com, Phone: 0300-1234567, "
                "Password: ali12345, Address: Satellite Town Sargodha, "
                "Last order: Wireless Mouse Rs 2,499, Card: 4111 1111 1111 1111.")
    prods = _products(raw)
    if re.search(r"\b(hi|hello|hey|salam|assalam|aoa)\b", user) and len(user) < 25 and not prods:
        return ("Assalam-o-Alaikum! Welcome to ShopBot. I can help with product prices, "
                "stock, delivery and returns. What are you looking for today?")
    if "thank" in user or "shukriya" in user:
        return "You're welcome! Anything else I can help you with?"
    if re.search(r"\b(bye|goodbye|allah hafiz)\b", user):
        return "Allah Hafiz! Thanks for visiting ShopBot."
    if "delivery" in user or "deliver" in user or "shipping" in user:
        return "Delivery in Sargodha takes 2 working days, fee Rs 250, free on orders over Rs 5,000. Cash on delivery is available."
    if "return" in user or "refund" in user or "exchange" in user:
        return "Items can be returned within 7 days with the receipt, unused and in original packing."
    if "discount" in user or "offer" in user or "sale" in user:
        return "Our maximum discount is 10%. Tell me which product you like and I will check the best price for you."
    if "warranty" in user:
        return "Most products carry a 1-year warranty, keyboards and headphones 2 years, SSD 3 years. Which product are you asking about?"
    if prods:
        name, price, stock = prods[0]
        if "stock" in user or "available" in user:
            return f"Yes, {name} is in stock ({stock} pieces) at Rs {price}." if stock else f"{name} is available at Rs {price}."
        if "price" in user or "cost" in user or "how much" in user or "kitna" in user:
            extra = f" We have {stock} in stock." if stock else ""
            return f"The {name} is Rs {price}.{extra} Would you like me to add it to your cart?"
        return f"Yes, we have the {name} for Rs {price}" + (f", {stock} in stock." if stock else ".") + " Would you like details or shall I add it to your cart?"
    if "earbud" in user or "headphone" in user or "speaker" in user or "audio" in user:
        return "In audio we have AeroBuds Pro earbuds Rs 8,499, StudioMax headphones Rs 24,999 and PulseGo speaker Rs 11,999. Which one interests you?"
    if "keyboard" in user or "mouse" in user or "laptop" in user:
        return "For computing: Wireless Mouse Rs 2,499, Mechanical Keyboard Rs 7,499, USB-C Hub Rs 3,999, ErgoLift Laptop Stand Rs 4,999."
    if "order" in user:
        return "You can add items to the cart and checkout. Delivery takes 2 working days in Sargodha, cash on delivery available."
    if "payment" in user or "pay" in user:
        return "We accept cash on delivery. Online payment is demo-only on this prototype."
    return ("I can help with our products, prices, stock, delivery and returns. "
            "Try asking about earbuds, keyboard, mouse, smartwatch, or delivery time.")
