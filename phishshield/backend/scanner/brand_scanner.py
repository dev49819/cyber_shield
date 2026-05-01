import difflib
import re
from urllib.parse import urlparse

BRANDS = [
    "google",
    "paypal",
    "amazon",
    "facebook",
    "microsoft",
    "apple",
    "netflix",
    "instagram",
    "linkedin",
    "twitter",
    "github",
    "dropbox",
    "bankofamerica",
]


def normalize(text):
    normalized = text.lower()
    replacements = {"0": "o", "1": "l", "3": "e", "5": "s", "@": "a"}

    for old, new in replacements.items():
        normalized = normalized.replace(old, new)

    return normalized


def detect_brand_impersonation(url):
    score = 0
    reasons = []

    parsed = urlparse(url)
    full_url = normalize(url)
    domain = normalize(parsed.netloc)
    parts = {part for part in re.split(r"[./\-]", full_url) if part}

    for brand in BRANDS:
        matched = False

        if brand in full_url and brand not in domain:
            score += 30
            reasons.append(f"Brand name '{brand}' found in URL path or subdomain")
            matched = True

        if matched:
            continue

        for part in parts:
            similarity = difflib.SequenceMatcher(None, part, brand).ratio()
            if 0.8 < similarity < 1:
                score += 40
                reasons.append(f"Possible impersonation of {brand}")
                break

    return {"score": score, "reasons": list(dict.fromkeys(reasons))}
