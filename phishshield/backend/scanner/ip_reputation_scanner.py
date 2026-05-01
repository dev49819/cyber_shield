import logging
import os

import requests

logger = logging.getLogger(__name__)
ABUSEIPDB_API_KEY = os.getenv(
    "c6beaf8e1e3f3a8ee1fe2e82ee80130e5441fceff95b8001ccd7a8c0310bd341e28b8f36efb23fbc",
    "",
).strip()


def check_ip_reputation(ip):
    score = 0
    reasons = []

    if not ABUSEIPDB_API_KEY or not ip:
        return {"score": score, "reasons": reasons}

    try:
        response = requests.get(
            "https://api.abuseipdb.com/api/v2/check",
            headers={"Key": ABUSEIPDB_API_KEY, "Accept": "application/json"},
            params={"ipAddress": ip},
            timeout=5,
        )
        response.raise_for_status()
        data = response.json()
        abuse_score = data["data"]["abuseConfidenceScore"]
    except (requests.RequestException, KeyError, ValueError) as exc:
        logger.info("IP reputation lookup failed for %s: %s", ip, exc)
        return {"score": score, "reasons": reasons}

    if abuse_score > 50:
        score += 40
        reasons.append("IP reported for malicious activity")

    return {"score": score, "reasons": reasons}
