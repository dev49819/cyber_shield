import logging

import requests

logger = logging.getLogger(__name__)


def check_phishtank(url):
    score = 0
    reasons = []

    try:
        response = requests.post(
            "https://checkurl.phishtank.com/checkurl/",
            data={"url": url, "format": "json"},
            timeout=5,
        )
        if response.status_code == 403:
            return {"score": score, "reasons": reasons}

        response.raise_for_status()
        data = response.json()
    except (requests.RequestException, ValueError) as exc:
        logger.info("PhishTank lookup failed for %s: %s", url, exc)
        return {"score": score, "reasons": reasons}

    results = data.get("results", {})
    if results.get("in_database") and results.get("valid"):
        score += 60
        reasons.append("URL found in phishing database")

    return {"score": score, "reasons": reasons}
