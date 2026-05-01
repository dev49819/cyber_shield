import logging
import os
import socket
from urllib.parse import urlparse

import requests

logger = logging.getLogger(__name__)
SHODAN_API_KEY = os.getenv("SHODAN_API_KEY", "").strip()


def scan_infrastructure(url):
    score = 0
    reasons = []

    if not SHODAN_API_KEY:
        return {
            "score": score,
            "reasons": reasons,
            "details": {
                "available": False,
                "ip": "Unknown",
                "organization": "Unknown",
                "open_ports": [],
                "service_count": 0,
            },
        }

    hostname = urlparse(url).hostname
    if not hostname:
        return {
            "score": score,
            "reasons": reasons,
            "details": {
                "available": False,
                "ip": "Unknown",
                "organization": "Unknown",
                "open_ports": [],
                "service_count": 0,
            },
        }

    try:
        ip = socket.gethostbyname(hostname)
        response = requests.get(
            f"https://api.shodan.io/shodan/host/{ip}",
            params={"key": SHODAN_API_KEY},
            timeout=5,
        )
        response.raise_for_status()
        data = response.json()
    except (requests.RequestException, socket.gaierror, ValueError) as exc:
        logger.info("Infrastructure scan failed for %s: %s", hostname, exc)
        return {
            "score": score,
            "reasons": reasons,
            "details": {
                "available": True,
                "ip": ip,
                "organization": "Lookup failed",
                "open_ports": [],
                "service_count": 0,
            },
        }

    ports = data.get("ports", [])
    org = data.get("org", "Unknown")

    if len(ports) <= 2:
        score += 10
        reasons.append("Very limited exposed services")

    if org == "Unknown":
        score += 5
        reasons.append("Hosting provider unknown")

    return {
        "score": score,
        "reasons": reasons,
        "details": {
            "available": True,
            "ip": ip,
            "organization": org,
            "open_ports": ports[:8],
            "service_count": len(ports),
        },
    }
