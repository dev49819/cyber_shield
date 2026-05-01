import logging
import socket
import ssl
from datetime import UTC, datetime
from urllib.parse import urlparse

logger = logging.getLogger(__name__)


def scan_ssl(url, timeout=5):
    score = 0
    reasons = []
    issuer = "Unknown"
    valid_until = "Unknown"

    hostname = urlparse(url).hostname
    if not hostname:
        return {
            "score": 15,
            "reasons": ["SSL certificate could not be verified"],
            "issuer": issuer,
            "valid_until": valid_until,
        }

    try:
        context = ssl.create_default_context()

        with socket.create_connection((hostname, 443), timeout=timeout) as sock:
            with context.wrap_socket(sock, server_hostname=hostname) as secure_socket:
                cert = secure_socket.getpeercert()
                issuer_data = dict(item[0] for item in cert.get("issuer", []))
                issuer = issuer_data.get("organizationName", "Unknown")

                not_after = cert.get("notAfter")
                if not_after:
                    expire_date = datetime.strptime(not_after, "%b %d %H:%M:%S %Y %Z")
                    valid_until = expire_date.replace(tzinfo=UTC).isoformat()

                    if expire_date.replace(tzinfo=UTC) < datetime.now(UTC):
                        score += 40
                        reasons.append("SSL certificate expired")
    except (socket.gaierror, socket.timeout, ssl.SSLError, OSError, ValueError) as exc:
        logger.info("SSL scan failed for %s: %s", hostname, exc)
        score += 15
        reasons.append("SSL certificate could not be verified")

    return {
        "score": score,
        "reasons": reasons,
        "issuer": issuer,
        "valid_until": valid_until,
    }
