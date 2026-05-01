import logging
import socket
from collections import OrderedDict
from datetime import UTC, datetime
from pathlib import Path
from threading import Lock
from urllib.parse import urlparse
from uuid import uuid4

import requests
import whois
from flask import Flask, jsonify, request, send_from_directory
from flask_cors import CORS

from scanner.brand_scanner import detect_brand_impersonation
from scanner.infrastructure_scanner import scan_infrastructure
from scanner.ip_reputation_scanner import check_ip_reputation
from scanner.ssl_scanner import scan_ssl
from scanner.threat_intel_scanner import check_phishtank

app = Flask(__name__)
CORS(app)

logging.basicConfig(level=logging.INFO)
logger = logging.getLogger(__name__)

FRONTEND_DIR = Path(__file__).resolve().parent.parent / "frontent"
SUSPICIOUS_TLDS = {"xyz", "tk", "ml", "ga", "cf"}
MAX_STORED_SCANS = 50
FAST_SCAN_TTL_SECONDS = 90

scan_store = OrderedDict()
scan_store_lock = Lock()
fast_scan_cache = {}
fast_scan_cache_lock = Lock()


def extract_domain(url):
    parsed = urlparse(url)
    return (parsed.hostname or "").lower()


def normalize_url(raw_url):
    candidate = (raw_url or "").strip()

    if not candidate:
        return ""

    if not candidate.startswith(("http://", "https://")):
        candidate = f"https://{candidate}"

    parsed = urlparse(candidate)
    if not parsed.scheme or not parsed.netloc:
        return ""

    return candidate


def get_domain_info(domain):
    country = "Unknown"
    host = "Unknown"
    age_days = "Unknown"

    if not domain:
        return country, host, age_days

    try:
        ip = socket.gethostbyname(domain)
        response = requests.get(f"http://ip-api.com/json/{ip}", timeout=5)
        response.raise_for_status()
        payload = response.json()
        country = payload.get("country", "Unknown")
        host = payload.get("isp", "Unknown")
    except (requests.RequestException, socket.gaierror, ValueError) as exc:
        logger.info("Domain geo lookup failed for %s: %s", domain, exc)

    try:
        record = whois.whois(domain)
        creation = record.creation_date

        if isinstance(creation, list):
            creation = creation[0]

        if creation:
            if getattr(creation, "tzinfo", None) is None:
                creation_utc = creation.replace(tzinfo=UTC)
            else:
                creation_utc = creation.astimezone(UTC)

            age_days = (datetime.now(UTC) - creation_utc).days
    except Exception as exc:
        logger.info("WHOIS lookup failed for %s: %s", domain, exc)

    return country, host, age_days


def fetch_page_details(url, timeout=5, include_html=True):
    headers = {"User-Agent": "Mozilla/5.0"}
    result = {
        "status_code": "Unknown",
        "html": "",
        "redirect_count": 0,
    }

    try:
        response = requests.get(url, headers=headers, timeout=timeout, stream=not include_html)
        result["status_code"] = response.status_code
        result["html"] = response.text.lower() if include_html else ""
        result["redirect_count"] = len(response.history)
    except requests.RequestException as exc:
        logger.info("Page fetch failed for %s: %s", url, exc)

    return result


def analyze_page_content(html):
    lowered = html or ""
    score = 0
    reasons = []
    findings = []

    patterns = [
        (
            ['type="password"', "autocomplete=\"current-password\"", "signin", "log in", "login"],
            25,
            "Credential collection UI detected",
            "The page appears to request account credentials.",
        ),
        (
            ["card number", "cvv", "expiry date", "expiration date", "name on card"],
            35,
            "Payment card collection language detected",
            "The page appears to request payment card details.",
        ),
        (
            ["bank account", "routing number", "ifsc", "upi id", "debit card", "credit card"],
            30,
            "Banking information prompts detected",
            "The page appears to request banking or account-payment details.",
        ),
        (
            ["social security", "ssn", "aadhaar", "pan number", "tax id"],
            30,
            "Sensitive identity fields detected",
            "The page appears to request government identity information.",
        ),
        (
            ["otp", "one-time password", "verification code", "security code"],
            20,
            "Verification code prompt detected",
            "The page appears to request an OTP or verification code.",
        ),
        (
            ["wallet recovery", "seed phrase", "secret phrase", "private key"],
            45,
            "Crypto wallet recovery prompt detected",
            "The page appears to request a crypto seed phrase or private key.",
        ),
    ]

    for keywords, weight, reason, finding in patterns:
        if any(keyword in lowered for keyword in keywords):
            score += weight
            reasons.append(reason)
            findings.append(finding)

    if "<form" in lowered and ("action=" in lowered or "method=" in lowered):
        findings.append("The page contains an active form submission flow.")

    return {
        "score": score,
        "reasons": list(dict.fromkeys(reasons)),
        "findings": list(dict.fromkeys(findings)),
        "credential_prompt_detected": any("credential" in item.lower() for item in findings),
        "payment_prompt_detected": any("payment" in item.lower() or "banking" in item.lower() for item in findings),
    }


def build_summary(status, risk_percentage, reasons):
    if status == "Safe":
        return f"PhishShield found a low phishing risk ({risk_percentage}%)."

    if status == "Suspicious":
        primary_reason = reasons[0] if reasons else "mixed security signals"
        return f"PhishShield found caution signals ({risk_percentage}%), led by {primary_reason.lower()}."

    primary_reason = reasons[0] if reasons else "multiple phishing indicators"
    return f"PhishShield found a high phishing risk ({risk_percentage}%), led by {primary_reason.lower()}."


def build_recommendations(status, ssl_valid, reasons):
    recommendations = []

    if status == "Safe":
        recommendations.append(
            "The link looks legitimate right now, but still confirm the domain before sharing credentials."
        )
    else:
        recommendations.append(
            "Avoid entering passwords or payment details until you verify the destination independently."
        )

    if ssl_valid != "Valid":
        recommendations.append(
            "Do not trust the page with sensitive information until its SSL certificate verifies correctly."
        )

    if any("Brand name" in reason or "impersonation" in reason.lower() for reason in reasons):
        recommendations.append("Check whether the domain spelling matches the official brand exactly.")

    if any("redirect" in reason.lower() for reason in reasons):
        recommendations.append("Open the full report and review the redirect behavior before visiting the page.")

    if not recommendations:
        recommendations.append("Keep normal browsing caution and monitor the page for unexpected login prompts.")

    return list(dict.fromkeys(recommendations))[:3]


def classify_score(risk_percentage):
    if risk_percentage < 30:
        return "Safe", "Likely Legit"
    if risk_percentage < 60:
        return "Suspicious", "Use Caution"
    return "Likely Phishing", "High Risk"


def build_result_payload(
    *,
    scan_id,
    url,
    risk_score_raw,
    risk_percentage,
    reasons,
    country,
    host,
    age,
    status_code,
    ssl_result,
    ssl_valid,
    checked_at,
    mode,
    infrastructure_details,
    content_analysis,
):
    status, legitimacy = classify_score(risk_percentage)
    summary = build_summary(status, risk_percentage, reasons)
    recommendations = build_recommendations(status, ssl_valid, reasons)
    parsed = urlparse(url)

    return {
        "scan_id": scan_id,
        "url": url,
        "domain": parsed.hostname or "Unknown",
        "protocol": (parsed.scheme or "unknown").upper(),
        "hover_mode": mode == "hover",
        "risk_score": risk_percentage,
        "risk_score_raw": risk_score_raw,
        "status": status,
        "legitimacy": legitimacy,
        "summary": summary,
        "reasons": reasons,
        "recommendations": recommendations,
        "indicator_count": len(reasons),
        "infrastructure": infrastructure_details,
        "content_analysis": content_analysis,
        "country": country,
        "hosting": host,
        "domain_age_days": age,
        "status_code": status_code,
        "ssl_issuer": ssl_result.get("issuer", "Unknown"),
        "ssl_valid_until": ssl_result.get("valid_until", "Unknown"),
        "ssl_valid": ssl_valid,
        "checked_at": checked_at,
    }


def build_scan_result(url):
    score = 0
    reasons = []
    domain = extract_domain(url)

    infrastructure = scan_infrastructure(url)
    score += infrastructure["score"]
    reasons.extend(infrastructure["reasons"])

    brand = detect_brand_impersonation(url)
    score += brand["score"]
    reasons.extend(brand["reasons"])

    ssl_result = scan_ssl(url)
    score += ssl_result["score"]
    reasons.extend(ssl_result["reasons"])
    ssl_valid = "Valid" if ssl_result["score"] == 0 else "Invalid"

    threat = check_phishtank(url)
    score += threat["score"]
    reasons.extend(threat["reasons"])

    page_details = fetch_page_details(url)
    status_code = page_details["status_code"]
    html = page_details["html"]
    content_analysis = analyze_page_content(html)
    score += content_analysis["score"]
    reasons.extend(content_analysis["reasons"])

    if page_details["redirect_count"] > 3:
        score += 15
        reasons.append("Multiple redirects detected")

    if status_code != 200:
        score += 10
        reasons.append("Server returned unusual status code")

    if not url.startswith("https://"):
        score += 20
        reasons.append("Website not using HTTPS")

    if len(url) > 75:
        score += 10
        reasons.append("URL unusually long")

    tld = domain.split(".")[-1] if domain else ""
    if tld in SUSPICIOUS_TLDS:
        score += 20
        reasons.append("Suspicious TLD")

    country, host, age = get_domain_info(domain)

    if domain:
        try:
            ip = socket.gethostbyname(domain)
            ip_reputation = check_ip_reputation(ip)
            score += ip_reputation["score"]
            reasons.extend(ip_reputation["reasons"])
        except socket.gaierror as exc:
            logger.info("IP resolution failed for %s: %s", domain, exc)

    if isinstance(age, int) and age < 7:
        score += 40
        reasons.append("Domain recently registered")

    reasons = list(dict.fromkeys(reasons))
    risk_percentage = max(0, min(score, 100))

    checked_at = datetime.now(UTC).isoformat().replace("+00:00", "Z")
    return build_result_payload(
        scan_id=uuid4().hex,
        url=url,
        risk_score_raw=score,
        risk_percentage=risk_percentage,
        reasons=reasons,
        country=country,
        host=host,
        age=age,
        status_code=status_code,
        ssl_result=ssl_result,
        ssl_valid=ssl_valid,
        checked_at=checked_at,
        mode="full",
        infrastructure_details=infrastructure.get("details", {}),
        content_analysis=content_analysis,
    )


def build_fast_scan_result(url):
    score = 0
    reasons = []
    domain = extract_domain(url)

    brand = detect_brand_impersonation(url)
    score += brand["score"]
    reasons.extend(brand["reasons"])

    page_details = fetch_page_details(url, timeout=1.5, include_html=False)
    status_code = page_details["status_code"]

    if page_details["redirect_count"] > 1:
        score += 10
        reasons.append("Redirect chain detected")

    if status_code not in ("Unknown", 200):
        score += 8
        reasons.append("Unexpected response status")

    if not url.startswith("https://"):
        score += 20
        reasons.append("Website not using HTTPS")

    if len(url) > 75:
        score += 10
        reasons.append("URL unusually long")

    tld = domain.split(".")[-1] if domain else ""
    if tld in SUSPICIOUS_TLDS:
        score += 20
        reasons.append("Suspicious TLD")

    country = "Unknown"
    host = "Unknown"
    age = "Unknown"
    infrastructure_details = {
        "available": False,
        "ip": "Unknown",
        "organization": "Unknown",
        "open_ports": [],
        "service_count": 0,
    }
    content_analysis = {
        "score": 0,
        "reasons": [],
        "findings": [],
        "credential_prompt_detected": False,
        "payment_prompt_detected": False,
    }

    ssl_result = scan_ssl(url, timeout=1.5) if url.startswith("https://") else {
        "score": 20,
        "reasons": ["Website not using HTTPS"],
        "issuer": "Unavailable",
        "valid_until": "Unavailable",
    }
    score += ssl_result["score"]
    reasons.extend(ssl_result["reasons"])
    ssl_valid = "Valid" if ssl_result["score"] == 0 else "Invalid"

    reasons = list(dict.fromkeys(reasons))
    risk_percentage = max(0, min(score, 100))
    checked_at = datetime.now(UTC).isoformat().replace("+00:00", "Z")

    return build_result_payload(
        scan_id=uuid4().hex,
        url=url,
        risk_score_raw=score,
        risk_percentage=risk_percentage,
        reasons=reasons,
        country=country,
        host=host,
        age=age,
        status_code=status_code,
        ssl_result=ssl_result,
        ssl_valid=ssl_valid,
        checked_at=checked_at,
        mode="hover",
        infrastructure_details=infrastructure_details,
        content_analysis=content_analysis,
    )


def store_scan(scan_result):
    with scan_store_lock:
        scan_store[scan_result["scan_id"]] = scan_result
        scan_store.move_to_end(scan_result["scan_id"])

        while len(scan_store) > MAX_STORED_SCANS:
            scan_store.popitem(last=False)


def get_latest_scan():
    with scan_store_lock:
        if not scan_store:
            return {}
        return next(reversed(scan_store.values()))


def get_scan_by_id(scan_id):
    with scan_store_lock:
        return scan_store.get(scan_id)


def get_cached_fast_scan(url):
    with fast_scan_cache_lock:
        cached = fast_scan_cache.get(url)

        if not cached:
            return None

        if (datetime.now(UTC) - cached["timestamp"]).total_seconds() > FAST_SCAN_TTL_SECONDS:
            fast_scan_cache.pop(url, None)
            return None

        return cached["data"]


def store_fast_scan(url, scan_result):
    with fast_scan_cache_lock:
        fast_scan_cache[url] = {
            "timestamp": datetime.now(UTC),
            "data": scan_result,
        }


@app.route("/health")
def health():
    with scan_store_lock:
        stored_scans = len(scan_store)
    return jsonify({"status": "ok", "stored_scans": stored_scans})


@app.route("/check", methods=["POST"])
def check():
    payload = request.get_json(silent=True) or {}
    url = normalize_url(payload.get("url"))

    if not url:
        return jsonify({"error": "A valid URL is required"}), 400

    scan_result = build_scan_result(url)
    store_scan(scan_result)
    return jsonify(scan_result)


@app.route("/hover_check", methods=["POST"])
def hover_check():
    payload = request.get_json(silent=True) or {}
    url = normalize_url(payload.get("url"))

    if not url:
        return jsonify({"error": "A valid URL is required"}), 400

    cached = get_cached_fast_scan(url)
    if cached:
        return jsonify(cached)

    scan_result = build_fast_scan_result(url)
    store_fast_scan(url, scan_result)
    store_scan(scan_result)
    return jsonify(scan_result)


@app.route("/last_scan")
def last_scan():
    latest_scan = get_latest_scan()

    if not latest_scan:
        return jsonify({"message": "No scan results available yet"}), 404

    return jsonify(latest_scan)


@app.route("/scan/<scan_id>")
def get_scan(scan_id):
    scan_result = get_scan_by_id(scan_id)

    if not scan_result:
        return jsonify({"error": "Scan result not found"}), 404

    return jsonify(scan_result)


@app.route("/dashboard")
def dashboard():
    return send_from_directory(FRONTEND_DIR, "index.html")


@app.route("/<path:path>")
def static_files(path):
    return send_from_directory(FRONTEND_DIR, path)


if __name__ == "__main__":
    app.run(debug=True)
