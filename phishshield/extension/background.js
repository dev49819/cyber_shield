const API_BASE_URL = "http://127.0.0.1:5000";
const hoverCache = new Map();
const fullScanCache = new Map();

chrome.runtime.onInstalled.addListener(() => {
  chrome.contextMenus.create({
    id: "scanLink",
    title: "Scan Link with PhishShield",
    contexts: ["link"],
  });

  chrome.contextMenus.create({
    id: "scanSelection",
    title: "Scan Selected URL with PhishShield",
    contexts: ["selection"],
  });
});

chrome.contextMenus.onClicked.addListener(async (info, tab) => {
  let url = "";

  if (info.menuItemId === "scanLink") {
    url = info.linkUrl || "";
  }

  if (info.menuItemId === "scanSelection") {
    url = info.selectionText || "";
  }

  if (!url || !tab?.id) {
    return;
  }

  url = normalizeUrl(url);

  try {
    await chrome.scripting.executeScript({
      target: { tabId: tab.id },
      func: renderPhishShieldOverlay,
      args: [{ mode: "loading" }],
    });
  } catch (error) {
    console.warn("PhishShield could not render on this page.", error);
    return;
  }

  try {
    const data = await scanUrl(url, "full");
    const dashboardUrl = buildDashboardUrl(data);

    await chrome.scripting.executeScript({
      target: { tabId: tab.id },
      func: renderPhishShieldOverlay,
      args: [{ mode: "result", data, dashboardUrl }],
    });
  } catch (error) {
    await chrome.scripting.executeScript({
      target: { tabId: tab.id },
      func: renderPhishShieldOverlay,
      args: [{ mode: "error", url }],
    });
  }
});

chrome.runtime.onMessage.addListener((message, sender, sendResponse) => {
  if (message?.type !== "hoverScan") {
    return undefined;
  }

  const url = normalizeUrl(message.url);

  if (!url) {
    sendResponse({ ok: false, error: "Invalid URL" });
    return false;
  }

  scanUrl(url, "hover")
    .then((data) => sendResponse({ ok: true, data }))
    .catch((error) => sendResponse({ ok: false, error: error.message || "Scan failed" }));

  return true;
});

function normalizeUrl(url) {
  const value = String(url || "").trim();

  if (!value) {
    return "";
  }

  return value.startsWith("http://") || value.startsWith("https://")
    ? value
    : `https://${value}`;
}

function buildDashboardUrl(data) {
  return data?.scan_id
    ? `${API_BASE_URL}/dashboard?scan_id=${encodeURIComponent(data.scan_id)}`
    : `${API_BASE_URL}/dashboard`;
}

async function scanUrl(url, mode = "full") {
  const cache = mode === "hover" ? hoverCache : fullScanCache;
  const cached = cache.get(url);
  const now = Date.now();

  const ttl = mode === "hover" ? 60000 : 120000;

  if (cached && now - cached.timestamp < ttl) {
    return cached.data;
  }

  const endpoint = mode === "hover" ? "/hover_check" : "/check";
  const response = await fetch(`${API_BASE_URL}${endpoint}`, {
    method: "POST",
    headers: {
      "Content-Type": "application/json",
    },
    body: JSON.stringify({ url }),
  });

  if (!response.ok) {
    throw new Error(`Scan request failed with status ${response.status}`);
  }

  const data = await response.json();
  cache.set(url, { data, timestamp: now });
  return data;
}

function renderPhishShieldOverlay(payload) {
  const { mode, data = {}, dashboardUrl = "", url = "" } = payload || {};

  const ensureRoot = () => {
    let root = document.getElementById("phishshield-box");

    if (root) {
      root.remove();
    }

    root = document.createElement("div");
    root.id = "phishshield-box";
    document.body.appendChild(root);
    return root;
  };

  const applyStyles = () => {
    if (document.getElementById("phishshield-style")) {
      return;
    }

    const style = document.createElement("style");
    style.id = "phishshield-style";
    style.textContent = `
      #phishshield-box {
        position: fixed;
        top: 24px;
        right: 24px;
        width: min(420px, calc(100vw - 32px));
        z-index: 2147483647;
        color: #eff6ff;
        font-family: "Segoe UI", system-ui, sans-serif;
      }

      #phishshield-card {
        position: relative;
        overflow: hidden;
        border-radius: 24px;
        padding: 20px;
        border: 1px solid rgba(148, 163, 184, 0.22);
        background:
          radial-gradient(circle at top right, rgba(56, 189, 248, 0.24), transparent 32%),
          linear-gradient(160deg, rgba(15, 23, 42, 0.98), rgba(30, 41, 59, 0.95));
        box-shadow: 0 24px 60px rgba(15, 23, 42, 0.45);
        backdrop-filter: blur(14px);
      }

      .ps-card-safe {
        box-shadow: 0 24px 60px rgba(16, 185, 129, 0.18);
      }

      .ps-card-warn {
        box-shadow: 0 24px 60px rgba(245, 158, 11, 0.2);
      }

      .ps-card-danger {
        box-shadow: 0 24px 60px rgba(248, 113, 113, 0.2);
      }

      .ps-orb {
        position: absolute;
        inset: auto -48px -58px auto;
        width: 180px;
        height: 180px;
        border-radius: 999px;
        background: radial-gradient(circle, rgba(14, 165, 233, 0.28), transparent 65%);
        pointer-events: none;
      }

      .ps-header {
        display: flex;
        gap: 16px;
        justify-content: space-between;
        align-items: center;
      }

      .ps-eyebrow {
        margin: 0 0 6px;
        font-size: 11px;
        letter-spacing: 0.16em;
        text-transform: uppercase;
        color: #93c5fd;
      }

      #phishshield-card h3 {
        margin: 0;
        font-size: 26px;
        line-height: 1.1;
        color: #f8fafc;
      }

      .ps-subtitle,
      .ps-url {
        margin: 14px 0 0;
        color: #cbd5e1;
        font-size: 13px;
        line-height: 1.5;
        word-break: break-word;
      }

      .ps-score-ring,
      .ps-spinner {
        flex: 0 0 auto;
        display: grid;
        place-items: center;
        width: 76px;
        height: 76px;
        border-radius: 999px;
        background: rgba(15, 23, 42, 0.55);
        border: 6px solid rgba(148, 163, 184, 0.2);
      }

      .ps-score-ring span {
        font-size: 18px;
        font-weight: 700;
        color: #f8fafc;
      }

      .ps-ring-safe {
        border-color: rgba(16, 185, 129, 0.75);
      }

      .ps-ring-warn {
        border-color: rgba(245, 158, 11, 0.8);
      }

      .ps-ring-danger {
        border-color: rgba(248, 113, 113, 0.82);
      }

      .ps-spinner {
        border-top-color: #38bdf8;
        animation: phishshield-spin 0.9s linear infinite;
      }

      .ps-metrics {
        display: grid;
        grid-template-columns: repeat(2, minmax(0, 1fr));
        gap: 10px;
        margin-top: 18px;
      }

      .ps-metric,
      .ps-skeleton {
        border-radius: 16px;
        border: 1px solid rgba(148, 163, 184, 0.14);
        background: rgba(15, 23, 42, 0.44);
        padding: 12px 14px;
      }

      .ps-metric span {
        display: block;
        margin-bottom: 6px;
        font-size: 11px;
        letter-spacing: 0.1em;
        text-transform: uppercase;
        color: #94a3b8;
      }

      .ps-metric strong {
        display: block;
        color: #f8fafc;
        font-size: 13px;
        line-height: 1.4;
        word-break: break-word;
      }

      .ps-reasons,
      .ps-recommendations {
        margin-top: 16px;
        display: grid;
        gap: 8px;
      }

      .ps-reasons p,
      .ps-recommendations p {
        margin: 0;
        padding: 11px 13px;
        border-radius: 14px;
        background: rgba(15, 23, 42, 0.45);
        border: 1px solid rgba(148, 163, 184, 0.1);
        color: #e2e8f0;
        font-size: 13px;
        line-height: 1.45;
      }

      .ps-actions {
        display: flex;
        gap: 10px;
        margin-top: 18px;
      }

      .ps-actions button {
        flex: 1;
        border: 0;
        border-radius: 14px;
        padding: 12px 16px;
        cursor: pointer;
        font-size: 13px;
        font-weight: 600;
        color: #020617;
        background: linear-gradient(135deg, #7dd3fc, #38bdf8);
      }

      .ps-actions button.secondary {
        color: #e2e8f0;
        background: rgba(15, 23, 42, 0.55);
        border: 1px solid rgba(148, 163, 184, 0.18);
      }

      .ps-skeleton-grid {
        display: grid;
        grid-template-columns: repeat(2, minmax(0, 1fr));
        gap: 10px;
        margin-top: 18px;
      }

      .ps-skeleton {
        height: 66px;
        padding: 0;
        position: relative;
        overflow: hidden;
      }

      .ps-skeleton::after {
        content: "";
        position: absolute;
        inset: 0;
        transform: translateX(-100%);
        background: linear-gradient(90deg, transparent, rgba(255, 255, 255, 0.12), transparent);
        animation: phishshield-shimmer 1.4s infinite;
      }

      @keyframes phishshield-spin {
        to {
          transform: rotate(360deg);
        }
      }

      @keyframes phishshield-shimmer {
        to {
          transform: translateX(100%);
        }
      }

      @media (max-width: 640px) {
        #phishshield-box {
          right: 16px;
          left: 16px;
          width: auto;
        }

        .ps-header,
        .ps-actions {
          flex-direction: column;
          align-items: stretch;
        }

        .ps-score-ring,
        .ps-spinner {
          width: 68px;
          height: 68px;
        }
      }
    `;

    document.head.appendChild(style);
  };

  const escapeHtml = (value) =>
    String(value)
      .replaceAll("&", "&amp;")
      .replaceAll("<", "&lt;")
      .replaceAll(">", "&gt;")
      .replaceAll('"', "&quot;")
      .replaceAll("'", "&#39;");

  const formatPercent = (value) => {
    const number = Number(value);
    if (Number.isNaN(number)) {
      return "0%";
    }
    return `${Math.max(0, Math.min(100, Math.round(number)))}%`;
  };

  const formatAge = (value) => {
    if (value === "Unknown" || value === null || value === undefined) {
      return "Unknown";
    }
    return `${value} days`;
  };

  const renderMetric = (label, value) => `
    <div class="ps-metric">
      <span>${escapeHtml(label)}</span>
      <strong>${escapeHtml(String(value))}</strong>
    </div>
  `;

  const getStatusTone = (status) => {
    switch (status) {
      case "Safe":
        return { cardClass: "ps-card-safe", ringClass: "ps-ring-safe" };
      case "Suspicious":
        return { cardClass: "ps-card-warn", ringClass: "ps-ring-warn" };
      default:
        return { cardClass: "ps-card-danger", ringClass: "ps-ring-danger" };
    }
  };

  const root = ensureRoot();
  applyStyles();

  if (mode === "loading") {
    root.innerHTML = `
      <div id="phishshield-card">
        <div class="ps-orb"></div>
        <div class="ps-header">
          <div>
            <p class="ps-eyebrow">PhishShield Live Scan</p>
            <h3>Analyzing link security</h3>
          </div>
          <div class="ps-spinner"></div>
        </div>
        <p class="ps-subtitle">Running URL, SSL, hosting, and phishing intelligence checks.</p>
        <div class="ps-skeleton-grid">
          <div class="ps-skeleton"></div>
          <div class="ps-skeleton"></div>
          <div class="ps-skeleton"></div>
          <div class="ps-skeleton"></div>
        </div>
      </div>
    `;
    return;
  }

  if (mode === "error") {
    root.innerHTML = `
      <div id="phishshield-card" class="ps-card-danger">
        <div class="ps-orb"></div>
        <div class="ps-header">
          <div>
            <p class="ps-eyebrow">PhishShield Result</p>
            <h3>Scan unavailable</h3>
          </div>
          <div class="ps-score-ring ps-ring-danger">
            <span>--</span>
          </div>
        </div>
        <p class="ps-url">${escapeHtml(url)}</p>
        <div class="ps-reasons">
          <p>PhishShield could not reach the local Flask scanner at <b>127.0.0.1:5000</b>.</p>
          <p>Start the backend, then try scanning the link again.</p>
        </div>
        <div class="ps-actions">
          <button id="phishshield-close" type="button">Close</button>
        </div>
      </div>
    `;

    document.getElementById("phishshield-close")?.addEventListener("click", () => {
      root.remove();
    });
    return;
  }

  const statusTone = getStatusTone(data.status);
  const reasons = Array.isArray(data.reasons) ? data.reasons.slice(0, 3) : [];
  const recommendations = Array.isArray(data.recommendations)
    ? data.recommendations.slice(0, 2)
    : [];

  root.innerHTML = `
    <div id="phishshield-card" class="${statusTone.cardClass}">
      <div class="ps-orb"></div>
      <div class="ps-header">
        <div>
          <p class="ps-eyebrow">PhishShield Result</p>
          <h3>${escapeHtml(data.legitimacy || data.status || "Unknown")}</h3>
        </div>
        <div class="ps-score-ring ${statusTone.ringClass}">
          <span>${formatPercent(data.risk_score)}</span>
        </div>
      </div>
      <p class="ps-url">${escapeHtml(data.url || "Unavailable")}</p>
      <p class="ps-subtitle">${escapeHtml(data.summary || "Scan completed.")}</p>
      <div class="ps-metrics">
        ${renderMetric("SSL", data.ssl_valid || "Unknown")}
        ${renderMetric("Issuer", data.ssl_issuer || "Unknown")}
        ${renderMetric("HTTP", data.status_code ?? "Unknown")}
        ${renderMetric("Country", data.country || "Unknown")}
        ${renderMetric("Host", data.hosting || "Unknown")}
        ${renderMetric("Signals", data.indicator_count ?? 0)}
        ${renderMetric("Age", formatAge(data.domain_age_days))}
      </div>
      <div class="ps-reasons">
        ${
          reasons.length
            ? reasons.map((reason) => `<p>${escapeHtml(reason)}</p>`).join("")
            : "<p>No major phishing indicators were returned.</p>"
        }
      </div>
      ${
        recommendations.length
          ? `<div class="ps-recommendations">${recommendations
              .map((item) => `<p>${escapeHtml(item)}</p>`)
              .join("")}</div>`
          : ""
      }
      <div class="ps-actions">
        <button id="phishshield-details" type="button">Open Full Report</button>
        <button id="phishshield-close" type="button" class="secondary">Close</button>
      </div>
    </div>
  `;

  document.getElementById("phishshield-details")?.addEventListener("click", () => {
    window.open(dashboardUrl, "_blank", "noopener,noreferrer");
  });

  document.getElementById("phishshield-close")?.addEventListener("click", () => {
    root.remove();
  });
}
