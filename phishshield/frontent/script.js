let scanData = {};

window.onload = async function () {
  await loadScan();
  initTabs();
};

async function loadScan() {
  const params = new URLSearchParams(window.location.search);
  const scanId = params.get("scan_id");
  const endpoint = scanId ? `/scan/${encodeURIComponent(scanId)}` : "/last_scan";

  try {
    const res = await fetch(endpoint);
    if (!res.ok) {
      throw new Error(`Failed to load scan: ${res.status}`);
    }
    scanData = await res.json();
  } catch (error) {
    scanData = {};
  }

  renderDashboard();
}

function renderDashboard() {
  renderHero();
  renderBasic();
  renderSecurity();
  renderInfrastructure();
  renderContentAnalysis();
  renderPhishing();
  renderRisk();
  renderAbout();
}

function renderHero() {
  const score = formatPercent(scanData.risk_score);
  const summary = scanData.summary
    ? `${scanData.summary} Scanned on ${formatDate(scanData.checked_at)}.`
    : "Run a scan from the extension to see the latest report here.";

  document.getElementById("hero-score").textContent = score;
  document.getElementById("hero-status").textContent =
    scanData.legitimacy || scanData.status || "Waiting for scan";
  document.getElementById("scan-summary").textContent = summary;
}

function renderBasic() {
  document.getElementById("basic").innerHTML = `
    <div class="card-grid">
      ${renderInfoCard("Scanned URL", scanData.url || "No scan available")}
      ${renderInfoCard("Domain", scanData.domain || "Unknown")}
      ${renderInfoCard("Protocol", scanData.protocol || "Unknown")}
      ${renderInfoCard("HTTP Status", scanData.status_code ?? "Unknown")}
      ${renderInfoCard("Country", scanData.country || "Unknown")}
      ${renderInfoCard("Hosting", scanData.hosting || "Unknown")}
      ${renderInfoCard("Domain Age", formatAge(scanData.domain_age_days))}
      ${renderInfoCard("Indicators", scanData.indicator_count ?? 0)}
      ${renderInfoCard("Checked At", formatDate(scanData.checked_at))}
    </div>
  `;
}

function renderSecurity() {
  document.getElementById("security").innerHTML = `
    <div class="card-grid">
      ${renderInfoCard("SSL Valid", scanData.ssl_valid || "Unknown")}
      ${renderInfoCard("SSL Issuer", scanData.ssl_issuer || "Unknown")}
      ${renderInfoCard("Valid Until", formatDate(scanData.ssl_valid_until))}
      ${renderInfoCard("Risk Status", scanData.status || "Unknown")}
      ${renderInfoCard("Legitimacy", scanData.legitimacy || "Unknown")}
    </div>
  `;
}

function renderInfrastructure() {
  const infra = scanData.infrastructure || {};
  const ports = Array.isArray(infra.open_ports) && infra.open_ports.length
    ? infra.open_ports.join(", ")
    : "Unavailable";

  document.getElementById("infrastructure").innerHTML = `
    <h2>Infrastructure Analysis</h2>
    <div class="card-grid infra-grid">
      ${renderInfoCard("Lookup Available", infra.available ? "Yes" : "No")}
      ${renderInfoCard("Resolved IP", infra.ip || "Unknown")}
      ${renderInfoCard("Hosting Organization", infra.organization || "Unknown")}
      ${renderInfoCard("Observed Services", infra.service_count ?? 0)}
      ${renderInfoCard("Open Ports", ports)}
    </div>
    <div class="content-card">
      <p>
        This section surfaces hosting and exposed-service information from the infrastructure scan. It helps distinguish normal hosting patterns from thin or suspicious setups often used in phishing campaigns.
      </p>
    </div>
  `;
}

function renderContentAnalysis() {
  const analysis = scanData.content_analysis || {};
  const findings = Array.isArray(analysis.findings) ? analysis.findings : [];

  document.getElementById("content").innerHTML = `
    <h2>Sensitive Data Detection</h2>
    <div class="card-grid">
      ${renderInfoCard("Credential Prompt", analysis.credential_prompt_detected ? "Detected" : "Not detected")}
      ${renderInfoCard("Payment Prompt", analysis.payment_prompt_detected ? "Detected" : "Not detected")}
      ${renderInfoCard("Content Signals", (analysis.reasons || []).length)}
    </div>
    ${
      findings.length
        ? `
          <div class="reason-list">
            ${findings.map((item) => `<div class="reason-item">${escapeHtml(item)}</div>`).join("")}
          </div>
        `
        : `
          <div class="empty-state">
            No credential, payment-card, banking, OTP, or identity-collection prompts were detected in the fetched page content.
          </div>
        `
    }
  `;
}

function renderPhishing() {
  const reasons = Array.isArray(scanData.reasons) ? scanData.reasons : [];

  document.getElementById("phishing").innerHTML = reasons.length
    ? `
      <h2>Phishing Indicators</h2>
      <div class="reason-list">
        ${reasons.map((reason) => `<div class="reason-item">${escapeHtml(reason)}</div>`).join("")}
      </div>
    `
    : `
      <h2>Phishing Indicators</h2>
      <div class="empty-state">
        No phishing indicators are available yet. Scan a URL from the extension to populate this section.
      </div>
    `;
}

function renderRisk() {
  const score = Number(scanData.risk_score || 0);
  const safePercent = Math.max(0, 100 - score);

  document.getElementById("risk").innerHTML = `
    <div class="risk-layout">
      <div class="risk-ring" style="--risk:${score};">
        <div>
          <strong>${formatPercent(score)}</strong>
          <span>${escapeHtml(scanData.status || "Unknown")}</span>
        </div>
      </div>
      <div class="risk-breakdown">
        <h2>Risk Score</h2>
        <p>
          PhishShield now presents risk as a percentage, capped at 100%, so the dashboard reflects the final phishing likelihood more clearly.
        </p>
        <div class="score-bars">
          <div>
            <label>Risk Exposure</label>
            <progress max="100" value="${score}"></progress>
            <span>${formatPercent(score)}</span>
          </div>
          <div>
            <label>Confidence Remaining</label>
            <progress max="100" value="${safePercent}"></progress>
            <span>${safePercent}%</span>
          </div>
        </div>
        ${
          Array.isArray(scanData.recommendations) && scanData.recommendations.length
            ? `
            <div class="recommendation-list">
              ${scanData.recommendations
                .map((item) => `<div class="reason-item">${escapeHtml(item)}</div>`)
                .join("")}
            </div>
          `
            : ""
        }
      </div>
    </div>
  `;
}

function renderAbout() {
  document.getElementById("about").innerHTML = `
    <div class="content-card">
      <h2>About PhishShield</h2>
      <p>
        <b>PhishShield</b> is a phishing detection platform designed to help users inspect suspicious links before opening or trusting them.
      </p>
      <p>
        The system combines SSL checks, domain intelligence, hosting signals, reputation data, URL heuristics, and phishing indicators into one unified risk report.
      </p>
      <p>
        Use the browser extension for quick right-click scans, then open this dashboard for a fuller breakdown of the result.
      </p>
    </div>
  `;
}

function renderInfoCard(label, value) {
  return `
    <article class="info-card">
      <span>${escapeHtml(label)}</span>
      <strong>${escapeHtml(String(value))}</strong>
    </article>
  `;
}

function formatPercent(value) {
  const number = Number(value);

  if (Number.isNaN(number)) {
    return "0%";
  }

  return `${Math.max(0, Math.min(100, Math.round(number)))}%`;
}

function formatAge(value) {
  if (value === "Unknown" || value === undefined || value === null) {
    return "Unknown";
  }

  return `${value} days`;
}

function formatDate(value) {
  if (!value || value === "Unknown") {
    return "Unknown";
  }

  const date = new Date(value);

  if (Number.isNaN(date.getTime())) {
    return String(value);
  }

  return date.toLocaleString();
}

function escapeHtml(value) {
  return String(value)
    .replaceAll("&", "&amp;")
    .replaceAll("<", "&lt;")
    .replaceAll(">", "&gt;")
    .replaceAll('"', "&quot;")
    .replaceAll("'", "&#39;");
}

function initTabs() {
  const tabs = document.querySelectorAll(".tab");
  const pages = document.querySelectorAll(".page");

  tabs.forEach((tab) => {
    tab.onclick = () => {
      tabs.forEach((item) => item.classList.remove("active"));
      pages.forEach((page) => page.classList.remove("active"));

      tab.classList.add("active");
      document.getElementById(tab.dataset.tab).classList.add("active");
    };
  });
}
