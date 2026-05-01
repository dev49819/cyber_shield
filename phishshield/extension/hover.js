(function () {
  const tooltip = document.createElement("div");
  tooltip.id = "phishshield-hover-tooltip";
  tooltip.setAttribute("aria-hidden", "true");

  const style = document.createElement("style");
  style.textContent = `
    #phishshield-hover-tooltip {
      position: fixed;
      top: 0;
      left: 0;
      transform: translate(-9999px, -9999px);
      z-index: 2147483647;
      pointer-events: none;
      font-family: "Segoe UI", system-ui, sans-serif;
    }

    #phishshield-hover-tooltip .psh-card {
      min-width: 220px;
      max-width: 320px;
      padding: 12px 14px;
      border-radius: 16px;
      border: 1px solid rgba(148, 163, 184, 0.24);
      background:
        radial-gradient(circle at top right, rgba(56, 189, 248, 0.22), transparent 36%),
        linear-gradient(160deg, rgba(15, 23, 42, 0.98), rgba(30, 41, 59, 0.95));
      box-shadow: 0 18px 35px rgba(2, 6, 23, 0.35);
      color: #e2e8f0;
      backdrop-filter: blur(14px);
    }

    #phishshield-hover-tooltip .psh-status {
      font-size: 13px;
      font-weight: 700;
      color: #f8fafc;
    }

    #phishshield-hover-tooltip .psh-summary {
      margin-top: 6px;
      font-size: 12px;
      line-height: 1.45;
      color: #cbd5e1;
    }

    #phishshield-hover-tooltip .psh-pill {
      display: inline-flex;
      margin-top: 8px;
      padding: 4px 8px;
      border-radius: 999px;
      font-size: 11px;
      font-weight: 700;
      letter-spacing: 0.08em;
      text-transform: uppercase;
      background: rgba(15, 23, 42, 0.45);
    }

    #phishshield-hover-tooltip .psh-footer {
      display: flex;
      gap: 8px;
      flex-wrap: wrap;
      margin-top: 8px;
    }

    #phishshield-hover-tooltip .psh-chip {
      display: inline-flex;
      align-items: center;
      padding: 3px 7px;
      border-radius: 999px;
      font-size: 10px;
      font-weight: 700;
      letter-spacing: 0.06em;
      text-transform: uppercase;
      color: #bfdbfe;
      border: 1px solid rgba(125, 211, 252, 0.22);
      background: rgba(15, 23, 42, 0.45);
    }

    #phishshield-hover-tooltip[data-tone="safe"] .psh-pill {
      color: #6ee7b7;
      border: 1px solid rgba(16, 185, 129, 0.28);
    }

    #phishshield-hover-tooltip[data-tone="warn"] .psh-pill {
      color: #fcd34d;
      border: 1px solid rgba(245, 158, 11, 0.3);
    }

    #phishshield-hover-tooltip[data-tone="danger"] .psh-pill {
      color: #fda4af;
      border: 1px solid rgba(248, 113, 113, 0.3);
    }
  `;

  document.documentElement.appendChild(style);
  document.documentElement.appendChild(tooltip);

  let currentLink = null;
  let previousLink = null;
  let hoverTimer = null;
  let cursorX = 0;
  let cursorY = 0;
  let requestToken = 0;

  document.addEventListener(
    "mousemove",
    (event) => {
      cursorX = event.clientX;
      cursorY = event.clientY;
      positionTooltip();
    },
    true,
  );

  document.addEventListener(
    "mouseover",
    (event) => {
      queueInspection(getClosestLink(event.target));
    },
    true,
  );

  document.addEventListener(
    "focusin",
    (event) => {
      queueInspection(getClosestLink(event.target));
    },
    true,
  );

  document.addEventListener(
    "mouseout",
    (event) => {
      if (!currentLink) {
        return;
      }

      const related = getClosestLink(event.relatedTarget);
      if (related === currentLink) {
        return;
      }

      clearTimeout(hoverTimer);
      clearHighlight(previousLink || currentLink);
      currentLink = null;
      hideTooltip();
    },
    true,
  );

  document.addEventListener(
    "scroll",
    () => {
      if (currentLink) {
        positionTooltip();
      }
    },
    true,
  );

  function queueInspection(link) {
    if (link === currentLink) {
      return;
    }

    clearTimeout(hoverTimer);
    clearHighlight(previousLink);
    previousLink = currentLink;
    currentLink = link;

    if (!currentLink) {
      hideTooltip();
      return;
    }

    hoverTimer = window.setTimeout(() => inspectLink(currentLink), 150);
  }

  function inspectLink(link) {
    const href = link?.href;

    if (!href) {
      hideTooltip();
      return;
    }

    const token = ++requestToken;
    chrome.runtime.sendMessage({ type: "hoverScan", url: href }, (response) => {
      if (chrome.runtime.lastError || token !== requestToken || link !== currentLink) {
        return;
      }

      if (!response?.ok || !response.data) {
        highlightLink(link, "danger");
        showTooltip({
          status: "Unable to scan right now",
          summary: "PhishShield backend unavailable",
          tone: "danger",
          chips: ["Retry"],
        });
        return;
      }

      const result = response.data;
      const tone =
        result.status === "Safe"
          ? "safe"
          : result.status === "Suspicious"
            ? "warn"
            : "danger";

      highlightLink(link, tone);
      showTooltip({
        status: `${result.legitimacy || result.status} - ${Math.round(result.risk_score || 0)}% risk`,
        summary: `${result.domain || href} - ${result.summary || href}`,
        tone,
        chips: [
          result.protocol || "Unknown",
          result.ssl_valid || "Unknown SSL",
          `${result.indicator_count || 0} signals`,
        ],
      });
    });
  }

  function getClosestLink(target) {
    if (!target) {
      return null;
    }

    if (target instanceof Element) {
      return target.closest("a[href]");
    }

    if (target.nodeType === Node.TEXT_NODE) {
      return target.parentElement?.closest("a[href]") || null;
    }

    return null;
  }

  function showTooltip({ status, summary, tone, chips = [] }) {
    tooltip.setAttribute("aria-hidden", "false");
    tooltip.dataset.tone = tone;
    tooltip.innerHTML = `
      <div class="psh-card">
        <div class="psh-status">${escapeHtml(status)}</div>
        <div class="psh-summary">${escapeHtml(summary)}</div>
        <div class="psh-pill">${
          tone === "safe" ? "Likely Legit" : tone === "warn" ? "Use Caution" : "High Risk"
        }</div>
        <div class="psh-footer">
          ${chips.map((chip) => `<span class="psh-chip">${escapeHtml(chip)}</span>`).join("")}
        </div>
      </div>
    `;
    positionTooltip();
  }

  function hideTooltip() {
    tooltip.setAttribute("aria-hidden", "true");
    tooltip.style.transform = "translate(-9999px, -9999px)";
  }

  function positionTooltip() {
    const x = Math.min(window.innerWidth - 340, cursorX + 18);
    const y = Math.max(12, cursorY - 92);
    tooltip.style.transform = `translate(${Math.max(12, x)}px, ${y}px)`;
  }

  function highlightLink(link, tone) {
    if (!(link instanceof Element)) {
      return;
    }

    clearHighlight(previousLink);
    link.style.outline =
      tone === "safe"
        ? "2px solid rgba(16, 185, 129, 0.85)"
        : tone === "warn"
          ? "2px solid rgba(245, 158, 11, 0.9)"
          : "2px solid rgba(248, 113, 113, 0.9)";
    link.style.outlineOffset = "2px";
    previousLink = link;
  }

  function clearHighlight(link) {
    if (!(link instanceof Element)) {
      return;
    }

    link.style.removeProperty("outline");
    link.style.removeProperty("outline-offset");
  }

  function escapeHtml(value) {
    return String(value)
      .replaceAll("&", "&amp;")
      .replaceAll("<", "&lt;")
      .replaceAll(">", "&gt;")
      .replaceAll('"', "&quot;")
      .replaceAll("'", "&#39;");
  }
})();
