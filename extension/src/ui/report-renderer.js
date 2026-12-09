import { getGradeStyle } from "../shared/badge.js";

/**
 * Safe HTML escaping for untrusted URL / certificate strings.
 */
function escapeHtml(value) {
  return String(value ?? "")
    .replace(/&/g, "&amp;")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;")
    .replace(/"/g, "&quot;")
    .replace(/'/g, "&#39;");
}

/**
 * Render safe external `https://` reference pill links.
 */
function renderRefLink(link) {
  if (!link || typeof link.url !== "string" || !link.url.startsWith("https://")) {
    return "";
  }
  return `<a class="ref-link" href="${escapeHtml(link.url)}" target="_blank" rel="noopener noreferrer">${escapeHtml(link.label)} ↗</a>`;
}

function renderRefLinksBar(links) {
  if (!Array.isArray(links) || links.length === 0) return "";
  const pills = links.map(renderRefLink).filter(Boolean).join("");
  return pills ? `<div class="ref-links">${pills}</div>` : "";
}

function formatUnixDate(sec) {
  if (!sec) return "—";
  try {
    return new Date(sec * 1000).toISOString().slice(0, 10);
  } catch {
    return "—";
  }
}

function pointsClass(points, maxPoints) {
  if (points >= maxPoints) return "full";
  if (points > 0) return "partial";
  return "zero";
}

function formatSourceLabel(source) {
  switch (source) {
    case "cdp-security":
      return "CDP Live TLS";
    case "cdp-deep-scan":
      return "CDP All-Origins";
    case "cdp-network":
      return "CDP Network";
    case "devtools-har":
      return "DevTools HAR";
    default:
      return "URL Check";
  }
}

/**
 * Render a complete Quantum Readiness report into `container`.
 */
export function renderQuantumReport(container, report, options = {}) {
  if (!report) {
    container.innerHTML = `
      <div class="notice-banner">
        No connection telemetry captured yet for this tab.
      </div>
    `;
    return;
  }

  const style = getGradeStyle(report.grade);
  const heroVars = `--grade-accent:${style.accent}; --grade-ring-border:${style.ringBorder}; --grade-ring-bg:${style.ringBg};`;
  const noteHtml = options.note
    ? `<div class="notice-banner">${escapeHtml(options.note)}</div>`
    : "";

  // Non-HTTP(S) internal browser pages or browser-protected extensions gallery pages
  if (report.notApplicable) {
    const naDesc = report.notApplicableReason
      ? escapeHtml(report.notApplicableReason)
      : `Switch to an <code>https://</code> tab to rate its post-quantum TLS readiness.`;
    container.innerHTML = `
      ${noteHtml}
      <section class="hero-card" style="${heroVars}">
        <div class="grade-ring">
          <div class="grade-letter">N/A</div>
        </div>
        <div class="hero-meta">
          <div class="verdict-row">
            <span class="verdict-title">${escapeHtml(report.verdict)}</span>
          </div>
          <div class="origin-line" title="${escapeHtml(report.url)}">${escapeHtml(report.origin || report.url || "Browser Page")}</div>
          <div class="card-desc">
            ${naDesc}
          </div>
        </div>
      </section>
    `;
    return;
  }

  const { keyExchange: kex, protocol: proto, cipher, certificate: cert } = report.components;
  const scoreDisplay =
    report.extraCreditPoints > 0
      ? `${report.totalScore}/100`
      : `${report.baseScore}/100`;

  const bonusPillHtml =
    report.extraCreditPoints > 0
      ? `<a href="#section-extra-credit" data-scroll-target="section-extra-credit" class="bonus-pill" title="Jump to Extra Credit breakdown">+${report.extraCreditPoints} Extra Credit ↓</a>`
      : "";

  const hndlChip = kex.quantumReady
    ? `<a href="#section-kex" data-scroll-target="section-kex" class="tag-chip pq-yes" title="Jump to Key Exchange section">HNDL Protected</a>`
    : report.scheme === "http"
      ? `<a href="#section-protocol" data-scroll-target="section-protocol" class="tag-chip pq-bad" title="Jump to Transport Protocol section">Cleartext HTTP ↓</a>`
      : `<a href="#section-kex" data-scroll-target="section-kex" class="tag-chip pq-no" title="Jump to Key Exchange section">HNDL Exposed ↓</a>`;

  const p256CaChip =
    cert && cert.hasP256CaInChain && !cert.isBrokenSecurity
      ? `<a href="#section-cert" data-scroll-target="section-cert" data-expand-details="true" data-highlight-kind="danger" class="tag-chip pq-bad" title="Jump to Server Certificate &amp; CA Chain details">P-256 CA: Chrome Distrust Mar 2027 ↓</a>`
      : "";

  const rsa2048CaChip =
    cert && !cert.hasP256CaInChain && cert.hasRsa2048CaInChain && !cert.isBrokenSecurity
      ? `<a href="#section-cert" data-scroll-target="section-cert" data-expand-details="true" class="tag-chip pq-no" title="Jump to Server Certificate &amp; CA Chain details">RSA-2048 CA Chain ↓</a>`
      : "";

  const certAdvisoryChip =
    cert && cert.hasTransitionalKeySize && !cert.hasP256CaInChain && !cert.isBrokenSecurity
      ? `<a href="#section-cert" data-scroll-target="section-cert" class="tag-chip pq-no" title="Jump to Server Certificate section">Transitional Leaf Key ↓</a>`
      : "";

  // Certificate expandable details
  let certDetailsHtml = "";
  if (cert && (cert.subjectName || cert.issuer || (cert.chain && cert.chain.length > 0))) {
    const chainRows = Array.isArray(cert.chain)
      ? cert.chain
          .map(
            (c) => `
          <div class="chain-item">
            <strong>${escapeHtml(c.position)}${c.subjectLabel ? ` (${escapeHtml(c.subjectLabel)})` : ""}</strong>
            <span>${escapeHtml(c.parsed ? c.keySummary : "Unparsed")}${c.parsed && c.signatureAlgorithm ? ` • ${escapeHtml(c.signatureAlgorithm)}` : ""}</span>
          </div>`
          )
          .join("")
      : "";

    const inferredCaRow =
      !chainRows && cert.inferredIssuerCa
        ? `<dt>Issuing CA Key</dt><dd>${escapeHtml(cert.inferredIssuerCa.issuerName)} • ${escapeHtml(cert.inferredIssuerCa.keySummary)}</dd>`
        : "";

    const sanSummary =
      Array.isArray(cert.sanList) && cert.sanList.length > 0
        ? cert.sanList.length <= 4
          ? cert.sanList.join(", ")
          : `${cert.sanList.slice(0, 3).join(", ")} (+${cert.sanList.length - 3} more)`
        : null;

    certDetailsHtml = `
      <details class="cert-details">
        <summary>Certificate &amp; Chain Details${cert.chainLength ? ` (${cert.chainLength})` : ""}</summary>
        <dl class="cert-kv-list">
          <dt>Subject</dt>
          <dd>${escapeHtml(cert.subjectName || "—")}</dd>
          ${sanSummary ? `<dt>SANs</dt><dd>${escapeHtml(sanSummary)}</dd>` : ""}
          <dt>Issuer</dt>
          <dd>${escapeHtml(cert.issuer || "—")}</dd>
          ${inferredCaRow}
          <dt>Leaf Key</dt>
          <dd>${escapeHtml(cert.keySummary || "—")}</dd>
          ${cert.signatureAlgorithm ? `<dt>Signature</dt><dd>${escapeHtml(cert.signatureAlgorithm)}</dd>` : ""}
          ${cert.keySource ? `<dt>Key Source</dt><dd>${escapeHtml(cert.keySource)}</dd>` : ""}
          <dt>Validity</dt>
          <dd>${formatUnixDate(cert.validFrom)} → ${formatUnixDate(cert.validTo)}</dd>
        </dl>
        ${chainRows ? `<div class="chain-list">${chainRows}</div>` : ""}
      </details>
    `;
  }

  // Extra Credit section
  const ecItemsHtml = (report.extraCredit || [])
    .map(
      (item) => `
      <div class="ec-item ${item.awarded ? "awarded" : ""}">
        <div>
          <div class="ec-title">${item.awarded ? "✓ " : ""}${escapeHtml(item.title)}</div>
          <div class="ec-detail">${escapeHtml(item.detail)}</div>
          ${item.link ? `<div class="ref-links">${renderRefLink(item.link)}</div>` : ""}
        </div>
        <span class="ec-badge">${item.awarded ? `+${item.points} pts` : `+${item.points} bonus`}</span>
      </div>
    `
    )
    .join("");

  // Website Subresource Origins section
  let originsHtml = "";
  if (report.websiteOrigins && report.websiteOrigins.totalOrigins > 0) {
    const wo = report.websiteOrigins;
    const rowsHtml = wo.origins
      .map((o) => {
        const oStyle = getGradeStyle(o.grade);
        const oKex = o.components && o.components.keyExchange ? o.components.keyExchange.displayName : "—";
        const oProto = o.components && o.components.protocol ? o.components.protocol.displayName : "—";
        const oCipher = o.components && o.components.cipher ? o.components.cipher.displayName : "—";
        const isMain = o.origin === report.origin;
        return `
          <tr>
            <td title="${escapeHtml(o.origin)}">
              ${escapeHtml(o.hostname || o.origin)}${isMain ? ' <span class="tag-chip">main</span>' : ""}
            </td>
            <td>${o.requestCount || 1}</td>
            <td>${escapeHtml(oProto)}</td>
            <td>${escapeHtml(oKex)}</td>
            <td>${escapeHtml(oCipher)}</td>
            <td>
              <span class="grade-mini" style="background:${oStyle.pillBg}; color:${oStyle.pillFg}; border-color:${oStyle.pillBorder};">${escapeHtml(o.grade)}</span>
            </td>
          </tr>
        `;
      })
      .join("");

    originsHtml = `
      <section class="card">
        <div class="card-header">
          <span class="card-label">Website Origins (${wo.quantumReadyOrigins}/${wo.totalOrigins} Quantum-Ready)</span>
          <span class="card-points ${wo.allOriginsQuantumReady ? "full" : "partial"}">${wo.readinessPercent}% PQC</span>
        </div>
        <div class="origins-progress-track">
          <div class="origins-progress-fill" style="width: ${wo.readinessPercent}%;"></div>
        </div>
        <div class="origins-table-wrap">
          <table class="origins-table">
            <thead>
              <tr>
                <th>Origin</th>
                <th>Reqs</th>
                <th>Protocol</th>
                <th>Key Exchange</th>
                <th>Cipher</th>
                <th>Grade</th>
              </tr>
            </thead>
            <tbody>
              ${rowsHtml}
            </tbody>
          </table>
        </div>
      </section>
    `;
  } else if (!options.isDevToolsPanel) {
    originsHtml = `
      <section class="card">
        <div class="card-header">
          <span class="card-label">Subresource Origins</span>
          <button type="button" class="btn" id="inline-deep-scan-btn">Scan All Origins ↻</button>
        </div>
        <div class="card-desc">
          Audit every CDN, API, and third-party domain loaded by this page.
        </div>
      </section>
    `;
  }

  // Actionable Next Steps
  const actionsHtml = (report.recommendations || [])
    .map((rec) => {
      if (typeof rec === "string") {
        return `<div class="action-row"><span>${escapeHtml(rec)}</span></div>`;
      }
      return `
        <div class="action-row">
          <span><strong>${escapeHtml(rec.title)}:</strong> ${escapeHtml(rec.text)}</span>
          ${rec.link ? renderRefLink(rec.link) : ""}
        </div>
      `;
    })
    .join("");

  container.innerHTML = `
    ${noteHtml}
    <section class="hero-card" style="${heroVars}">
      <div class="grade-ring">
        <div class="grade-letter">${escapeHtml(report.grade)}</div>
        <div class="grade-score">${escapeHtml(scoreDisplay)}</div>
      </div>
      <div class="hero-meta">
        <div class="verdict-row">
          <span class="verdict-title">${escapeHtml(report.verdict)}</span>
          ${bonusPillHtml}
        </div>
        <div class="origin-line" title="${escapeHtml(report.url)}">${escapeHtml(report.origin)}</div>
        <div class="score-breakdown-bar">
          ${hndlChip}
          ${p256CaChip}
          ${rsa2048CaChip}
          ${certAdvisoryChip}
          <span class="tag-chip">Base ${report.baseScore}/100</span>
          <span class="tag-chip">${escapeHtml(formatSourceLabel(report.source))}</span>
        </div>
      </div>
    </section>

    <div class="pillars-grid">
      <section class="card" id="section-kex">
        <div class="card-header">
          <span class="card-label">1. Key Exchange (KEM)</span>
          <span class="card-points ${pointsClass(kex.points, kex.maxPoints)}">${kex.points}/${kex.maxPoints} pts</span>
        </div>
        <div class="card-value">${escapeHtml(kex.displayName)}</div>
        <div class="card-subvalue">${escapeHtml(kex.keySizeSummary)}</div>
        <div class="card-desc">${escapeHtml(kex.explanation)}</div>
        ${renderRefLinksBar(kex.links)}
      </section>

      <section class="card" id="section-protocol">
        <div class="card-header">
          <span class="card-label">2. Transport Protocol</span>
          <span class="card-points ${pointsClass(proto.points, proto.maxPoints)}">${proto.points}/${proto.maxPoints} pts</span>
        </div>
        <div class="card-value">${escapeHtml(proto.displayName)}</div>
        <div class="card-desc">${escapeHtml(proto.explanation)}</div>
        ${renderRefLinksBar(proto.links)}
      </section>

      <section class="card" id="section-cipher">
        <div class="card-header">
          <span class="card-label">3. Symmetric Cipher</span>
          <span class="card-points ${pointsClass(cipher.points, cipher.maxPoints)}">${cipher.points}/${cipher.maxPoints} pts</span>
        </div>
        <div class="card-value">${escapeHtml(cipher.displayName)}</div>
        <div class="card-subvalue">${cipher.keyBits ? `${cipher.keyBits}-bit key (~${cipher.quantumGroverBits}-bit Grover strength)` : "No symmetric cipher"}</div>
        <div class="card-desc">${escapeHtml(cipher.explanation)}</div>
        ${renderRefLinksBar(cipher.links)}
      </section>

      <section class="card" id="section-cert">
        <div class="card-header">
          <span class="card-label">4. Server Certificate</span>
          <span class="card-points ${pointsClass(cert.points, cert.maxPoints)}">${cert.points}/${cert.maxPoints} pts</span>
        </div>
        <div class="card-value">${escapeHtml(cert.statusLabel)}</div>
        <div class="card-desc">${escapeHtml(cert.explanation)}</div>
        ${renderRefLinksBar(cert.links)}
        ${certDetailsHtml}
      </section>
    </div>

    <section class="card extra-credit-card" id="section-extra-credit">
      <div class="card-header">
        <span class="card-label">Extra Credit (Unlocks A+)</span>
        <span class="card-points ${report.extraCreditPoints > 0 ? "full" : ""}">+${report.extraCreditPoints} / +${report.maxExtraCredit} pts</span>
      </div>
      <div class="card-desc">
        Grades this negotiated client-server connection (<code>X25519MLKEM768</code> + TLS 1.3 = Grade A; extra margins unlock A+):
      </div>
      <div class="ec-list">
        ${ecItemsHtml}
      </div>
    </section>

    <section class="card">
      <div class="card-header">
        <span class="card-label">Actionable Next Steps &amp; Standards</span>
      </div>
      <div class="action-list">
        ${actionsHtml}
      </div>
    </section>

    ${originsHtml}
  `;

  const inlineDeepBtn = container.querySelector("#inline-deep-scan-btn");
  if (inlineDeepBtn && typeof options.onDeepScan === "function") {
    inlineDeepBtn.addEventListener("click", options.onDeepScan);
  }

  if (typeof container.querySelectorAll === "function") {
    for (const pill of container.querySelectorAll("[data-scroll-target]")) {
      pill.addEventListener("click", (ev) => {
        ev.preventDefault();
        const targetId = pill.getAttribute("data-scroll-target");
        const targetCard = targetId ? container.querySelector(`#${targetId}`) : null;
        if (!targetCard) return;

        if (pill.getAttribute("data-expand-details") === "true") {
          const detailsEl = targetCard.querySelector("details");
          if (detailsEl) detailsEl.open = true;
        }

        targetCard.scrollIntoView({ behavior: "smooth", block: "start" });

        const hlClass =
          pill.getAttribute("data-highlight-kind") === "danger"
            ? "flash-highlight-danger"
            : "flash-highlight";
        targetCard.classList.remove("flash-highlight", "flash-highlight-danger");
        void targetCard.offsetWidth;
        targetCard.classList.add(hlClass);
        setTimeout(() => {
          targetCard.classList.remove(hlClass);
        }, 1400);
      });
    }
  }
}
