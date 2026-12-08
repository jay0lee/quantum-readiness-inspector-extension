import { renderQuantumReport } from "../ui/report-renderer.js";

const reportRoot = document.getElementById("report-root");
const rescanBtn = document.getElementById("rescan-btn");
const deepScanBtn = document.getElementById("deep-scan-btn");
const copyJsonBtn = document.getElementById("copy-json-btn");
const autoBadgeToggle = document.getElementById("auto-badge-toggle");

let activeTabId = null;
let currentReport = null;

function setLoading(message) {
  rescanBtn.disabled = true;
  deepScanBtn.disabled = true;
  reportRoot.innerHTML = `
    <div class="loading-box">
      <div class="spinner"></div>
      <div>${message}</div>
    </div>
  `;
}

function setError(message) {
  rescanBtn.disabled = false;
  deepScanBtn.disabled = false;
  reportRoot.innerHTML = `
    <div class="notice-banner error">
      <strong>Inspection Notice:</strong> ${message
        .replace(/&/g, "&amp;")
        .replace(/</g, "&lt;")
        .replace(/>/g, "&gt;")}
    </div>
  `;
}

function updateReportView(report, note = "") {
  currentReport = report;
  const isNa = Boolean(report && report.notApplicable);
  rescanBtn.disabled = isNa;
  deepScanBtn.disabled = isNa;
  copyJsonBtn.disabled = !report;
  renderQuantumReport(reportRoot, report, {
    note,
    isDevToolsPanel: false,
    onDeepScan: runDeepOriginsScan
  });
}

async function runInstantScan() {
  if (!activeTabId) return;
  setLoading("Inspecting TLS handshake &amp; X.509 certificate…");
  try {
    const res = await chrome.runtime.sendMessage({
      type: "INSPECT_TAB_INSTANT",
      tabId: activeTabId
    });
    if (res && res.ok && res.report) {
      updateReportView(res.report, res.note || "");
    } else {
      setError((res && res.error) || "Unable to inspect this tab.");
    }
  } catch (err) {
    setError(err instanceof Error ? err.message : String(err));
  }
}

async function runDeepOriginsScan() {
  if (!activeTabId) return;
  setLoading("Reloading tab (bypassing cache) &amp; grading every website origin…");
  try {
    const res = await chrome.runtime.sendMessage({
      type: "INSPECT_TAB_DEEP_ORIGINS",
      tabId: activeTabId
    });
    if (res && res.ok && res.report) {
      updateReportView(res.report);
    } else {
      setError((res && res.error) || "Deep scan could not complete.");
    }
  } catch (err) {
    setError(err instanceof Error ? err.message : String(err));
  }
}

rescanBtn.addEventListener("click", runInstantScan);
deepScanBtn.addEventListener("click", runDeepOriginsScan);

copyJsonBtn.addEventListener("click", async () => {
  if (!currentReport) return;
  const cleanCopy = { ...currentReport };
  delete cleanCopy.rawCertificateChain;
  await navigator.clipboard.writeText(JSON.stringify(cleanCopy, null, 2));
  const origText = copyJsonBtn.textContent;
  copyJsonBtn.textContent = "Copied!";
  setTimeout(() => {
    copyJsonBtn.textContent = origText;
  }, 1400);
});

autoBadgeToggle.addEventListener("change", async () => {
  await chrome.runtime.sendMessage({
    type: "SET_SETTINGS",
    settings: { autoBadge: autoBadgeToggle.checked },
    activeTabId
  });
});

chrome.runtime.onMessage.addListener((msg) => {
  if (msg && msg.type === "TAB_REPORT_UPDATED" && msg.tabId === activeTabId && msg.report) {
    updateReportView(msg.report);
  }
});

(async function init() {
  const [tab] = await chrome.tabs.query({ active: true, currentWindow: true });
  if (!tab || !tab.id) {
    setError("No active browser tab detected.");
    return;
  }
  activeTabId = tab.id;

  const settingsRes = await chrome.runtime.sendMessage({ type: "GET_SETTINGS" }).catch(() => null);
  if (settingsRes && settingsRes.ok && settingsRes.settings) {
    autoBadgeToggle.checked = Boolean(settingsRes.settings.autoBadge);
  }

  await runInstantScan();
})();
