import { renderQuantumReport } from "../ui/report-renderer.js";

const tabId = chrome.devtools.inspectedWindow.tabId;
const reportRoot = document.getElementById("panel-report-root");
const syncHarBtn = document.getElementById("sync-har-btn");
const reloadCaptureBtn = document.getElementById("reload-capture-btn");
const copyJsonBtn = document.getElementById("copy-json-btn");

let currentReport = null;

function renderPanelState(report) {
  currentReport = report;
  copyJsonBtn.disabled = !report;

  if (!report) {
    reportRoot.innerHTML = `
      <div class="card">
        <div class="card-header">
          <span class="card-label">Awaiting Network Handshake Capture</span>
        </div>
        <div class="card-desc" style="margin-bottom: 10px;">
          DevTools was opened after this page finished loading, so no TLS handshake entries are in the DevTools Network buffer yet. Click <strong>Reload &amp; Audit All Origins</strong> to capture the primary connection and every subresource origin.
        </div>
        <button type="button" id="empty-reload-btn" class="btn btn-primary">
          Reload &amp; Audit All Origins ↻
        </button>
      </div>
    `;
    const btn = reportRoot.querySelector("#empty-reload-btn");
    if (btn) {
      btn.addEventListener("click", triggerReloadAudit);
    }
    return;
  }

  renderQuantumReport(reportRoot, report, {
    isDevToolsPanel: true
  });
}

function triggerReloadAudit() {
  reportRoot.innerHTML = `
    <div class="loading-box">
      <div class="spinner"></div>
      <div>Reloading page (bypassing cache) and streaming TLS handshakes across all origins…</div>
    </div>
  `;
  chrome.devtools.inspectedWindow.reload({ ignoreCache: true });
}

async function syncHarNow() {
  try {
    const syncRes = await chrome.runtime.sendMessage({
      type: "REQUEST_DEVTOOLS_HAR_SYNC",
      tabId
    });
    if (syncRes && syncRes.report) {
      renderPanelState(syncRes.report);
      return;
    }
  } catch {
    // Fallback to cached report
  }

  const cachedRes = await chrome.runtime
    .sendMessage({ type: "GET_CACHED_REPORT", tabId })
    .catch(() => null);
  renderPanelState(cachedRes && cachedRes.report ? cachedRes.report : null);
}

syncHarBtn.addEventListener("click", syncHarNow);
reloadCaptureBtn.addEventListener("click", triggerReloadAudit);

copyJsonBtn.addEventListener("click", async () => {
  if (!currentReport) return;
  const cleanCopy = { ...currentReport };
  delete cleanCopy.rawCertificateChain;
  await navigator.clipboard.writeText(JSON.stringify(cleanCopy, null, 2));
  const orig = copyJsonBtn.textContent;
  copyJsonBtn.textContent = "Copied!";
  setTimeout(() => {
    copyJsonBtn.textContent = orig;
  }, 1400);
});

chrome.runtime.onMessage.addListener((msg) => {
  if (msg && msg.type === "TAB_REPORT_UPDATED" && msg.tabId === tabId && msg.report) {
    renderPanelState(msg.report);
  }
});

// Initial load
syncHarNow();
