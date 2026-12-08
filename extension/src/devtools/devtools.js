/**
 * Chrome DevTools Bridge (`devtools_page`).
 *
 * 1. Registers the "Quantum" panel inside Chrome DevTools (alongside Network / Security).
 * 2. Passively streams `_securityDetails` from `chrome.devtools.network` HAR entries
 *    to the background service worker so both the DevTools panel and toolbar popup
 *    work seamlessly even while Chrome DevTools holds the tab's debugger lock.
 */

const tabId = chrome.devtools.inspectedWindow.tabId;
let collectedEntries = [];
let debounceTimer = null;

// Register the "Quantum" panel in Chrome DevTools
chrome.devtools.panels.create(
  "Quantum",
  "icons/icon32.png",
  "src/devtools/panel.html",
  () => {}
);

function mapHarEntry(entry) {
  if (!entry || !entry.request || !entry.request.url) return null;
  const sec =
    entry._securityDetails ||
    (entry.response && entry.response._securityDetails) ||
    null;

  return {
    url: entry.request.url,
    resourceType: entry._resourceType || null,
    securityDetails: sec
  };
}

function getInspectedUrl() {
  return new Promise((resolve) => {
    chrome.devtools.inspectedWindow.eval("window.location.href", (result, exceptionInfo) => {
      if (exceptionInfo || typeof result !== "string") {
        resolve("");
      } else {
        resolve(result);
      }
    });
  });
}

async function syncFromHar() {
  return new Promise((resolve) => {
    chrome.devtools.network.getHAR(async (harLog) => {
      const harEntries = harLog && Array.isArray(harLog.entries) ? harLog.entries : [];
      const mapped = harEntries.map(mapHarEntry).filter(Boolean);
      if (mapped.length > 0) {
        collectedEntries = mapped;
      }
      const tabUrl = await getInspectedUrl();
      try {
        const res = await chrome.runtime.sendMessage({
          type: "DEVTOOLS_HAR_UPDATE",
          tabId,
          tabUrl,
          entries: collectedEntries
        });
        resolve(res);
      } catch {
        resolve(null);
      }
    });
  });
}

function schedulePush() {
  if (debounceTimer) clearTimeout(debounceTimer);
  debounceTimer = setTimeout(async () => {
    const tabUrl = await getInspectedUrl();
    chrome.runtime
      .sendMessage({
        type: "DEVTOOLS_HAR_UPDATE",
        tabId,
        tabUrl,
        entries: collectedEntries
      })
      .catch(() => {});
  }, 250);
}

// Initial HAR sync when DevTools opens
syncFromHar();

// Stream new network requests live
chrome.devtools.network.onRequestFinished.addListener((entry) => {
  const mapped = mapHarEntry(entry);
  if (mapped) {
    collectedEntries.push(mapped);
    schedulePush();
  }
});

// Reset buffer on main-frame navigation
chrome.devtools.network.onNavigated.addListener(() => {
  collectedEntries = [];
  setTimeout(() => {
    syncFromHar();
  }, 350);
});

// Respond to on-demand HAR sync requests from background / panel
chrome.runtime.onMessage.addListener((message, _sender, sendResponse) => {
  if (!message || message.tabId !== tabId) {
    return false;
  }
  if (message.type === "REQUEST_DEVTOOLS_HAR_SYNC") {
    syncFromHar().then((res) => {
      sendResponse({ ok: true, report: res ? res.report : null });
    });
    return true;
  }
  return false;
});
