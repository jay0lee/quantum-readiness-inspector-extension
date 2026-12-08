import { evaluateConnection, summarizeWebsiteOrigins, parseUrlSafe, isBrowserProtectedUrl } from "../shared/grader.js";
import { getGradeStyle } from "../shared/badge.js";

const CDP_VERSION = "1.3";
const DEFAULT_SETTINGS = {
  autoBadge: false
};

const SERVICE_WORKER_MESSAGES = new Set([
  "INSPECT_TAB_INSTANT",
  "INSPECT_TAB_DEEP_ORIGINS",
  "GET_CACHED_REPORT",
  "DEVTOOLS_HAR_UPDATE",
  "GET_SETTINGS",
  "SET_SETTINGS"
]);

// Track in-flight debugger scans per tabId to prevent overlapping attach calls
const inFlightScans = new Map();

/**
 * Promisified wrappers around chrome.debugger callbacks.
 */
function attachDebugger(tabId) {
  return new Promise((resolve, reject) => {
    chrome.debugger.attach({ tabId }, CDP_VERSION, () => {
      if (chrome.runtime.lastError) {
        reject(new Error(chrome.runtime.lastError.message));
      } else {
        resolve();
      }
    });
  });
}

function detachDebugger(tabId) {
  return new Promise((resolve) => {
    chrome.debugger.detach({ tabId }, () => {
      void chrome.runtime.lastError;
      resolve();
    });
  });
}

function sendCdpCommand(tabId, method, params = {}) {
  return new Promise((resolve, reject) => {
    chrome.debugger.sendCommand({ tabId }, method, params, (result) => {
      if (chrome.runtime.lastError) {
        reject(new Error(chrome.runtime.lastError.message));
      } else {
        resolve(result);
      }
    });
  });
}

/**
 * Storage helpers for per-tab reports and user settings.
 */
async function getSettings() {
  const data = await chrome.storage.local.get("settings");
  return { ...DEFAULT_SETTINGS, ...(data.settings || {}) };
}

async function saveSettings(partial) {
  const next = { ...(await getSettings()), ...partial };
  await chrome.storage.local.set({ settings: next });
  return next;
}

async function getCachedTabReport(tabId) {
  const key = `tab_report_${tabId}`;
  const data = await chrome.storage.session.get(key);
  return data[key] || null;
}

async function saveTabReport(tabId, report) {
  const key = `tab_report_${tabId}`;
  await chrome.storage.session.set({ [key]: report });
  await updateActionBadge(tabId, report);
  chrome.runtime.sendMessage({ type: "TAB_REPORT_UPDATED", tabId, report }).catch(() => {});
}

async function clearTabReport(tabId) {
  const key = `tab_report_${tabId}`;
  await chrome.storage.session.remove(key);
}

/**
 * Update the Chrome toolbar badge for a specific tab.
 */
async function updateActionBadge(tabId, report) {
  try {
    const style = getGradeStyle(report ? report.grade : "N/A");
    await chrome.action.setBadgeText({ tabId, text: style.badgeText });
    if (style.badgeText) {
      await chrome.action.setBadgeBackgroundColor({ tabId, color: style.badgeBg });
      if (chrome.action.setBadgeTextColor) {
        await chrome.action.setBadgeTextColor({ tabId, color: style.badgeFg });
      }
    }
  } catch {
    // Tab may have closed before badge update completed
  }
}

function extractOrigin(urlStr) {
  const u = parseUrlSafe(urlStr);
  if (u && (u.protocol === "https:" || u.protocol === "http:")) {
    return u.origin;
  }
  return urlStr;
}

/**
 * Fetch the DER-encoded X.509 certificate chain for an origin via `Network.getCertificate`.
 * Tries both bare origin and trailing-slash origin without throwing if unavailable.
 */
async function fetchOriginDerCertificates(tabId, origin) {
  for (const candidate of [origin, `${origin}/`]) {
    try {
      const res = await sendCdpCommand(tabId, "Network.getCertificate", { origin: candidate });
      if (res && Array.isArray(res.tableNames) && res.tableNames.length > 0) {
        return res.tableNames;
      }
    } catch {
      // Experimental method may not be populated for cached/SW entries
      break;
    }
  }
  return null;
}

/**
 * When a tab was served from a Service Worker app-shell cache (e.g. Google Cloud Console)
 * or restored from session history, Chrome's browser-process `NavigationEntry` may not hold
 * the raw DER X.509 certificate chain even after a renderer `fetch()` probe.
 *
 * Injecting a brief, hidden same-origin `<iframe>` while `Network.setBypassServiceWorker`
 * is active triggers a real browser-process `NavigationRequest` (allowed by `SAMEORIGIN`
 * framing policies) so `Network.getCertificate` can populate the full DER chain without
 * reloading the user's page.
 */
async function triggerHiddenSubframeCertWarmup(tabId, origin) {
  const frameUrl = `${origin}/favicon.ico?_qrc=${Date.now()}`;
  const script = `
    new Promise((resolve) => {
      try {
        if (!document || !document.body) { resolve(false); return; }
        const f = document.createElement("iframe");
        f.style.cssText = "display:none!important;width:0;height:0;border:0;";
        const cleanup = () => {
          try { f.remove(); } catch {}
          resolve(true);
        };
        const timer = setTimeout(cleanup, 320);
        f.onload = () => { clearTimeout(timer); cleanup(); };
        f.onerror = () => { clearTimeout(timer); cleanup(); };
        f.src = ${JSON.stringify(frameUrl)};
        document.body.appendChild(f);
      } catch {
        resolve(false);
      }
    })
  `;
  await sendCdpCommand(tabId, "Runtime.evaluate", {
    expression: script,
    awaitPromise: true,
    silent: true
  }).catch(() => {});
}

/**
 * Trigger a lightweight, zero-reload same-origin network probe inside an isolated world
 * so Chrome's `Network` domain emits `securityDetails` (`protocol`, `keyExchangeGroup`,
 * `cipher`, `subjectName`, `issuer`, `validFrom`, `validTo`) for an already-loaded page.
 *
 * Note: Chrome's `chrome.debugger` extension API does not expose the internal `Security`
 * domain (`Security.enable` throws -32601), so `Network` + `Network.getCertificate` is
 * the authoritative CDP mechanism for extensions.
 */
async function triggerSameOriginProbe(tabId, origin) {
  const probeUrl = `${origin}/favicon.ico?_qr=${Date.now()}`;
  const probeScript = `
    (function() {
      const u = ${JSON.stringify(probeUrl)};
      fetch(u, { method: "HEAD", cache: "no-store", credentials: "omit" })
        .catch(() => {
          const img = new Image();
          img.src = u;
        });
    })();
  `;

  // Prefer an isolated world with universal access so page scripts/globals aren't touched
  try {
    const tree = await sendCdpCommand(tabId, "Page.getFrameTree", {});
    const frameId = tree && tree.frameTree && tree.frameTree.frame && tree.frameTree.frame.id;
    if (frameId) {
      const world = await sendCdpCommand(tabId, "Page.createIsolatedWorld", {
        frameId,
        worldName: "QuantumReadinessProbe",
        grantUniveralAccess: true
      });
      if (world && world.executionContextId) {
        await sendCdpCommand(tabId, "Runtime.evaluate", {
          expression: probeScript,
          contextId: world.executionContextId,
          silent: true
        });
        return;
      }
    }
  } catch {
    // Fall back to default Runtime.evaluate below
  }

  await sendCdpCommand(tabId, "Runtime.evaluate", {
    expression: probeScript,
    silent: true
  }).catch(() => {});
}

/**
 * Fast, zero-reload TLS & Post-Quantum inspection of an already-loaded tab.
 * Attaches `chrome.debugger`, enables `Network`, triggers a tiny `HEAD` probe
 * bypassing cache/ServiceWorker to read `securityDetails` + `Network.getCertificate`
 * DER chain, and detaches immediately.
 */
async function inspectTabInstant(tabId) {
  if (inFlightScans.has(tabId)) {
    return inFlightScans.get(tabId);
  }

  const scanPromise = (async () => {
    let tab;
    try {
      tab = await chrome.tabs.get(tabId);
    } catch {
      return { ok: false, code: "NO_TAB", error: "Active tab could not be found." };
    }

    const url = tab.url || tab.pendingUrl || "";
    const parsed = parseUrlSafe(url);

    // Non-HTTPS tabs (chrome://, file://, about:, unencrypted http://) or Chrome Web Store protected tabs
    if (!parsed || parsed.protocol !== "https:" || isBrowserProtectedUrl(url)) {
      const report = evaluateConnection({ url, source: "url-check" });
      await saveTabReport(tabId, report);
      return { ok: true, report };
    }

    const targetOrigin = parsed.origin;
    const previousReport = await getCachedTabReport(tabId);

    try {
      await attachDebugger(tabId);
    } catch (err) {
      const msg = err instanceof Error ? err.message : String(err);
      const isBusy =
        msg.toLowerCase().includes("already attached") ||
        msg.toLowerCase().includes("another debugger");

      if (isBusy) {
        try {
          await chrome.runtime.sendMessage({ type: "REQUEST_DEVTOOLS_HAR_SYNC", tabId });
        } catch {
          // DevTools bridge may not have loaded yet
        }
        const refreshed = await getCachedTabReport(tabId);
        if (refreshed && refreshed.origin === targetOrigin) {
          return {
            ok: true,
            report: refreshed,
            note: "Chrome DevTools is open on this tab; displaying live security data synced from DevTools."
          };
        }
        return {
          ok: false,
          code: "DEBUGGER_BUSY",
          error:
            "Chrome DevTools (or another debugger) is currently attached to this tab. Reload the page while DevTools is open (or check the 'Quantum' tab inside DevTools), or close DevTools and click Rescan."
        };
      }

      const lowerMsg = msg.toLowerCase();
      if (
        lowerMsg.includes("extensions gallery cannot be scripted") ||
        lowerMsg.includes("cannot access contents of") ||
        lowerMsg.includes("cannot access a chrome")
      ) {
        const report = evaluateConnection({ url, browserProtected: true, source: "url-check" });
        await saveTabReport(tabId, report);
        return { ok: true, report };
      }

      return {
        ok: false,
        code: "ATTACH_FAILED",
        error: `Could not inspect tab via Chrome DevTools Protocol: ${msg}`
      };
    }

    let listener = null;
    try {
      const securityCapturePromise = new Promise((resolve) => {
        const timeout = setTimeout(() => {
          resolve(null);
        }, 2500);

        const tryResolveFromResponse = (resp) => {
          if (!resp || !resp.url || !resp.securityDetails || !resp.securityDetails.protocol) {
            return false;
          }
          if (extractOrigin(resp.url) !== targetOrigin) {
            return false;
          }
          clearTimeout(timeout);
          resolve({
            securityState: resp.securityState || "secure",
            securityDetails: resp.securityDetails
          });
          return true;
        };

        listener = (source, method, params) => {
          if (source.tabId !== tabId || !params) return;

          if (method === "Network.responseReceived") {
            tryResolveFromResponse(params.response);
          } else if (method === "Network.requestWillBeSent" && params.redirectResponse) {
            // If /favicon.ico 301/302 redirects off-origin, capture the redirect response's TLS details!
            tryResolveFromResponse(params.redirectResponse);
          }
        };

        chrome.debugger.onEvent.addListener(listener);
      });

      await sendCdpCommand(tabId, "Network.enable", {});
      await sendCdpCommand(tabId, "Network.setCacheDisabled", { cacheDisabled: true }).catch(
        () => {}
      );
      await sendCdpCommand(tabId, "Network.setBypassServiceWorker", { bypass: true }).catch(
        () => {}
      );

      // Fetch DER certificate chain and trigger lightweight HEAD probe concurrently
      const derCertsPromise = fetchOriginDerCertificates(tabId, targetOrigin);
      await triggerSameOriginProbe(tabId, targetOrigin);

      const [captured, derCertsFirst] = await Promise.all([
        securityCapturePromise,
        derCertsPromise
      ]);

      // If cert table wasn't populated before probe completed (e.g. Service-Worker cached SPA),
      // retry once, and if still empty, warm up browser-process NavigationRequest via hidden same-origin iframe
      let derCerts =
        derCertsFirst || (await fetchOriginDerCertificates(tabId, targetOrigin));
      if (!derCerts) {
        await triggerHiddenSubframeCertWarmup(tabId, targetOrigin);
        derCerts = await fetchOriginDerCertificates(tabId, targetOrigin);
      }

      if (!captured || !captured.securityDetails) {
        return {
          ok: false,
          code: "PROBE_TIMEOUT",
          error:
            "No live network handshake response was captured from this tab (page CSP or offline state may have blocked the lightweight probe). Click 'All Origins ↻' above to reload once and capture full TLS details."
        };
      }

      const mergedCertState = {
        ...captured.securityDetails,
        ...(derCerts ? { certificate: derCerts } : {})
      };

      const report = evaluateConnection({
        url,
        securityState: captured.securityState || "secure",
        certificateSecurityState: mergedCertState,
        source: "cdp-security"
      });

      // Preserve existing subresource origins summary if still on the same main origin
      if (
        previousReport &&
        previousReport.origin === report.origin &&
        previousReport.websiteOrigins
      ) {
        const prevMain =
          previousReport.websiteOrigins.origins.find((o) => o.origin === report.origin) || {};
        const otherOrigins = previousReport.websiteOrigins.origins.filter(
          (o) => o.origin !== report.origin
        );
        const mainWithCount = {
          ...report,
          requestCount: prevMain.requestCount || 1,
          resourceTypes: prevMain.resourceTypes || ["Document"]
        };
        report.websiteOrigins = summarizeWebsiteOrigins(
          [mainWithCount, ...otherOrigins],
          report.origin
        );
      }

      await saveTabReport(tabId, report);
      return { ok: true, report };
    } catch (err) {
      return {
        ok: false,
        code: "CDP_ERROR",
        error: err instanceof Error ? err.message : String(err)
      };
    } finally {
      if (listener) {
        chrome.debugger.onEvent.removeListener(listener);
      }
      await sendCdpCommand(tabId, "Network.setBypassServiceWorker", { bypass: false }).catch(
        () => {}
      );
      await sendCdpCommand(tabId, "Network.setCacheDisabled", { cacheDisabled: false }).catch(
        () => {}
      );
      await detachDebugger(tabId);
    }
  })();

  inFlightScans.set(tabId, scanPromise);
  try {
    return await scanPromise;
  } finally {
    inFlightScans.delete(tabId);
  }
}

/**
 * Deep All-Origins Website Scan:
 * Temporarily disables HTTP cache & ServiceWorker interception, reloads the tab
 * while listening to `Network.responseReceived` (and `redirectResponse`), fetches
 * DER certificates via `Network.getCertificate`, grades every first-party and
 * third-party origin loaded by the website, restores settings, and detaches.
 */
async function inspectTabDeepOrigins(tabId) {
  if (inFlightScans.has(tabId)) {
    await inFlightScans.get(tabId);
  }

  const deepPromise = (async () => {
    let tab;
    try {
      tab = await chrome.tabs.get(tabId);
    } catch {
      return { ok: false, code: "NO_TAB", error: "Active tab could not be found." };
    }

    const initialUrl = tab.url || "";
    const parsed = parseUrlSafe(initialUrl);

    if (
      !parsed ||
      (parsed.protocol !== "https:" && parsed.protocol !== "http:") ||
      isBrowserProtectedUrl(initialUrl)
    ) {
      const report = evaluateConnection({ url: initialUrl, source: "url-check" });
      await saveTabReport(tabId, report);
      return { ok: true, report };
    }

    try {
      await attachDebugger(tabId);
    } catch (err) {
      const msg = err instanceof Error ? err.message : String(err);
      const lowerMsg = msg.toLowerCase();
      if (
        lowerMsg.includes("extensions gallery cannot be scripted") ||
        lowerMsg.includes("cannot access contents of") ||
        lowerMsg.includes("cannot access a chrome")
      ) {
        const report = evaluateConnection({
          url: initialUrl,
          browserProtected: true,
          source: "url-check"
        });
        await saveTabReport(tabId, report);
        return { ok: true, report };
      }
      return {
        ok: false,
        code: "DEBUGGER_BUSY",
        error: msg.toLowerCase().includes("already attached")
          ? "Close Chrome DevTools to run a Deep Reload Scan from the popup, or view all origins live inside the DevTools 'Quantum' panel."
          : `Failed to attach debugger: ${msg}`
      };
    }

    let listener = null;
    const originMap = new Map();

    const recordResponse = (resp, resourceType) => {
      if (!resp || !resp.url) return;
      const u = parseUrlSafe(resp.url);
      if (!u || (u.protocol !== "https:" && u.protocol !== "http:")) return;

      const origin = u.origin;
      const existing = originMap.get(origin) || {
        url: resp.url,
        origin,
        securityState: resp.securityState || (u.protocol === "https:" ? "secure" : "insecure"),
        securityDetails: null,
        requestCount: 0,
        resourceTypes: new Set()
      };
      existing.requestCount += 1;
      if (resourceType) {
        existing.resourceTypes.add(resourceType);
      }
      if (resp.securityDetails && resp.securityDetails.protocol) {
        existing.securityDetails = resp.securityDetails;
        existing.securityState = resp.securityState || existing.securityState;
      }
      originMap.set(origin, existing);
    };

    try {
      const loadCompletePromise = new Promise((resolve) => {
        let settleTimer = null;
        const maxTimer = setTimeout(() => {
          if (settleTimer) clearTimeout(settleTimer);
          resolve();
        }, 9500);

        listener = (source, method, params) => {
          if (source.tabId !== tabId || !params) return;

          if (method === "Network.responseReceived") {
            recordResponse(params.response, params.type);
          } else if (method === "Network.requestWillBeSent" && params.redirectResponse) {
            recordResponse(params.redirectResponse, params.type);
          } else if (method === "Page.loadEventFired") {
            if (settleTimer) clearTimeout(settleTimer);
            settleTimer = setTimeout(() => {
              clearTimeout(maxTimer);
              resolve();
            }, 900);
          }
        };

        chrome.debugger.onEvent.addListener(listener);
      });

      await sendCdpCommand(tabId, "Network.enable", {});
      await sendCdpCommand(tabId, "Page.enable", {});
      await sendCdpCommand(tabId, "Network.setCacheDisabled", { cacheDisabled: true }).catch(
        () => {}
      );
      await sendCdpCommand(tabId, "Network.setBypassServiceWorker", { bypass: true }).catch(
        () => {}
      );
      await sendCdpCommand(tabId, "Page.reload", { ignoreCache: true });

      await loadCompletePromise;

      const updatedTab = await chrome.tabs.get(tabId).catch(() => tab);
      const finalUrl = updatedTab.url || initialUrl;
      const finalOrigin = extractOrigin(finalUrl);

      // Fetch DER certificate chain for the main origin before detaching
      const mainDerCerts = finalUrl.startsWith("https://")
        ? await fetchOriginDerCertificates(tabId, finalOrigin)
        : null;

      const mainNetworkEntry = originMap.get(finalOrigin);
      const mergedMainCertState = {
        ...(mainNetworkEntry && mainNetworkEntry.securityDetails
          ? mainNetworkEntry.securityDetails
          : {}),
        ...(mainDerCerts ? { certificate: mainDerCerts } : {})
      };

      const mainReport = evaluateConnection({
        url: finalUrl,
        securityState: mainNetworkEntry ? mainNetworkEntry.securityState : "secure",
        certificateSecurityState:
          Object.keys(mergedMainCertState).length > 0 ? mergedMainCertState : null,
        source: "cdp-deep-scan"
      });

      const originReports = [];
      originReports.push({
        ...mainReport,
        requestCount: mainNetworkEntry ? mainNetworkEntry.requestCount : 1,
        resourceTypes: mainNetworkEntry
          ? Array.from(mainNetworkEntry.resourceTypes)
          : ["Document"]
      });

      for (const [origin, entry] of originMap.entries()) {
        if (origin === finalOrigin) continue;
        const subDerCerts = entry.url.startsWith("https://")
          ? await fetchOriginDerCertificates(tabId, origin)
          : null;
        const subCertState = entry.securityDetails
          ? {
              ...entry.securityDetails,
              ...(subDerCerts ? { certificate: subDerCerts } : {})
            }
          : null;
        const subReport = evaluateConnection({
          url: entry.url,
          securityState: entry.securityState,
          certificateSecurityState: subCertState,
          source: "cdp-network"
        });
        originReports.push({
          ...subReport,
          requestCount: entry.requestCount,
          resourceTypes: Array.from(entry.resourceTypes)
        });
      }

      mainReport.websiteOrigins = summarizeWebsiteOrigins(originReports, finalOrigin);
      await saveTabReport(tabId, mainReport);
      return { ok: true, report: mainReport };
    } catch (err) {
      return {
        ok: false,
        code: "DEEP_SCAN_ERROR",
        error: err instanceof Error ? err.message : String(err)
      };
    } finally {
      if (listener) {
        chrome.debugger.onEvent.removeListener(listener);
      }
      await sendCdpCommand(tabId, "Network.setBypassServiceWorker", { bypass: false }).catch(
        () => {}
      );
      await sendCdpCommand(tabId, "Network.setCacheDisabled", { cacheDisabled: false }).catch(
        () => {}
      );
      await detachDebugger(tabId);
    }
  })();

  inFlightScans.set(tabId, deepPromise);
  try {
    return await deepPromise;
  } finally {
    inFlightScans.delete(tabId);
  }
}

/**
 * Ingest HAR entries pushed from `devtools.js` when Chrome DevTools is open.
 */
async function ingestDevToolsHar(tabId, tabUrl, entries = []) {
  if (!tabId) return null;
  let finalUrl = tabUrl;
  if (!finalUrl) {
    const tab = await chrome.tabs.get(tabId).catch(() => null);
    finalUrl = tab ? tab.url : "";
  }
  if (!finalUrl) return null;

  const mainOrigin = extractOrigin(finalUrl);
  const previousReport = await getCachedTabReport(tabId);

  const originMap = new Map();
  for (const item of entries) {
    if (!item || !item.url) continue;
    const u = parseUrlSafe(item.url);
    if (!u || (u.protocol !== "https:" && u.protocol !== "http:")) continue;

    const origin = u.origin;
    const existing = originMap.get(origin) || {
      url: item.url,
      origin,
      securityDetails: null,
      requestCount: 0,
      resourceTypes: new Set()
    };
    existing.requestCount += 1;
    if (item.resourceType) {
      existing.resourceTypes.add(item.resourceType);
    }
    if (item.securityDetails && item.securityDetails.protocol) {
      existing.securityDetails = item.securityDetails;
    }
    originMap.set(origin, existing);
  }

  const mainEntry = originMap.get(mainOrigin);

  const previousCertList =
    previousReport &&
    previousReport.origin === mainOrigin &&
    previousReport.rawCertificateChain
      ? previousReport.rawCertificateChain
      : null;

  let mainCertState = mainEntry ? mainEntry.securityDetails : null;
  if (mainCertState && previousCertList) {
    mainCertState = { ...mainCertState, certificate: previousCertList };
  }

  let mainReport;
  if (mainCertState || finalUrl.startsWith("http://") || !finalUrl.startsWith("https://")) {
    mainReport = evaluateConnection({
      url: finalUrl,
      securityState: mainCertState ? "secure" : "insecure",
      certificateSecurityState: mainCertState,
      source: "devtools-har"
    });
  } else if (previousReport && previousReport.origin === mainOrigin) {
    mainReport = { ...previousReport };
  } else {
    return null;
  }

  const originReports = [];
  originReports.push({
    ...mainReport,
    requestCount: mainEntry ? mainEntry.requestCount : 1,
    resourceTypes: mainEntry ? Array.from(mainEntry.resourceTypes) : ["Document"]
  });

  for (const [origin, entry] of originMap.entries()) {
    if (origin === mainOrigin) continue;
    if (!entry.securityDetails && entry.url.startsWith("https://")) {
      continue;
    }
    const subReport = evaluateConnection({
      url: entry.url,
      securityState: entry.url.startsWith("https://") ? "secure" : "insecure",
      certificateSecurityState: entry.securityDetails,
      source: "devtools-har"
    });
    originReports.push({
      ...subReport,
      requestCount: entry.requestCount,
      resourceTypes: Array.from(entry.resourceTypes)
    });
  }

  mainReport.websiteOrigins = summarizeWebsiteOrigins(originReports, mainOrigin);
  await saveTabReport(tabId, mainReport);
  return mainReport;
}

/**
 * Message router for Popup and DevTools panel.
 */
chrome.runtime.onMessage.addListener((message, _sender, sendResponse) => {
  if (
    !message ||
    typeof message.type !== "string" ||
    !SERVICE_WORKER_MESSAGES.has(message.type)
  ) {
    return false;
  }

  (async () => {
    switch (message.type) {
      case "INSPECT_TAB_INSTANT": {
        const result = await inspectTabInstant(message.tabId);
        sendResponse(result);
        break;
      }
      case "INSPECT_TAB_DEEP_ORIGINS": {
        const result = await inspectTabDeepOrigins(message.tabId);
        sendResponse(result);
        break;
      }
      case "GET_CACHED_REPORT": {
        const report = await getCachedTabReport(message.tabId);
        sendResponse({ ok: true, report });
        break;
      }
      case "DEVTOOLS_HAR_UPDATE": {
        const report = await ingestDevToolsHar(
          message.tabId,
          message.tabUrl,
          message.entries || []
        );
        sendResponse({ ok: Boolean(report), report });
        break;
      }
      case "GET_SETTINGS": {
        const settings = await getSettings();
        sendResponse({ ok: true, settings });
        break;
      }
      case "SET_SETTINGS": {
        const settings = await saveSettings(message.settings || {});
        if (settings.autoBadge && message.activeTabId) {
          inspectTabInstant(message.activeTabId).catch(() => {});
        }
        sendResponse({ ok: true, settings });
        break;
      }
    }
  })();

  return true;
});

/**
 * Tab lifecycle listeners for cache invalidation & optional Auto-Badge scanning.
 */
chrome.tabs.onUpdated.addListener(async (tabId, changeInfo, tab) => {
  if (changeInfo.url) {
    const cached = await getCachedTabReport(tabId);
    if (cached && cached.origin !== extractOrigin(changeInfo.url)) {
      await clearTabReport(tabId);
      await chrome.action.setBadgeText({ tabId, text: "" }).catch(() => {});
    }
  }

  if (changeInfo.status === "complete" && tab && tab.url) {
    const settings = await getSettings();
    if (
      settings.autoBadge &&
      (tab.url.startsWith("https://") || tab.url.startsWith("http://"))
    ) {
      await inspectTabInstant(tabId);
    }
  }
});

chrome.tabs.onRemoved.addListener((tabId) => {
  clearTabReport(tabId).catch(() => {});
});
