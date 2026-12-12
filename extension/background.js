"use strict";
(() => {
  const HOST = "com.browserguard.bridge";
  const BROWSER = /Edg\//.test(navigator.userAgent) ? "edge" : "chrome";
  const SESSION_KEY = "browserGuardBridgeSession";
  const POLL_MS = 3000;
  const FRESH_MS = 6500;
  const MAX_TARGETS = 200;
  const targets = new Map();
  const portalOrigins = new Set();
  const revisions = new Map();
  const tabWork = new Map();
  const pending = new Map();
  let enabled = true;
  let requiresReconnect = false;
  let nativePort = null;
  let generation = 0;
  let sequence = 0;
  let appliedSequence = 0;
  let confirmed = null;
  let confirmedAt = 0;
  let portalUrl = null;
  let portalPending = null;
  let statusPending = null;
  let connectPending = null;
  let pollTimer = null;
  let connectionError = "";
  let sessionWrite = Promise.resolve();

  function webUrl(value) {
    if (typeof value !== "string" || value.length > 8192) return null;
    try {
      const url = new URL(value);
      return ["http:", "https:"].includes(url.protocol) && !url.username && !url.password ? url : null;
    } catch (_) { return null; }
  }

  function validPortal(value) {
    const url = webUrl(value);
    return url && url.protocol === "http:" && url.hostname === "127.0.0.1" && Number(url.port) > 0 &&
      url.pathname === "/" && !url.search && /^#token=[A-Za-z0-9_-]{20,128}$/.test(url.hash) ? url : null;
  }

  function validOrigin(value) {
    try {
      const url = new URL(value);
      return url.protocol === "http:" && url.hostname === "127.0.0.1" && Number(url.port) > 0 &&
        value === url.origin && !url.username && !url.password ? url.origin : null;
    } catch (_) { return null; }
  }

  function atPortal(value, origin) {
    const url = webUrl(value);
    return !!url && url.origin === origin && url.pathname === "/" && !url.search;
  }

  function ownPortal(value) {
    const url = webUrl(value);
    return !!url && portalOrigins.has(url.origin) && url.pathname === "/" && !url.search;
  }

  function addPortalOrigin(origin) {
    portalOrigins.add(origin);
    while (portalOrigins.size > 32) {
      const old = portalOrigins.values().next().value;
      if ([...targets.values()].some(entry => entry.portalOrigin === old)) break;
      portalOrigins.delete(old);
    }
  }

  function saveSession() {
    const snapshot = {
      enabled, requiresReconnect,
      targets: [...targets].map(([tabId, entry]) => ({ tabId, targetUrl: entry.targetUrl, portalOrigin: entry.portalOrigin })),
      portalOrigins: [...portalOrigins].slice(-64)
    };
    const writing = sessionWrite.catch(() => {}).then(() => chrome.storage.session.set({ [SESSION_KEY]: snapshot }));
    sessionWrite = writing;
    return writing;
  }

  const ready = (async () => {
    try {
      if (chrome.storage.session.setAccessLevel) await chrome.storage.session.setAccessLevel({ accessLevel: "TRUSTED_CONTEXTS" });
      const saved = (await chrome.storage.session.get(SESSION_KEY))[SESSION_KEY];
      if (!saved || typeof saved !== "object") return;
      enabled = saved.enabled !== false;
      requiresReconnect = saved.requiresReconnect === true;
      for (const origin of Array.isArray(saved.portalOrigins) ? saved.portalOrigins.slice(-64) : []) {
        const valid = validOrigin(origin);
        if (valid) portalOrigins.add(valid);
      }
      for (const entry of Array.isArray(saved.targets) ? saved.targets.slice(0, MAX_TARGETS) : []) {
        const target = webUrl(entry.targetUrl);
        const origin = validOrigin(entry.portalOrigin);
        if (Number.isInteger(entry.tabId) && entry.tabId >= 0 && target && origin && !atPortal(target.href, origin)) {
          targets.set(entry.tabId, { targetUrl: target.href, portalOrigin: origin });
          portalOrigins.add(origin);
        }
      }
    } catch (_) {
      requiresReconnect = true;
      connectionError = "Der Browser-Sitzungszustand ist nicht verfügbar. Bitte die Erweiterung neu laden.";
    }
  })();

  function failConnection(message, expectedPort = nativePort) {
    if (expectedPort && expectedPort !== nativePort) return;
    const old = nativePort;
    nativePort = null;
    generation++;
    confirmed = null;
    confirmedAt = 0;
    portalUrl = null;
    portalPending = null;
    statusPending = null;
    requiresReconnect = true;
    connectionError = message || "Die Windows-Verbindung fehlt. Bitte Browser Guard prüfen und erneut verbinden.";
    clearTimeout(pollTimer);
    pollTimer = null;
    for (const item of pending.values()) { clearTimeout(item.timer); item.reject(new Error(connectionError)); }
    pending.clear();
    if (old) { try { old.disconnect(); } catch (_) { /* Already closed. */ } }
    void saveSession().catch(() => {});
  }

  function validateStatus(reply) {
    return reply && reply.protocol === 1 && reply.ok === true &&
      ["configured", "locked", "healthy", "protectedBrowser"].every(key => typeof reply[key] === "boolean");
  }

  function acceptStatus(reply, requestSequence, requestGeneration) {
    if (requestGeneration !== generation || !nativePort) throw new Error("Die Windows-Verbindung wurde beendet.");
    if (requestSequence < appliedSequence) return;
    if (!validateStatus(reply)) {
      failConnection("Browser Guard antwortet nicht mit einem bestätigten Schutzstatus.");
      throw new Error(connectionError);
    }
    if (!reply.healthy) {
      failConnection("Der Windows-Dienst kann den Schutz nicht bestätigen. Bitte Browser Guard prüfen und erneut verbinden.");
      throw new Error(connectionError);
    }
    if (requestSequence >= appliedSequence) {
      appliedSequence = requestSequence;
      confirmed = { configured: reply.configured, locked: reply.locked, healthy: reply.healthy, protectedBrowser: reply.protectedBrowser };
      confirmedAt = Date.now();
      connectionError = "";
    }
  }

  function nativeRequest(command) {
    const port = nativePort;
    const requestGeneration = generation;
    if (!port) return Promise.reject(new Error("Die Windows-Verbindung fehlt."));
    const requestSequence = ++sequence;
    const id = String(requestSequence);
    return new Promise((resolve, reject) => {
      const timer = setTimeout(() => {
        if (!pending.has(id)) return;
        failConnection("Die Windows-Komponente antwortet nicht. Bitte erneut verbinden.", port);
      }, 10000);
      pending.set(id, { timer, reject, resolve: reply => {
        try { acceptStatus(reply, requestSequence, requestGeneration); resolve(reply); }
        catch (error) { reject(error); }
      } });
      try { port.postMessage({ id, command, browser: BROWSER }); }
      catch (_) { failConnection("Die Windows-Verbindung konnte nicht verwendet werden. Bitte erneut verbinden.", port); }
    });
  }

  async function connect() {
    await ready;
    if (nativePort && confirmed) return;
    if (connectPending) return connectPending;
    connectPending = (async () => {
      requiresReconnect = false;
      connectionError = "";
      generation++;
      appliedSequence = 0;
      let port;
      try {
        port = chrome.runtime.connectNative(HOST);
        nativePort = port;
        port.onMessage.addListener(reply => {
          if (port !== nativePort || !reply || typeof reply.id !== "string") return;
          const item = pending.get(reply.id);
          if (!item) return;
          pending.delete(reply.id);
          clearTimeout(item.timer);
          item.resolve(reply);
        });
        port.onDisconnect.addListener(() => {
          // Read lastError to acknowledge Chrome's native-messaging error.
          const ignored = chrome.runtime.lastError;
          if (port === nativePort) failConnection("Die Windows-Verbindung fehlt. Installieren oder starten Sie Browser Guard und klicken Sie auf „Erneut verbinden“.", port);
          void ignored;
        });
        await nativeRequest("status");
        await saveSession();
        await reconcileTabs();
        schedulePoll();
      } catch (_) {
        if (nativePort) failConnection("Die Windows-Verbindung fehlt. Bitte Browser Guard prüfen und erneut verbinden.", port);
      }
    })();
    try { await connectPending; }
    finally { connectPending = null; }
  }

  function schedulePoll() {
    clearTimeout(pollTimer);
    if (!nativePort) return;
    pollTimer = setTimeout(async () => {
      await refreshStatus();
      schedulePoll();
    }, POLL_MS);
  }

  async function refreshNativeStatus() {
    if (!nativePort) return;
    if (statusPending) return statusPending;
    statusPending = (async () => {
      try { await nativeRequest("status"); }
      catch (_) { /* The failed native request already invalidates the connection. */ }
    })();
    try { await statusPending; }
    finally { statusPending = null; }
  }

  async function refreshStatus() {
    await refreshNativeStatus();
    if (nativePort && confirmed) {
      try { await reconcileTabs(); }
      catch (_) { /* Keep existing user navigation untouched on browser/API failure. */ }
    }
  }

  async function freshState() {
    if (!nativePort) return false;
    // Never queue reconciliation from inside a tab operation: that would await
    // the same tab queue and deadlock after a delayed poll or worker wake-up.
    if (!confirmed || Date.now() - confirmedAt > FRESH_MS) await refreshNativeStatus();
    return !!nativePort && !!confirmed && Date.now() - confirmedAt <= FRESH_MS;
  }

  function shouldRedirect() {
    return enabled && !!nativePort && !!confirmed && confirmed.configured && confirmed.healthy && confirmed.protectedBrowser && confirmed.locked && Date.now() - confirmedAt <= FRESH_MS;
  }

  async function ensurePortal() {
    if (!nativePort || !confirmed) return null;
    if (portalUrl) return portalUrl;
    if (portalPending) return portalPending;
    const requestGeneration = generation;
    portalPending = (async () => {
      const reply = await nativeRequest("portal");
      const candidate = validPortal(reply.portalUrl);
      if (!candidate || requestGeneration !== generation) {
        if (requestGeneration === generation) failConnection("Die lokale PIN-Adresse konnte nicht sicher geprüft werden.");
        return null;
      }
      portalUrl = candidate.href;
      addPortalOrigin(candidate.origin);
      await saveSession();
      return portalUrl;
    })();
    try { return await portalPending; }
    finally { portalPending = null; }
  }

  function queueTab(tabId, operation) {
    const work = (tabWork.get(tabId) || Promise.resolve()).catch(() => {}).then(operation).catch(() => {});
    tabWork.set(tabId, work);
    void work.finally(() => { if (tabWork.get(tabId) === work) tabWork.delete(tabId); });
    return work;
  }

  function tabUrl(tab) { return tab && (tab.pendingUrl || tab.url); }
  function sameTarget(tab, url) { const current = webUrl(tabUrl(tab)); return !!current && current.href === url; }

  async function redirectTab(tabId, expectedUrl, revision) {
    await ready;
    const target = webUrl(expectedUrl);
    if (!target || ownPortal(target.href) || !(await freshState()) || !shouldRedirect()) return;
    const localPortal = await ensurePortal();
    if (!localPortal || !shouldRedirect() || revisions.get(tabId) !== revision) return;
    let tab;
    try { tab = await chrome.tabs.get(tabId); } catch (_) { return; }
    if (!sameTarget(tab, target.href) || revisions.get(tabId) !== revision) return;
    if (!targets.has(tabId) && targets.size >= MAX_TARGETS) return;
    // A manually opened Windows-app portal has a different capability URL.
    // It may be replaced by this native connection's verified portal, but its
    // token must never become a stored/restored original navigation target.
    if (validPortal(target.href)) {
      tab = await chrome.tabs.get(tabId);
      if (shouldRedirect() && revisions.get(tabId) === revision && sameTarget(tab, target.href)) await chrome.tabs.update(tabId, { url: localPortal });
      return;
    }
    const entry = { targetUrl: target.href, portalOrigin: new URL(localPortal).origin };
    targets.set(tabId, entry);
    try {
      await saveSession();
      tab = await chrome.tabs.get(tabId);
      if (!shouldRedirect() || revisions.get(tabId) !== revision || !sameTarget(tab, target.href)) {
        if (targets.get(tabId) === entry) { targets.delete(tabId); await saveSession(); }
        return;
      }
      await chrome.tabs.update(tabId, { url: localPortal });
    } catch (_) {
      if (targets.get(tabId) === entry) { targets.delete(tabId); void saveSession().catch(() => {}); }
    }
  }

  async function reconcileEntry(tabId, entry) {
    const revision = revisions.get(tabId);
    let tab;
    try { tab = await chrome.tabs.get(tabId); }
    catch (_) { if (targets.get(tabId) === entry) targets.delete(tabId); return; }
    if (targets.get(tabId) !== entry || revisions.get(tabId) !== revision) return;
    if (!atPortal(tabUrl(tab), entry.portalOrigin)) {
      targets.delete(tabId);
      return;
    }
    if (!nativePort || !confirmed || !confirmed.configured || !confirmed.healthy || Date.now() - confirmedAt > FRESH_MS) return;
    if (!confirmed.locked || !confirmed.protectedBrowser) {
      const original = webUrl(entry.targetUrl);
      if (!original || ownPortal(original.href)) { targets.delete(tabId); return; }
      // Re-read immediately before restoring; a user navigation always wins.
      tab = await chrome.tabs.get(tabId);
      if (!atPortal(tabUrl(tab), entry.portalOrigin) || revisions.get(tabId) !== revision || targets.get(tabId) !== entry) return;
      if (!nativePort || !confirmed || !confirmed.healthy || (confirmed.locked && confirmed.protectedBrowser)) return;
      await chrome.tabs.update(tabId, { url: original.href });
      if (targets.get(tabId) === entry) targets.delete(tabId);
    } else if (enabled) {
      const localPortal = await ensurePortal();
      if (!localPortal || !shouldRedirect() || targets.get(tabId) !== entry) return;
      const newOrigin = new URL(localPortal).origin;
      if (newOrigin === entry.portalOrigin) return;
      tab = await chrome.tabs.get(tabId);
      if (!atPortal(tabUrl(tab), entry.portalOrigin) || revisions.get(tabId) !== revision) return;
      const previousOrigin = entry.portalOrigin;
      entry.portalOrigin = newOrigin;
      await saveSession();
      tab = await chrome.tabs.get(tabId);
      if (shouldRedirect() && revisions.get(tabId) === revision && targets.get(tabId) === entry && atPortal(tabUrl(tab), previousOrigin)) await chrome.tabs.update(tabId, { url: localPortal });
      else if (targets.get(tabId) === entry) { entry.portalOrigin = previousOrigin; await saveSession(); }
    }
  }

  async function reconcileTabs() {
    if (!nativePort || !confirmed) return;
    await Promise.all([...targets].map(([tabId, entry]) => queueTab(tabId, () => reconcileEntry(tabId, entry))));
    if (shouldRedirect()) {
      const tabs = await chrome.tabs.query({});
      await Promise.all(tabs.map(tab => {
        const url = webUrl(tabUrl(tab));
        if (!Number.isInteger(tab.id) || !url || ownPortal(url.href) || targets.has(tab.id)) return Promise.resolve();
        const revision = revisions.get(tab.id);
        return queueTab(tab.id, () => redirectTab(tab.id, url.href, revision));
      }));
    }
    await saveSession();
  }

  function observedNavigation(details) {
    if (details.frameId !== 0 || !Number.isInteger(details.tabId) || details.tabId < 0) return;
    const revision = (revisions.get(details.tabId) || 0) + 1;
    revisions.set(details.tabId, revision);
    void ready.then(() => {
      if (ownPortal(details.url)) return;
      if (targets.has(details.tabId)) { targets.delete(details.tabId); void saveSession().catch(() => {}); }
      const url = webUrl(details.url);
      if (url) void queueTab(details.tabId, () => redirectTab(details.tabId, url.href, revision));
    });
  }

  chrome.webNavigation.onBeforeNavigate.addListener(observedNavigation);
  chrome.webNavigation.onCommitted.addListener(observedNavigation);
  // Deliberately do not claim onErrorOccurred: unrelated network errors stay untouched.
  chrome.tabs.onRemoved.addListener(tabId => {
    targets.delete(tabId); revisions.delete(tabId); void saveSession().catch(() => {});
  });

  function popupState() {
    const connected = !!nativePort && !!confirmed && Date.now() - confirmedAt <= FRESH_MS;
    return {
      ok: true, enabled, connected, requiresReconnect,
      configured: connected && confirmed.configured, locked: connected && confirmed.locked,
      healthy: connected && confirmed.healthy, protectedBrowser: connected && confirmed.protectedBrowser,
      error: connectionError
    };
  }

  chrome.runtime.onMessage.addListener((message, sender, sendResponse) => {
    if (sender.id !== chrome.runtime.id || sender.url !== chrome.runtime.getURL("popup.html") || !message || typeof message.type !== "string") return false;
    (async () => {
      await ready;
      if (message.type === "bridge.status") return popupState();
      if (message.type === "bridge.reconnect") {
        if (nativePort) failConnection("");
        if (connectPending) await connectPending;
        await connect();
        return popupState();
      }
      if (message.type === "bridge.setEnabled" && typeof message.enabled === "boolean") {
        enabled = message.enabled;
        await saveSession();
        if (nativePort) await reconcileTabs();
        return popupState();
      }
      if (message.type === "bridge.openPortal") {
        if (!(await freshState()) || !confirmed.configured || !confirmed.protectedBrowser) return { ok: false, error: "Bitte zuerst Browser Guard für Windows einrichten, diesen Browser auswählen und erneut verbinden." };
        const localPortal = await ensurePortal();
        if (!localPortal) return { ok: false, error: "Die PIN-Seite ist derzeit nicht erreichbar." };
        await chrome.tabs.create({ url: localPortal });
        return popupState();
      }
      return { ok: false, error: "Diese Aktion ist nicht verfügbar." };
    })().then(sendResponse, () => sendResponse({ ok: false, error: "Die Windows-Verbindung ist derzeit nicht verfügbar. Bitte erneut verbinden." }));
    return true;
  });

  void ready.then(() => { if (!requiresReconnect) return connect(); }).catch(() => {});
})();
