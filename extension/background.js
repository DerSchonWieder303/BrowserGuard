"use strict";
(() => {
  const HOST = "com.browserguard.bridge";
  const BROWSER = /Edg\//.test(navigator.userAgent) ? "edge" : "chrome";
  const SESSION_KEY = "browserGuardBridgeSession";
  const POLL_MS = 3000;
  const FRESH_MS = 6500;
  const RETRY_DELAYS = [5000, 15000, 30000, 60000];
  const RETRY_ALARM = "browserGuardBridgeReconnect";
  const RELOAD_VERSION_KEY = "browserGuardReloadAttemptVersion";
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
  let retryTimer = null;
  let retryAttempt = 0;
  let retryAt = 0;
  let retryEpoch = 0;
  let alarmWrite = Promise.resolve();
  let sessionReady = false;
  let connectionError = "";
  let sessionWrite = Promise.resolve();
  let latestAppVersion = null;
  let checkedUpdateVersion = null;
  let updateCheck = null;
  let updateMessage = "";

  function normalizedVersion(value) {
    if (typeof value !== "string" || !/^(?:0|[1-9][0-9]{0,4})(?:\.(?:0|[1-9][0-9]{0,4})){1,3}$/.test(value)) return null;
    const parts = value.split(".").map(Number);
    if (parts.some(part => part > 65535)) return null;
    while (parts.length < 3) parts.push(0);
    while (parts.length > 3 && parts[parts.length - 1] === 0) parts.pop();
    return parts.join(".");
  }

  function compareVersions(first, second) {
    const a = first.split(".").map(Number), b = second.split(".").map(Number);
    for (let index = 0; index < 4; index++) {
      const difference = (a[index] || 0) - (b[index] || 0);
      if (difference) return Math.sign(difference);
    }
    return 0;
  }

  function runningVersion() {
    try { return normalizedVersion(chrome.runtime.getManifest().version); }
    catch (_) { return null; }
  }

  function observeAppVersion(value) {
    latestAppVersion = normalizedVersion(value);
    const running = runningVersion();
    if (!latestAppVersion || !running || compareVersions(latestAppVersion, running) <= 0) { updateMessage = ""; return; }
    updateMessage = "Die Windows-Anwendung ist auf Version " + latestAppVersion + " aktualisiert. Falls die Erweiterung nicht automatisch aktualisiert wird, laden Sie sie im Browser aus dem installierten Browser-Guard-Ordner neu.";
    // runtime.reload() clears storage.session. Restore outstanding PIN-tab
    // originals first; a later status poll can then safely retry this version.
    if (targets.size > 0) return;
    if (checkedUpdateVersion === latestAppVersion || updateCheck) return;
    const candidate = latestAppVersion;
    checkedUpdateVersion = candidate;
    updateCheck = (async () => {
      try {
        // Only read this extension's own installed manifest, never a remote URL.
        const response = await fetch(chrome.runtime.getURL("manifest.json"), { cache: "no-store" });
        if (!response.ok) return;
        const disk = await response.json();
        const diskVersion = normalizedVersion(disk && disk.version);
        if (diskVersion !== candidate || latestAppVersion !== candidate) return;
        const current = runningVersion();
        if (!current || compareVersions(candidate, current) <= 0) return;
        const saved = await chrome.storage.local.get(RELOAD_VERSION_KEY);
        if (normalizedVersion(saved[RELOAD_VERSION_KEY]) === candidate || latestAppVersion !== candidate) return;
        if (targets.size > 0) { checkedUpdateVersion = null; return; }
        // Commit a version-only marker before reload; failure means no reload.
        await chrome.storage.local.set({ [RELOAD_VERSION_KEY]: candidate });
        if (targets.size > 0) {
          // A navigation may create a target while the asynchronous marker
          // write is in flight. Roll back only this version marker, never URLs.
          await chrome.storage.local.set({ [RELOAD_VERSION_KEY]: normalizedVersion(saved[RELOAD_VERSION_KEY]) || "" });
          checkedUpdateVersion = null;
          return;
        }
        if (latestAppVersion !== candidate || compareVersions(candidate, runningVersion() || candidate) <= 0) return;
        chrome.runtime.reload();
      } catch (_) { /* A copied/unavailable folder stays manual; never retry a reload loop. */ }
    })();
    const checking = updateCheck;
    void checking.finally(() => {
      if (updateCheck === checking) updateCheck = null;
      if (latestAppVersion && latestAppVersion !== candidate) observeAppVersion(latestAppVersion);
    });
  }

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
      enabled, retryAttempt, retryAt,
      targets: [...targets].map(([tabId, entry]) => ({ tabId, targetUrl: entry.targetUrl, portalOrigin: entry.portalOrigin })),
      portalOrigins: [...portalOrigins].slice(-64)
    };
    const writing = sessionWrite.catch(() => {}).then(() => {
      if (!sessionReady) throw new Error("Der Browser-Sitzungszustand ist nicht verfügbar.");
      return chrome.storage.session.set({ [SESSION_KEY]: snapshot });
    });
    sessionWrite = writing;
    return writing;
  }

  async function loadSession() {
    try {
      if (chrome.storage.session.setAccessLevel) await chrome.storage.session.setAccessLevel({ accessLevel: "TRUSTED_CONTEXTS" });
      const saved = (await chrome.storage.session.get(SESSION_KEY))[SESSION_KEY];
      if (!saved || typeof saved !== "object") { sessionReady = true; return; }
      enabled = saved.enabled !== false;
      // v1.3.0's persisted requiresReconnect must never prevent a worker or
      // browser restart from establishing its own fresh native connection.
      retryAttempt = Number.isInteger(saved.retryAttempt) ? Math.max(retryAttempt, Math.min(RETRY_DELAYS.length, Math.max(0, saved.retryAttempt))) : retryAttempt;
      retryAt = Number.isFinite(saved.retryAt) && saved.retryAt > Date.now() && saved.retryAt <= Date.now() + 60000 ? saved.retryAt : 0;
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
      sessionReady = true;
    } catch (_) {
      requiresReconnect = true;
      connectionError = "Der Browser-Sitzungszustand ist nicht verfügbar. Browser Guard versucht es automatisch erneut.";
    }
  }
  const ready = loadSession();

  function syncRetryAlarm() {
    if (!chrome.alarms) return;
    const epoch = retryEpoch;
    const when = retryAt ? Math.max(retryAt, Date.now() + 30000) : 0;
    // Serialize clear/create so an old asynchronous clear cannot erase a new
    // recovery alarm. Chrome 120 requires at least 30 seconds for alarms.
    alarmWrite = alarmWrite.catch(() => {}).then(async () => {
      if (epoch !== retryEpoch) return;
      await chrome.alarms.clear(RETRY_ALARM);
      if (epoch === retryEpoch && when && !nativePort) await chrome.alarms.create(RETRY_ALARM, { when });
    }).catch(() => {});
  }

  function clearRetry() {
    retryEpoch++;
    clearTimeout(retryTimer);
    retryTimer = null;
    retryAt = 0;
    syncRetryAlarm();
  }

  function scheduleRetry() {
    clearRetry();
    const delay = RETRY_DELAYS[Math.min(retryAttempt, RETRY_DELAYS.length - 1)];
    retryAttempt = Math.min(retryAttempt + 1, RETRY_DELAYS.length);
    retryAt = Date.now() + delay;
    const epoch = retryEpoch;
    retryTimer = setTimeout(() => {
      if (epoch !== retryEpoch) return;
      retryTimer = null;
      void wakeConnection().catch(() => {});
    }, delay);
    syncRetryAlarm();
  }

  function failConnection(message, expectedPort = nativePort, expectedGeneration = generation, retry = true) {
    if (expectedGeneration !== generation || (expectedPort && expectedPort !== nativePort)) return;
    const old = nativePort;
    nativePort = null;
    generation++;
    confirmed = null;
    confirmedAt = 0;
    portalUrl = null;
    portalPending = null;
    statusPending = null;
    requiresReconnect = true;
    connectionError = message || "Die Windows-Verbindung fehlt. Browser Guard versucht es automatisch erneut.";
    clearTimeout(pollTimer);
    pollTimer = null;
    for (const item of pending.values()) { clearTimeout(item.timer); item.reject(new Error(connectionError)); }
    pending.clear();
    if (old) { try { old.disconnect(); } catch (_) { /* Already closed. */ } }
    if (retry) scheduleRetry();
    else clearRetry();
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
      requiresReconnect = false;
      retryAttempt = 0;
      clearRetry();
      observeAppVersion(reply.appVersion);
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
        failConnection("Die Windows-Komponente antwortet nicht. Die Verbindung wird automatisch erneut versucht.", port, requestGeneration);
      }, 10000);
      pending.set(id, { timer, reject, resolve: reply => {
        try { acceptStatus(reply, requestSequence, requestGeneration); resolve(reply); }
        catch (error) { reject(error); }
      } });
      try { port.postMessage({ id, command, browser: BROWSER }); }
      catch (_) { failConnection("Die Windows-Verbindung konnte nicht verwendet werden. Die Verbindung wird automatisch erneut versucht.", port, requestGeneration); }
    });
  }

  async function connect() {
    await ready;
    if (nativePort && confirmed) return;
    if (connectPending) return connectPending;
    connectPending = (async () => {
      clearRetry();
      requiresReconnect = false;
      connectionError = "";
      generation++;
      const attemptGeneration = generation;
      appliedSequence = 0;
      let port;
      try {
        if (!sessionReady) await loadSession();
        if (!sessionReady) throw new Error("Der Browser-Sitzungszustand ist nicht verfügbar.");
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
          if (port === nativePort) failConnection("Die Windows-Verbindung fehlt. Browser Guard versucht es automatisch erneut.", port, attemptGeneration);
          void ignored;
        });
        await nativeRequest("status");
        await saveSession();
        await reconcileTabs();
        schedulePoll();
      } catch (_) {
        // A synchronous connectNative error has no port yet. A failed request
        // may already have scheduled recovery, so only fail this generation once.
        if (generation === attemptGeneration) failConnection("Die Windows-Verbindung fehlt. Browser Guard versucht es automatisch erneut.", port, attemptGeneration);
      }
    })();
    const connecting = connectPending;
    try { await connecting; }
    finally { if (connectPending === connecting) connectPending = null; }
  }

  async function wakeConnection(force = false) {
    await ready;
    if (connectPending) return connectPending;
    if (nativePort) {
      if (!confirmed || Date.now() - confirmedAt > FRESH_MS) await refreshNativeStatus();
      return;
    }
    if (!force && retryAt > Date.now()) return;
    await connect();
  }

  function schedulePoll() {
    clearTimeout(pollTimer);
    if (!nativePort) return;
    const pollGeneration = generation;
    pollTimer = setTimeout(async () => {
      if (pollGeneration !== generation) return;
      await refreshStatus();
      if (pollGeneration === generation) schedulePoll();
    }, POLL_MS);
  }

  async function refreshNativeStatus() {
    if (!nativePort) return;
    if (statusPending) return statusPending;
    statusPending = (async () => {
      try { await nativeRequest("status"); }
      catch (_) { /* The failed native request already invalidates the connection. */ }
    })();
    const reading = statusPending;
    try { await reading; }
    finally { if (statusPending === reading) statusPending = null; }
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
    return sessionReady && enabled && !!nativePort && !!confirmed && confirmed.configured && confirmed.healthy && confirmed.protectedBrowser && confirmed.locked && Date.now() - confirmedAt <= FRESH_MS;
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
    const opening = portalPending;
    try { return await opening; }
    finally { if (portalPending === opening) portalPending = null; }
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
    if (!sessionReady || !nativePort || !confirmed || !confirmed.configured || !confirmed.healthy || Date.now() - confirmedAt > FRESH_MS) return;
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
    void ready.then(async () => {
      if (ownPortal(details.url)) { await wakeConnection(); return; }
      if (targets.has(details.tabId)) { targets.delete(details.tabId); void saveSession().catch(() => {}); }
      const url = webUrl(details.url);
      await wakeConnection();
      if (url && revisions.get(details.tabId) === revision) void queueTab(details.tabId, () => redirectTab(details.tabId, url.href, revision));
    }).catch(() => {});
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
      connecting: !!connectPending, retryAt: !connected && retryAt ? retryAt : null,
      appVersion: latestAppVersion, runningVersion: runningVersion(),
      updateAvailable: !!latestAppVersion && !!runningVersion() && compareVersions(latestAppVersion, runningVersion()) > 0,
      updateMessage,
      configured: connected && confirmed.configured, locked: connected && confirmed.locked,
      healthy: connected && confirmed.healthy, protectedBrowser: connected && confirmed.protectedBrowser,
      error: connectionError
    };
  }

  chrome.runtime.onMessage.addListener((message, sender, sendResponse) => {
    if (sender.id !== chrome.runtime.id || sender.url !== chrome.runtime.getURL("popup.html") || !message || typeof message.type !== "string") return false;
    (async () => {
      await ready;
      if (message.type === "bridge.status") { await wakeConnection(); return popupState(); }
      if (message.type === "bridge.reconnect") {
        if (nativePort) failConnection("", nativePort, generation, false);
        if (connectPending) await connectPending;
        await wakeConnection(true);
        return popupState();
      }
      if (message.type === "bridge.setEnabled" && typeof message.enabled === "boolean") {
        enabled = message.enabled;
        await saveSession();
        await wakeConnection();
        if (nativePort) await reconcileTabs();
        return popupState();
      }
      if (message.type === "bridge.openPortal") {
        await wakeConnection();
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

  // Register lifecycle handlers synchronously, before any storage/native await.
  chrome.runtime.onStartup.addListener(() => { void wakeConnection(true).catch(() => {}); });
  chrome.runtime.onInstalled.addListener(() => { void wakeConnection(true).catch(() => {}); });
  if (chrome.alarms) chrome.alarms.onAlarm.addListener(alarm => {
    if (alarm.name !== RETRY_ALARM) return;
    if (retryAt > Date.now()) { syncRetryAlarm(); return; }
    void wakeConnection().catch(() => {});
  });
  void wakeConnection(true).catch(() => {});
})();
