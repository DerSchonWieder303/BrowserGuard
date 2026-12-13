"use strict";
(() => {
  const byId = id => document.getElementById(id);
  const controls = { enabled:byId("enabled"), open:byId("open-portal"), reconnect:byId("reconnect"), feedback:byId("feedback") };
  let busy = false;
  let polling = false;
  let lastState = null;

  function feedback(message) { controls.feedback.textContent = message || ""; controls.feedback.hidden = !message; }
  function render(state) {
    lastState = state;
    const connected = state && state.ok && state.connected;
    let badge = "Verbindung fehlt", title = "Windows-Verbindung fehlt";
    let description = "Starten oder installieren Sie Browser Guard für Windows. Die Verbindung wird automatisch erneut versucht; „Erneut verbinden“ startet sofort einen Versuch.";
    let style = "error";
    if (state && state.connecting && !connected) { badge = "Verbindung wird hergestellt"; title = "Browser Guard verbindet sich"; description = "Die Windows-Komponente wird gestartet und der Schutzstatus geprüft."; }
    else if (!connected && state && state.retryAt > Date.now()) description = "Die Verbindung wird automatisch in Kürze erneut versucht. Mit „Erneut verbinden“ können Sie sofort einen Versuch starten.";
    else if (connected && !state.configured) { badge = "Einrichtung fehlt"; title = "Bitte zuerst einrichten"; description = "Legen Sie Ihre PIN in Browser Guard für Windows fest und wählen Sie diesen Browser aus."; }
    else if (connected && !state.protectedBrowser) { badge = "Browser nicht ausgewählt"; title = "Dieser Browser ist frei"; description = "Wählen Sie diesen Browser in der Windows-Anwendung aus, wenn Browser Guard ihn schützen soll."; style = "ready"; }
    else if (connected && state.healthy && state.locked) { badge = "Gesperrt"; title = "Bereit für Ihre PIN"; description = state.enabled ? "Gesperrte Webseiten öffnen automatisch Ihre lokale PIN-Seite." : "Die automatische PIN-Seite ist ausgeschaltet. Sie können die PIN-Seite hier öffnen."; style = "locked"; }
    else if (connected && state.healthy) { badge = "Freigegeben"; title = "Sie können weiterarbeiten"; description = "Ihre Browserfreigabe ist aktiv. Browser Guard für Windows verwaltet Dauer und erneute Sperre."; style = "ready"; }
    document.body.dataset.state = style;
    byId("status-badge").textContent = badge;
    byId("status-title").textContent = title;
    byId("status-description").textContent = description;
    controls.enabled.checked = !state || state.enabled !== false;
    controls.enabled.disabled = busy || !state || !state.ok;
    controls.open.disabled = busy || !connected || !state.configured || !state.healthy || !state.protectedBrowser;
    controls.reconnect.disabled = busy;
    const update = byId("extension-update");
    update.hidden = !state || !state.updateAvailable;
    update.textContent = state && state.updateAvailable ? state.updateMessage || "Bitte die Erweiterung aus dem aktualisierten Browser-Guard-Ordner neu laden." : "";
  }

  async function call(type, extra = {}) {
    const result = await chrome.runtime.sendMessage({ type, ...extra });
    if (!result || typeof result.ok !== "boolean") throw new Error("Die Erweiterung ist nicht erreichbar. Bitte laden Sie sie im Browser neu.");
    return result;
  }

  async function refresh() {
    if (busy || polling) return;
    polling = true;
    try { render(await call("bridge.status")); }
    catch (error) { render(null); feedback(error.message); }
    finally { polling = false; }
  }

  async function action(type, extra = {}) {
    if (busy) return;
    busy = true;
    feedback("");
    render(lastState);
    try {
      const result = await call(type, extra);
      if (!result.ok) feedback(result.error || "Die Aktion ist derzeit nicht verfügbar.");
      else { render(result); if (!result.connected && result.error) feedback(result.error); }
    } catch (error) { feedback(error.message); }
    finally { busy = false; await refresh(); }
  }

  controls.enabled.addEventListener("change", () => { void action("bridge.setEnabled", { enabled:controls.enabled.checked }); });
  controls.reconnect.addEventListener("click", () => { void action("bridge.reconnect"); });
  controls.open.addEventListener("click", () => { void action("bridge.openPortal"); });
  void refresh();
  setInterval(() => { if (!document.hidden) void refresh(); }, 1500);
})();
