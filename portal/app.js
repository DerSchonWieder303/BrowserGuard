"use strict";
(() => {
  const byId = id => document.getElementById(id);
  const elements = {
    badge: byId("status-label"), title: byId("status-title"), description: byId("status-description"),
    feedback: byId("feedback"), countdownPanel: byId("countdown-panel"), countdown: byId("countdown"),
    form: byId("unlock-form"), pin: byId("pin"), showPin: byId("show-pin"), durations: byId("duration-fieldset"),
    unlock: byId("unlock-button"), lock: byId("lock-button"), cooldown: byId("cooldown-message"), retry: byId("retry-button")
  };
  let token = "";
  let state = null;
  let statusPending = null;
  let actionBusy = false;
  let unauthorized = false;
  let expiryRefreshRequested = false;

  // The token never becomes a query parameter, cookie or persistent storage value.
  // Remove it before any fetch or navigation can expose it in browser history.
  try {
    token = new URLSearchParams(window.location.hash.slice(1)).get("token") || "";
    window.history.replaceState(null, "", window.location.pathname + window.location.search);
    if (!/^[A-Za-z0-9_-]{1,256}$/.test(token)) token = "";
  } catch (_) { token = ""; }

  function showFeedback(message, kind = "error") {
    elements.feedback.textContent = message || "";
    elements.feedback.dataset.kind = kind;
    elements.feedback.hidden = !message;
  }

  function dateValue(value) {
    if (typeof value !== "string") return null;
    const time = Date.parse(value);
    return Number.isFinite(time) ? time : null;
  }

  function normalizedState(value) {
    if (!value || typeof value !== "object" || typeof value.configured !== "boolean" || typeof value.locked !== "boolean" || typeof value.healthy !== "boolean") return null;
    const unlockMode = value.unlockMode == null ? "timed" : value.unlockMode;
    if (!["timed", "untilLock"].includes(unlockMode)) return null;
    const expiresAt = dateValue(value.expiresUtc);
    if (value.configured && value.healthy && !value.locked && unlockMode === "timed" && expiresAt === null) return null;
    return {
      configured: value.configured, locked: value.locked, healthy: value.healthy,
      unlockMode, expiresAt: unlockMode === "untilLock" ? null : expiresAt,
      cooldownUntil: dateValue(value.cooldownUntilUtc), message: typeof value.message === "string" ? value.message : ""
    };
  }

  function setHeading(kind, label, title, description) {
    document.body.dataset.state = kind;
    elements.badge.textContent = label;
    elements.title.textContent = title;
    elements.description.textContent = description;
  }

  function formatTime(seconds) {
    const remaining = Math.max(0, Math.ceil(seconds));
    return `${String(Math.floor(remaining / 60)).padStart(2, "0")}:${String(remaining % 60).padStart(2, "0")}`;
  }

  function render() {
    const now = Date.now();
    let remainingCooldown = 0;
    let ready = false;
    elements.countdownPanel.hidden = true;
    if (!state) {
      if (unauthorized) setHeading("error", "Seite abgelaufen", "Bitte erneut öffnen", "Öffnen Sie die PIN-Freigabeseite erneut über die Browser-Guard-Anwendung.");
      else setHeading("error", "Nicht verbunden", "Browser Guard nicht erreichbar", "Starten Sie die Browser-Guard-Anwendung und prüfen Sie die Verbindung erneut. Der Schutz ist derzeit nicht bestätigt.");
      elements.retry.hidden = unauthorized;
    } else if (!state.configured) {
      setHeading("waiting", "Einrichtung fehlt", "Noch nicht eingerichtet", "Legen Sie zuerst in der Browser-Guard-Anwendung eine PIN fest und wählen Sie Ihre Browser aus.");
      elements.retry.hidden = true;
    } else if (!state.healthy) {
      setHeading("error", "Schutz nicht bestätigt", "Bitte Schutz prüfen", state.message || "Browser Guard kann den Schutz momentan nicht bestätigen. Prüfen Sie die Windows-Anwendung.");
      elements.retry.hidden = false;
    } else if (state.locked) {
      setHeading("locked", "Gesperrt", "Bereit für Ihre Freigabe", "Der Internetzugriff der ausgewählten Browser ist gesperrt. Geben Sie ihn mit Ihrer PIN vorübergehend frei.");
      elements.retry.hidden = true;
      ready = true;
    } else if (state.unlockMode === "untilLock") {
      setHeading("unlocked", "Freigegeben", "Freigegeben bis zur Windows-Sperre", "Bleibt frei, bis Windows gesperrt oder die Sitzung beendet wird.");
      elements.retry.hidden = true;
      ready = true;
    } else if (state.expiresAt !== null && state.expiresAt > now) {
      setHeading("unlocked", "Freigegeben", "Sie können weiterarbeiten", "Die ausgewählten Browser sind vorübergehend freigegeben. Laden Sie bei Bedarf Ihre geöffneten Webseiten neu.");
      elements.countdownPanel.hidden = false;
      elements.countdown.textContent = formatTime((state.expiresAt - now) / 1000);
      elements.retry.hidden = true;
      ready = true;
    } else {
      setHeading("waiting", "Wird geprüft", "Freigabezeit abgelaufen", "Browser Guard prüft die erneute Sperre. Der Schutz ist erst nach der Bestätigung wieder aktiv.");
      elements.retry.hidden = false;
      if (!expiryRefreshRequested) {
        expiryRefreshRequested = true;
        void refreshStatus();
      }
    }
    if (state && state.cooldownUntil && state.cooldownUntil > now) remainingCooldown = Math.ceil((state.cooldownUntil - now) / 1000);
    elements.cooldown.hidden = remainingCooldown === 0;
    elements.cooldown.textContent = remainingCooldown ? `Nach mehreren Fehlversuchen: Bitte noch ${remainingCooldown} Sekunden warten.` : "";
    elements.pin.disabled = !ready || actionBusy || remainingCooldown > 0;
    elements.showPin.disabled = elements.pin.disabled;
    elements.durations.disabled = !ready || actionBusy || remainingCooldown > 0;
    elements.unlock.disabled = !ready || actionBusy || remainingCooldown > 0;
    // Locking is still useful when a connected service reports a protection error.
    elements.lock.disabled = !state || !state.configured || actionBusy;
    elements.retry.disabled = actionBusy || statusPending !== null;
    elements.unlock.firstChild.textContent = actionBusy ? "Bitte warten " : "Browser freigeben";
    elements.form.setAttribute("aria-busy", actionBusy ? "true" : "false");
  }

  async function request(path, body) {
    const controller = new AbortController();
    const timeout = window.setTimeout(() => controller.abort(), 10000);
    try {
      const options = {
        method: body === undefined ? "GET" : "POST", cache: "no-store", credentials: "omit", redirect: "error",
        referrerPolicy: "no-referrer", signal: controller.signal,
        headers: { "Accept": "application/json", "X-BrowserGuard-Token": token }
      };
      if (body !== undefined) {
        options.headers["Content-Type"] = "application/json";
        options.body = JSON.stringify(body);
      }
      const response = await fetch(path, options);
      if (response.status === 401 || response.status === 403) {
        unauthorized = true;
        token = "";
        throw new Error("Die Freigabeseite ist nicht mehr gültig. Bitte über Browser Guard erneut öffnen.");
      }
      const data = await response.json();
      if (!data || typeof data.ok !== "boolean") throw new Error("Browser Guard hat keine gültige Antwort gesendet. Bitte erneut versuchen.");
      if (!response.ok && data.ok) throw new Error("Die Verbindung zu Browser Guard konnte nicht bestätigt werden.");
      return data;
    } catch (error) {
      if (unauthorized) throw error;
      throw new Error("Browser Guard ist momentan nicht erreichbar. Bitte die Windows-Anwendung prüfen und erneut versuchen.");
    } finally { window.clearTimeout(timeout); }
  }

  function acceptState(data) {
    state = normalizedState(data.state);
    expiryRefreshRequested = false;
    if (!state) throw new Error(data.error || "Der Schutzstatus konnte nicht bestätigt werden.");
  }

  async function refreshStatus() {
    if (actionBusy || statusPending || !token || unauthorized) return;
    statusPending = (async () => {
      try {
        const data = await request("/api/status");
        acceptState(data);
        if (!data.ok) showFeedback(typeof data.error === "string" ? data.error : "Der Schutz konnte nicht bestätigt werden.");
      } catch (error) {
        state = null;
        showFeedback(error.message);
      } finally {
        statusPending = null;
        render();
      }
    })();
    await statusPending;
  }

  async function performAction(path, body) {
    if (actionBusy || !token || unauthorized) return;
    if (statusPending) await statusPending;
    if (!state || !state.configured) return;
    actionBusy = true;
    showFeedback("");
    render();
    try {
      const data = await request(path, body);
      acceptState(data);
      if (!data.ok) showFeedback(typeof data.error === "string" ? data.error : "Die Anfrage konnte nicht ausgeführt werden.");
      else {
        elements.pin.value = "";
        elements.pin.type = "password";
        elements.showPin.textContent = "Anzeigen";
        elements.showPin.setAttribute("aria-pressed", "false");
        if (path === "/api/unlock" && state.healthy && !state.locked && (state.unlockMode === "untilLock" || state.expiresAt > Date.now())) showFeedback(state.unlockMode === "untilLock" ? "Freigabe aktiv bis zur Windows-Sperre. Sie können jetzt in Ihren geöffneten Browser-Tabs weiterarbeiten." : "Freigabe aktiv. Sie können jetzt in Ihren geöffneten Browser-Tabs weiterarbeiten.", "success");
        else if (path === "/api/lock" && state.healthy && state.locked) showFeedback("Die ausgewählten Browser sind wieder gesperrt.", "success");
        else showFeedback(state.message || "Der angeforderte Schutzstatus konnte nicht bestätigt werden.");
      }
    } catch (error) {
      state = null;
      showFeedback(error.message);
    } finally {
      actionBusy = false;
      render();
    }
  }

  elements.form.addEventListener("submit", event => {
    event.preventDefault();
    if (actionBusy || elements.unlock.disabled) return;
    const pin = elements.pin.value;
    if (!/^[0-9]{6}$/.test(pin)) {
      showFeedback("Bitte Ihre sechsstellige PIN eingeben. Verwenden Sie nur die Ziffern 0 bis 9.");
      elements.pin.setAttribute("aria-invalid", "true");
      elements.pin.focus();
      return;
    }
    const selected = elements.form.querySelector('input[name="minutes"]:checked');
    const mode = selected && selected.value === "untilLock" ? "untilLock" : "timed";
    const minutes = mode === "untilLock" ? 0 : selected ? Number(selected.value) : 0;
    if (mode === "timed" && ![5, 15, 30, 60].includes(minutes)) {
      showFeedback("Bitte eine Freigabedauer auswählen.");
      return;
    }
    elements.pin.removeAttribute("aria-invalid");
    void performAction("/api/unlock", { pin, minutes, mode });
  });
  elements.pin.addEventListener("input", () => elements.pin.removeAttribute("aria-invalid"));
  elements.lock.addEventListener("click", () => { if (!elements.lock.disabled) void performAction("/api/lock", {}); });
  elements.retry.addEventListener("click", () => { void refreshStatus(); });
  elements.showPin.addEventListener("click", () => {
    const visible = elements.pin.type === "password";
    elements.pin.type = visible ? "text" : "password";
    elements.showPin.textContent = visible ? "Verbergen" : "Anzeigen";
    elements.showPin.setAttribute("aria-pressed", visible ? "true" : "false");
    elements.pin.focus();
  });

  if (window.top !== window.self || !["127.0.0.1", "localhost", "[::1]"].includes(window.location.hostname) || !token) {
    unauthorized = true;
    state = null;
    showFeedback("Bitte öffnen Sie die PIN-Freigabeseite über die Browser-Guard-Anwendung.");
    render();
    return;
  }
  void refreshStatus();
  window.setInterval(() => { if (!document.hidden && !actionBusy && !statusPending) void refreshStatus(); }, 3000);
  window.setInterval(() => { if (state) render(); }, 1000);
  document.addEventListener("visibilitychange", () => { if (!document.hidden) void refreshStatus(); });
  window.addEventListener("pagehide", () => { elements.pin.value = ""; });
})();
