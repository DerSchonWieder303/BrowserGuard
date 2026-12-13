"use strict";
const assert = require("node:assert/strict");
const fs = require("node:fs");
const path = require("node:path");
const vm = require("node:vm");
const crypto = require("node:crypto");
const test = require("node:test");

const root = path.join(__dirname, "..", "extension");
const source = fs.readFileSync(path.join(root, "background.js"), "utf8");
const manifest = JSON.parse(fs.readFileSync(path.join(root, "manifest.json"), "utf8"));
const productVersion = /public const string Version = "([0-9.]+)"/.exec(fs.readFileSync(path.join(root, "..", "ProductInfo.cs"), "utf8"))[1];
const extensionId = "phahcjjgebimejjgablkgidoahjmhfpb";
const popupUrl = `chrome-extension://${extensionId}/popup.html`;
const portal = "http://127.0.0.1:49152/#token=abcdefghijklmnopqrstuvwxyz0123456789ABCDEFG";
const portal2 = "http://127.0.0.1:49153/#token=ABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789abcdefg";
const flush = async (count = 30) => { for (let i = 0; i < count; i++) await new Promise(setImmediate); };

function event() {
  const listeners = [];
  return { listeners, addListener(fn) { listeners.push(fn); }, emit(...args) { return listeners.map(fn => fn(...args)); } };
}

async function harness(options = {}) {
  let now = 1000000;
  let timerId = 0;
  const timers = new Map();
  const alarms = new Map(), alarmCreates = [];
  const before = event(), committed = event(), removed = event(), messages = event(), startup = event(), installed = event(), alarmEvent = event();
  const tabs = new Map((options.tabs || []).map(tab => [tab.id, { ...tab }]));
  const updates = [], nativeRequests = [], ports = [];
  const fetches = [], reloads = [], localWrites = [];
  const localStorage = options.localStorage || {};
  const runningVersion = options.runningVersion || manifest.version;
  const pendingManifestFetches = [];
  const storageWrites = [];
  let storageGets = 0;
  const storage = options.storage || {};
  const host = { protocol:1, ok:true, configured:true, locked:true, healthy:true, protectedBrowser:true, portalUrl:portal, ...(options.host || {}) };
  let deferredPortal = null;
  const deferredStatuses = [];
  let connectionAttempts = 0;
  const chrome = {
    runtime: {
      id:extensionId, lastError:undefined, onMessage:messages, onStartup:startup, onInstalled:installed,
      getURL:file => `chrome-extension://${extensionId}/${file}`,
      getManifest() { return {...manifest,version:runningVersion}; },
      reload() { reloads.push({at:now,marker:localStorage.browserGuardReloadAttemptVersion}); },
      connectNative(name) {
        assert.equal(name, "com.browserguard.bridge");
        const attempt = ++connectionAttempts;
        if (attempt <= (options.connectThrows || 0)) throw new Error("Native host temporarily unavailable");
        const port = {
          onMessage:event(), onDisconnect:event(), disconnected:false, requests:[], attempt,
          postMessage(request) {
            nativeRequests.push({ ...request });
            port.requests.push({ ...request });
            if (attempt <= (options.disconnectConnections || 0)) { queueMicrotask(() => port.disconnect()); return; }
            if (attempt <= (options.silentConnections || 0)) return;
            const deliver = () => queueMicrotask(() => { if (!port.disconnected) port.onMessage.emit({ ...host, id:request.id }); });
            if (request.command === "portal" && options.deferPortal) deferredPortal = deliver;
            else if (request.command === "status" && options.deferStatus) deferredStatuses.push(deliver);
            else deliver();
          },
          disconnect() { if (!port.disconnected) { port.disconnected = true; port.onDisconnect.emit(); } }
        };
        ports.push(port);
        return port;
      },
      sendNativeMessage() { throw new Error("Persistent connectNative is required."); }
    },
    alarms: {
      onAlarm:alarmEvent,
      async create(name, info) {
        alarmCreates.push({ name, info:{...info}, createdAt:now });
        const requested = info.when === undefined ? now + (info.delayInMinutes || 0) * 60000 : info.when;
        // Chrome 120+ wakes alarms no sooner than 30 seconds; short retry timers
        // are independent and are intentionally not treated as durable wakeups.
        alarms.set(name, {name,scheduledTime:Math.max(now + 30000, requested),periodInMinutes:info.periodInMinutes});
      },
      async clear(name) { return alarms.delete(name); },
      async get(name) { const alarm = alarms.get(name); return alarm ? {...alarm} : undefined; },
      async getAll() { return [...alarms.values()].map(alarm => ({...alarm})); }
    },
    storage: { local: {
      async get(key) {
        if (options.localStorageFailure) throw new Error("Persistent marker storage unavailable");
        return typeof key === "string" ? {[key]:localStorage[key]} : {...localStorage};
      },
      async set(value) {
        if (options.localStorageFailure) throw new Error("Persistent marker storage unavailable");
        const snapshot = JSON.parse(JSON.stringify(value)); localWrites.push(snapshot); Object.assign(localStorage,snapshot);
      },
      async remove(keys) { for (const key of Array.isArray(keys) ? keys : [keys]) delete localStorage[key]; }
    }, session: {
      async setAccessLevel(level) { assert.equal(level.accessLevel, "TRUSTED_CONTEXTS"); },
      async get(key) {
        if (++storageGets <= (options.storageGetFailures || 0)) throw new Error("Session storage temporarily unavailable");
        return { [key]:storage[key] ? JSON.parse(JSON.stringify(storage[key])) : undefined };
      },
      async set(value) {
        if (options.storageFailure) throw new Error("Storage unavailable");
        const snapshot = JSON.parse(JSON.stringify(value)); storageWrites.push(snapshot); Object.assign(storage, snapshot);
      }
    } },
    webNavigation:{ onBeforeNavigate:before, onCommitted:committed },
    tabs: {
      onRemoved:removed,
      async get(id) { if (!tabs.has(id)) throw new Error("No tab"); return { ...tabs.get(id) }; },
      async query() { return [...tabs.values()].map(tab => ({ ...tab })); },
      async update(id, change) {
        const tab = tabs.get(id);
        if (!tab) throw new Error("No tab");
        updates.push({ id, url:change.url });
        tab.url = change.url;
        delete tab.pendingUrl;
        queueMicrotask(() => { before.emit({ tabId:id, frameId:0, url:change.url }); committed.emit({ tabId:id, frameId:0, url:change.url }); });
        return { ...tab };
      },
      async create(change) { const id = Math.max(0, ...tabs.keys()) + 1; tabs.set(id, { id, url:change.url }); return { id, url:change.url }; }
    }
  };
  class ClockDate extends Date { static now() { return now; } }
  vm.runInNewContext(source, {
    chrome, navigator:{userAgent:options.edge ? "Mozilla/5.0 Edg/158.0.0.0" : "Mozilla/5.0 Chrome/158.0.0.0"},
    URL, Date:ClockDate, console,
    fetch(url, info) {
      fetches.push({url,info});
      assert.equal(url, `chrome-extension://${extensionId}/manifest.json`, "only the installed extension's own manifest may be fetched");
      assert.equal(info && info.cache, "no-store", "manifest update check must bypass the resource cache");
      if (options.fetchFailure) return Promise.reject(new Error("Manifest read failed"));
      const version = options.diskVersion === undefined ? runningVersion : options.diskVersion;
      const response = {ok:!options.diskMissing,status:options.diskMissing?404:200,json:async()=>({manifest_version:3,version})};
      if (options.deferManifestFetch) return new Promise(resolve => pendingManifestFetches.push(() => resolve(response)));
      return Promise.resolve(response);
    },
    setTimeout(fn, delay) { const id = ++timerId; timers.set(id, { fn, at:now + delay }); return id; },
    clearTimeout(id) { timers.delete(id); }
  }, { filename:"background.js" });
  const listenersAtEvaluation = {startup:startup.listeners.length,installed:installed.listeners.length,alarm:alarmEvent.listeners.length};
  await flush();
  return {
    host, tabs, updates, nativeRequests, ports, storage, timers, alarms, alarmCreates, listenersAtEvaluation, storageWrites,
    fetches, reloads, localWrites, localStorage,
    get storageGets() { return storageGets; },
    get connectionAttempts() { return connectionAttempts; },
    startup, installed, alarmEvent,
    navigate(id, url, frameId = 0) {
      if (frameId === 0) { const tab = tabs.get(id) || { id }; tab.url = url; delete tab.pendingUrl; tabs.set(id, tab); }
      before.emit({ tabId:id, frameId, url });
    },
    async popup(type, extra = {}) {
      return new Promise((resolve, reject) => {
        const values = messages.emit({ type, ...extra }, { id:extensionId, url:popupUrl }, resolve);
        if (!values.includes(true)) reject(new Error("Popup message not accepted"));
      });
    },
    untrustedMessage(message) { return messages.emit(message, { id:extensionId, url:"https://evil.test/" }, () => { throw new Error("Untrusted message answered"); }); },
    releasePortal() { options.deferPortal = false; if (deferredPortal) { const deliver = deferredPortal; deferredPortal = null; deliver(); } },
    releaseStatus() { options.deferStatus = false; for (const deliver of deferredStatuses.splice(0)) deliver(); },
    releaseManifest() { options.deferManifestFetch = false; for (const deliver of pendingManifestFetches.splice(0)) deliver(); },
    setDiskVersion(value) { options.diskVersion = value; },
    elapse(milliseconds) { now += milliseconds; },
    async tick(milliseconds = 3000) {
      now += milliseconds;
      for (let guard = 0; guard < 20; guard++) {
        const due = [...timers].filter(([, timer]) => timer.at <= now);
        const dueAlarms = [...alarms].filter(([, alarm]) => alarm.scheduledTime <= now);
        if (!due.length && !dueAlarms.length) break;
        for (const [id, timer] of due) { if (timers.delete(id)) void timer.fn(); }
        for (const [name, alarm] of dueAlarms) {
          if (!alarms.delete(name)) continue;
          if (alarm.periodInMinutes) alarms.set(name,{...alarm,scheduledTime:now + Math.max(0.5,alarm.periodInMinutes) * 60000});
          alarmEvent.emit({...alarm});
        }
        await flush();
      }
      await flush();
    }
  };
}

test("manifest has the stable native-messaging identity and no web content scripts", () => {
  const digest = crypto.createHash("sha256").update(Buffer.from(manifest.key, "base64")).digest().subarray(0, 16).toString("hex");
  const id = [...digest].map(char => String.fromCharCode(97 + parseInt(char, 16))).join("");
  assert.equal(id, extensionId);
  assert.equal(manifest.version, productVersion);
  assert.equal(manifest.manifest_version, 3);
  assert.ok(manifest.permissions.includes("nativeMessaging"));
  assert.equal(manifest.content_scripts, undefined);
  assert.equal(manifest.externally_connectable, undefined);
  assert.equal(manifest.host_permissions, undefined);
});

test("confirmed locked browser redirects through one persistent native port without disclosing target URLs", async () => {
  const h = await harness({ edge:true, tabs:[{id:1,url:"https://example.test/a?x=1#section"}] });
  assert.equal(h.ports.length, 1);
  assert.deepEqual(h.updates, [{id:1,url:portal}]);
  assert.ok(h.nativeRequests.every(request => request.browser === "edge" && typeof request.id === "string" && ["status","portal"].includes(request.command)));
  assert.ok(h.nativeRequests.every(request => !JSON.stringify(request).includes("example.test")));
  assert.equal(h.ports[0].disconnected, false);
  assert.equal(JSON.stringify(h.storage).includes("#token="), false);
});

test("unlocked, unconfigured, or unselected browser is never redirected", async () => {
  for (const host of [{locked:false}, {configured:false}, {protectedBrowser:false}]) {
    const h = await harness({host,tabs:[{id:1,url:"https://example.test/"}]});
    assert.equal(h.updates.length, 0);
  }
});

test("service failure leaves tabs alone until a bounded automatic retry succeeds", async () => {
  const h = await harness({host:{healthy:false},tabs:[{id:1,url:"https://example.test/"}]});
  assert.equal(h.updates.length, 0);
  assert.equal((await h.popup("bridge.status")).connected, false);
  h.host.healthy = true;
  h.navigate(1, "https://next.test/");
  await h.tick(4999);
  assert.equal(h.ports.length, 1);
  assert.equal(h.updates.length, 0);
  await h.tick(1);
  assert.equal(h.ports.length, 2);
  assert.equal(h.updates.at(-1).url, portal);
});

test("an invalid native portal address is rejected before navigation", async () => {
  for (const portalUrl of ["https://evil.test/#token=abcdefghijklmnopqrstuvwxyz", "http://localhost:49152/#token=abcdefghijklmnopqrstuvwxyz", "http://127.0.0.1:49152/path#token=abcdefghijklmnopqrstuvwxyz", "http://127.0.0.1:49152/?target=evil#token=abcdefghijklmnopqrstuvwxyz", "http://user:pass@127.0.0.1:49152/#token=abcdefghijklmnopqrstuvwxyz", "javascript:alert(1)"]) {
    const h = await harness({host:{portalUrl},tabs:[{id:1,url:"https://example.test/"}]});
    assert.equal(h.updates.length, 0);
    assert.equal((await h.popup("bridge.status")).connected, false);
  }
});

test("unrelated localhost applications and other paths on the portal origin are not blanket exempted", async () => {
  const h = await harness({tabs:[{id:1,url:"http://127.0.0.1:3000/app"},{id:2,url:"http://localhost:8080/"},{id:3,url:"http://127.0.0.1:49152/other"}]});
  assert.equal(h.updates.length, 3);
  assert.ok(h.updates.every(update => update.url === portal));
});

test("credentials, non-web schemes, and child-frame navigation are ignored", async () => {
  const h = await harness({tabs:[{id:1,url:"https://user:pass@example.test/"},{id:2,url:"chrome://settings/"},{id:3,url:"file:///C:/test.html"}]});
  assert.equal(h.updates.length, 0);
  h.navigate(2, "https://frame.test/", 4);
  await flush();
  assert.equal(h.updates.length, 0);
});

test("unlock restores several original web URLs only from this host's exact PIN page", async () => {
  const h = await harness({tabs:[{id:1,url:"https://one.test/a#hash"},{id:2,url:"https://two.test/b?x=1"},{id:3,url:"https://three.test/"}]});
  h.tabs.get(1).url = "http://127.0.0.1:49152/"; // Portal removes its capability fragment itself.
  h.navigate(3, "chrome://settings/");
  await flush();
  h.host.locked = false;
  await h.tick();
  assert.equal(h.tabs.get(1).url, "https://one.test/a#hash");
  assert.equal(h.tabs.get(2).url, "https://two.test/b?x=1");
  assert.equal(h.tabs.get(3).url, "chrome://settings/");
  assert.equal(h.storage.browserGuardBridgeSession.targets.length, 0);
});

test("Windows relock polling redirects already-open tabs", async () => {
  const h = await harness({host:{locked:false},tabs:[{id:1,url:"https://example.test/"}]});
  h.host.locked = true;
  await h.tick();
  assert.deepEqual(h.updates, [{id:1,url:portal}]);
});

test("switch disables automatic navigation without disabling the native connection or firewall", async () => {
  const h = await harness({host:{locked:false},tabs:[{id:1,url:"https://example.test/"}]});
  await h.popup("bridge.setEnabled", {enabled:false});
  h.host.locked = true;
  await h.tick();
  assert.equal(h.updates.length, 0);
  assert.equal(h.ports[0].disconnected, false);
  await h.popup("bridge.setEnabled", {enabled:true});
  await flush();
  assert.equal(h.updates.at(-1).url, portal);
  assert.ok(h.nativeRequests.every(request => ["status","portal"].includes(request.command)));
});

test("native disconnect invalidates the capability; automatic recovery migrates only our PIN tabs", async () => {
  const h = await harness({tabs:[{id:1,url:"https://example.test/"}]});
  h.ports[0].disconnect();
  await flush();
  assert.equal((await h.popup("bridge.status")).connected, false);
  h.host.portalUrl = portal2;
  await h.tick(4999);
  assert.equal(h.ports.length, 1);
  await h.tick(1);
  assert.equal(h.ports.length, 2);
  assert.equal(h.tabs.get(1).url, portal2);
  h.host.locked = false;
  await h.tick();
  assert.equal(h.tabs.get(1).url, "https://example.test/");
});

test("worker restart recovers originals from storage.session and acquires a fresh capability", async () => {
  const old = await harness({tabs:[{id:1,url:"https://example.test/original"}]});
  const h = await harness({storage:old.storage,tabs:[...old.tabs.values()],host:{portalUrl:portal2}});
  assert.equal(h.tabs.get(1).url, portal2);
  assert.equal(JSON.stringify(h.storage).includes("#token="), false);
  h.host.locked = false;
  await h.tick();
  assert.equal(h.tabs.get(1).url, "https://example.test/original");
});

test("reconnect while already unlocked restores saved targets without reusing a dead capability", async () => {
  const h = await harness({tabs:[{id:1,url:"https://example.test/"}]});
  h.ports[0].disconnect();
  await flush();
  h.host.locked = false;
  h.host.portalUrl = portal2;
  await h.popup("bridge.reconnect");
  await flush();
  assert.equal(h.tabs.get(1).url, "https://example.test/");
  assert.equal(h.updates.filter(update => update.url === portal2).length, 0);
});

test("a manually opened app capability is never stored as an original target", async () => {
  const manual = "http://127.0.0.1:49999/#token=manualApplicationCapability0123456789ABCDEFG";
  const h = await harness({tabs:[{id:1,url:manual}]});
  assert.equal(h.tabs.get(1).url, portal);
  assert.equal(JSON.stringify(h.storage).includes("manualApplicationCapability"), false);
  h.host.locked = false;
  await h.tick();
  assert.equal(h.updates.filter(update => update.url === manual).length, 0);
});

test("a later user navigation wins while the portal request is pending", async () => {
  const h = await harness({deferPortal:true,tabs:[{id:1,url:"https://first.test/"}]});
  h.navigate(1, "https://second.test/");
  await flush();
  h.releasePortal();
  await flush(50);
  assert.deepEqual(h.updates, [{id:1,url:portal}]);
  h.host.locked = false;
  await h.tick();
  assert.equal(h.tabs.get(1).url, "https://second.test/");
});

test("a delayed poll refreshes native status without deadlocking the current tab queue", async () => {
  const h = await harness({host:{locked:false},tabs:[{id:1,url:"https://first.test/"}]});
  h.host.locked = true;
  h.elapse(7000);
  h.navigate(1, "https://next.test/");
  await flush(50);
  assert.equal(h.tabs.get(1).url, portal);
  assert.ok(h.nativeRequests.filter(request => request.command === "status").length >= 2);
});

test("storage failure leaves original tabs untouched", async () => {
  const h = await harness({storageFailure:true,tabs:[{id:1,url:"https://example.test/"}]});
  assert.equal(h.updates.length, 0);
});

test("unexpected native protocol fails closed and external pages cannot send popup commands", async () => {
  const h = await harness({host:{protocol:2},tabs:[{id:1,url:"https://example.test/"}]});
  assert.equal(h.updates.length, 0);
  assert.equal((await h.popup("bridge.status")).connected, false);
  const count = h.nativeRequests.length;
  assert.deepEqual(h.untrustedMessage({type:"bridge.openPortal"}), [false]);
  assert.equal(h.nativeRequests.length, count);
});

test("startup and installation listeners wake the native bridge without opening duplicate ports", async () => {
  const h = await harness({disconnectConnections:1,tabs:[{id:1,url:"https://startup.test/"}]});
  assert.ok(h.listenersAtEvaluation.startup > 0, "onStartup must be registered synchronously");
  assert.ok(h.listenersAtEvaluation.installed > 0, "onInstalled must be registered synchronously");
  assert.equal(h.ports.length, 1);
  assert.equal((await h.popup("bridge.status")).connected, false);
  h.startup.emit();
  await flush(50);
  assert.equal(h.ports.length, 2, "browser startup explicitly retries an interrupted bootstrap");
  assert.equal(h.tabs.get(1).url, portal);
  h.startup.emit(); h.installed.emit({reason:"update"}); h.alarmEvent.emit({name:"browserGuardBridgeReconnect"});
  await flush(50);
  assert.equal(h.ports.length, 2, "several wake events preserve the current healthy native port");
});

test("temporary native startup exceptions and immediate host exits recover without manual reload", async () => {
  for (const failure of [{connectThrows:1},{disconnectConnections:1}]) {
    const h = await harness({...failure,tabs:[{id:1,url:"https://bootstrap.test/"}]});
    assert.equal(h.connectionAttempts, 1);
    assert.equal(h.updates.length, 0, "offline bootstrap never redirects");
    await h.tick(5000);
    assert.equal(h.connectionAttempts, 2);
    assert.equal((await h.popup("bridge.status")).connected, true);
    assert.equal(h.tabs.get(1).url, portal);
  }
});

test("a failed native handshake timeout is retried and does not leave bootstrap pending forever", async () => {
  const h = await harness({silentConnections:1,tabs:[{id:1,url:"https://handshake.test/"}]});
  assert.equal(h.connectionAttempts, 1);
  await h.tick(10000);
  assert.equal(h.ports[0].disconnected, true);
  assert.equal(h.updates.length, 0);
  await h.tick(5000);
  assert.equal(h.connectionAttempts, 2);
  assert.equal((await h.popup("bridge.status")).connected, true);
  assert.equal(h.tabs.get(1).url, portal);
});

test("persisted requiresReconnect cannot permanently disable a newly awakened worker", async () => {
  const old = await harness({tabs:[{id:1,url:"https://resume.test/original"}]});
  old.storage.browserGuardBridgeSession.requiresReconnect = true;
  old.storage.browserGuardBridgeSession.retryAttempt = 3;
  old.storage.browserGuardBridgeSession.retryAt = 1060000; // A prior worker's backoff must not suppress a fresh bootstrap.
  const h = await harness({storage:old.storage,tabs:[...old.tabs.values()],host:{portalUrl:portal2}});
  assert.equal(h.connectionAttempts, 1, "worker bootstrap must attempt a new native connection despite persisted failure state");
  assert.equal((await h.popup("bridge.status")).connected, true);
  assert.equal(h.tabs.get(1).url, portal2);
  assert.equal(JSON.stringify(h.storage).includes("#token="), false);
  h.host.locked = false; await h.tick();
  assert.equal(h.tabs.get(1).url, "https://resume.test/original");
});

test("a durable Chrome alarm retries when short timers are lost during suspension", async () => {
  const h = await harness({disconnectConnections:1,tabs:[{id:1,url:"https://alarm.test/"}]});
  assert.ok(h.listenersAtEvaluation.alarm > 0, "alarm handler must be registered at worker evaluation");
  assert.ok(h.alarms.size > 0, "offline state needs a durable retry alarm");
  for (const created of h.alarmCreates) {
    const requestedDelay = created.info.when === undefined ? created.info.delayInMinutes * 60000 : created.info.when - created.createdAt;
    assert.ok(requestedDelay >= 30000, "Chrome 120 alarm fallback must respect its 30-second minimum");
  }
  h.timers.clear(); // Simulate worker suspension dropping ordinary JS timers.
  await h.tick(30000);
  assert.equal(h.connectionAttempts, 2);
  assert.equal((await h.popup("bridge.status")).connected, true);
  assert.equal(h.tabs.get(1).url, portal);
});

test("overlapping wakeups and stale old-port callbacks cannot replace or invalidate a new handshake", async () => {
  const h = await harness({disconnectConnections:1,deferStatus:true,tabs:[{id:1,url:"https://race.test/"}]});
  const old = h.ports[0];
  h.startup.emit(); h.installed.emit({reason:"update"});
  h.navigate(1, "https://race.test/next");
  h.alarmEvent.emit({name:"browserGuardBridgeReconnect"});
  await flush(50);
  assert.equal(h.ports.length, 2, "all wakeups share one in-flight connection");
  const current = h.ports[1];
  const request = current.requests.find(request => request.command === "status");
  assert.ok(request, "new handshake is waiting for status");
  old.onMessage.emit({...h.host,id:request.id,protocol:2,healthy:false});
  old.onDisconnect.emit();
  await flush();
  assert.equal(current.disconnected, false, "callbacks from the former port cannot close the new port");
  h.releaseStatus(); await flush(50);
  assert.equal((await h.popup("bridge.status")).connected, true);
  assert.equal(h.tabs.get(1).url, portal);
  h.startup.emit(); h.alarmEvent.emit({name:"browserGuardBridgeReconnect"});
  await h.tick(60000);
  assert.equal(h.ports.length, 2);
  assert.equal(h.ports.filter(port => !port.disconnected).length, 1);
});

test("automatic recovery preserves a disabled redirect switch across worker restarts", async () => {
  const storage = {browserGuardBridgeSession:{enabled:false,requiresReconnect:true,targets:[],portalOrigins:[]}};
  const h = await harness({storage,disconnectConnections:1,tabs:[{id:1,url:"https://disabled.test/"}]});
  await h.tick(5000);
  const state = await h.popup("bridge.status");
  assert.equal(state.connected, true);
  assert.equal(state.enabled, false);
  h.navigate(1, "https://disabled.test/next"); await flush();
  assert.equal(h.updates.length, 0, "connecting the host must not turn redirecting back on");
  await h.popup("bridge.setEnabled",{enabled:true}); await flush();
  assert.equal(h.tabs.get(1).url, portal);
});

test("offline retry backs off to sixty seconds and navigation cannot create a reconnect storm", async () => {
  const h = await harness({disconnectConnections:Infinity,tabs:[{id:1,url:"https://offline.test/"}]});
  for (let i = 0; i < 20; i++) h.navigate(1, `https://offline.test/${i}`);
  await flush(50);
  assert.equal(h.connectionAttempts, 1, "offline navigations respect the retry deadline");
  let expectedAttempts = 1;
  for (const delay of [5000,15000,30000,60000,60000]) {
    await h.tick(delay - 1);
    assert.equal(h.connectionAttempts, expectedAttempts, "retry may not fire early");
    await h.tick(1);
    expectedAttempts++;
    assert.equal(h.connectionAttempts, expectedAttempts, "timer and alarm yield only one retry attempt");
    assert.equal(h.updates.length, 0);
  }
});

test("temporary session-read failure never overwrites saved original targets and recovers without reload", async () => {
  const storage = {browserGuardBridgeSession:{
    enabled:true,requiresReconnect:true,
    targets:[{tabId:1,targetUrl:"https://saved.test/original",portalOrigin:"http://127.0.0.1:49152"}],
    portalOrigins:["http://127.0.0.1:49152"]
  }};
  const h = await harness({storage,storageGetFailures:2,tabs:[{id:1,url:"http://127.0.0.1:49152/"}],host:{portalUrl:portal2}});
  assert.equal(h.storageGets, 2);
  assert.equal(h.connectionAttempts, 0, "native setup waits until saved session state can be read");
  assert.equal(h.storageWrites.length, 0, "unread state must never be replaced by an empty snapshot");
  assert.equal(h.updates.length, 0);
  await h.tick(5000);
  assert.ok(h.storageGets >= 3);
  assert.equal((await h.popup("bridge.status")).connected, true);
  assert.equal(h.tabs.get(1).url, portal2);
  assert.equal(JSON.stringify(h.storage).includes("#token="), false);
  h.host.locked = false; await h.tick();
  assert.equal(h.tabs.get(1).url, "https://saved.test/original");
});

test("a matching newer on-disk manifest reloads once after saving a durable version marker", async () => {
  for (const [runningVersion,appVersion] of [["1.3.1","1.4.0"],["1.9.9","1.10.0"]]) {
    const h = await harness({runningVersion,diskVersion:appVersion,host:{appVersion},tabs:[{id:1,url:"chrome://settings/"}]});
    await flush(50);
    assert.equal(h.fetches.length, 1);
    assert.equal(h.reloads.length, 1);
    assert.equal(h.reloads[0].marker, appVersion, "the reload guard must be committed before runtime.reload()");
    assert.equal(h.localStorage.browserGuardReloadAttemptVersion, appVersion);
    for (let i = 0; i < 4; i++) await h.tick();
    h.startup.emit(); h.installed.emit({reason:"update"}); await flush();
    assert.equal(h.reloads.length, 1);
    assert.equal(h.fetches.length, 1, "one version check per worker/version avoids loops");
  }
});

test("missing, malformed, equal, and older native app versions never reload the extension", async () => {
  for (const appVersion of [undefined,null,"","1.3.1","1.2.9","garbage","v1.4.0","1.4.0-beta","99999999999999999.0.0"]) {
    const h = await harness({runningVersion:"1.3.1",diskVersion:"1.4.0",host:{appVersion}});
    await h.tick();
    assert.equal(h.reloads.length, 0, `unexpected appVersion: ${appVersion}`);
    assert.equal(h.fetches.length, 0, "an optional version field is not a trusted reload command");
    assert.equal((await h.popup("bridge.status")).connected, true, "legacy native hosts remain compatible");
  }
});

test("a wrong extension folder, unreadable manifest, or mismatching version cannot trigger reload loops", async () => {
  for (const failure of [{diskVersion:"1.3.1"},{diskVersion:"1.4.1"},{diskVersion:"bad"},{diskMissing:true},{fetchFailure:true}]) {
    const h = await harness({runningVersion:"1.3.1",host:{appVersion:"1.4.0"},...failure});
    for (let i = 0; i < 5; i++) await h.tick();
    assert.equal(h.reloads.length, 0);
    assert.equal(h.fetches.length, 1, "a mismatch is reported without fetching forever");
    assert.equal(h.localWrites.length, 0, "failed validation may not consume the durable reload marker");
    assert.equal((await h.popup("bridge.status")).connected, true);
  }
});

test("a persisted reload-attempt marker prevents a repeated reload after worker restart", async () => {
  const first = await harness({runningVersion:"1.3.1",diskVersion:"1.4.0",host:{appVersion:"1.4.0"}});
  assert.equal(first.reloads.length, 1);
  const h = await harness({runningVersion:"1.3.1",diskVersion:"1.4.0",host:{appVersion:"1.4.0"},localStorage:first.localStorage});
  await h.tick(60000);
  assert.equal(h.reloads.length, 0, "a failed browser reload may not recursively reload the same version");
  assert.equal(h.localStorage.browserGuardReloadAttemptVersion, "1.4.0");
});

test("the extension never reloads if its persistent loop-prevention marker cannot be saved", async () => {
  const h = await harness({runningVersion:"1.3.1",diskVersion:"1.4.0",host:{appVersion:"1.4.0"},localStorageFailure:true});
  await h.tick(30000);
  assert.equal(h.reloads.length, 0);
  assert.equal(h.localWrites.length, 0);
  assert.equal((await h.popup("bridge.status")).connected, true);
});

test("a stale manifest response cannot reload an earlier app version after a newer handshake", async () => {
  const h = await harness({runningVersion:"1.3.1",diskVersion:"1.4.0",host:{appVersion:"1.4.0"},deferManifestFetch:true});
  assert.equal(h.fetches.length, 1);
  h.host.appVersion = "1.4.1"; h.setDiskVersion("1.4.1");
  await h.tick();
  h.releaseManifest(); await flush(50);
  assert.ok(h.reloads.every(reload => reload.marker !== "1.4.0"), "outdated fetch completion may not request a stale reload");
  await h.tick(); await flush(50);
  assert.equal(h.reloads.length, 1);
  assert.equal(h.reloads[0].marker, "1.4.1");
});

test("automatic extension reload waits until PIN tabs have restored their original URLs", async () => {
  const h = await harness({runningVersion:"1.3.1",diskVersion:"1.4.0",tabs:[
    {id:1,url:"https://pending-one.test/private?x=1#section"},
    {id:2,url:"https://pending-two.test/work"}
  ]});
  assert.ok([...h.tabs.values()].every(tab => tab.url === portal));
  assert.equal(h.storage.browserGuardBridgeSession.targets.length, 2);
  h.host.appVersion = "1.4.0";
  await h.tick();
  assert.equal(h.reloads.length, 0, "reloading while a PIN page owns original targets would clear their session storage");
  assert.equal(h.localWrites.length, 0, "a deferred reload must not consume its durable attempt marker");
  assert.equal(h.storage.browserGuardBridgeSession.targets.length, 2);
  h.host.locked = false;
  await h.tick();
  assert.equal(h.tabs.get(1).url, "https://pending-one.test/private?x=1#section");
  assert.equal(h.tabs.get(2).url, "https://pending-two.test/work");
  assert.equal(h.storage.browserGuardBridgeSession.targets.length, 0);
  assert.equal(h.reloads.length, 0, "complete target reconciliation before considering reload on the next poll");
  await h.tick();
  assert.equal(h.reloads.length, 1);
  assert.equal(h.reloads[0].marker, "1.4.0");
  const durable = JSON.stringify(h.localStorage);
  assert.equal(durable.includes("pending-one.test") || durable.includes("pending-two.test") || durable.includes("#token="), false,
    "original URLs and portal capabilities must remain absent from persistent storage");
});
