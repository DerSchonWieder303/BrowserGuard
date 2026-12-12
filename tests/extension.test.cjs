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
const extensionId = "phahcjjgebimejjgablkgidoahjmhfpb";
const popupUrl = `chrome-extension://${extensionId}/popup.html`;
const portal = "http://127.0.0.1:49152/#token=abcdefghijklmnopqrstuvwxyz0123456789ABCDEFG";
const portal2 = "http://127.0.0.1:49153/#token=ABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789abcdefg";
const flush = async (count = 30) => { for (let i = 0; i < count; i++) await new Promise(setImmediate); };

function event() {
  const listeners = [];
  return { addListener(fn) { listeners.push(fn); }, emit(...args) { return listeners.map(fn => fn(...args)); } };
}

async function harness(options = {}) {
  let now = 1000000;
  let timerId = 0;
  const timers = new Map();
  const before = event(), committed = event(), removed = event(), messages = event();
  const tabs = new Map((options.tabs || []).map(tab => [tab.id, { ...tab }]));
  const updates = [], nativeRequests = [], ports = [];
  const storage = options.storage || {};
  const host = { protocol:1, ok:true, configured:true, locked:true, healthy:true, protectedBrowser:true, portalUrl:portal, ...(options.host || {}) };
  let deferredPortal = null;
  const chrome = {
    runtime: {
      id:extensionId, lastError:undefined, onMessage:messages,
      getURL:file => `chrome-extension://${extensionId}/${file}`,
      connectNative(name) {
        assert.equal(name, "com.browserguard.bridge");
        const port = {
          onMessage:event(), onDisconnect:event(), disconnected:false,
          postMessage(request) {
            nativeRequests.push({ ...request });
            const deliver = () => queueMicrotask(() => { if (!port.disconnected) port.onMessage.emit({ ...host, id:request.id }); });
            if (request.command === "portal" && options.deferPortal) deferredPortal = deliver;
            else deliver();
          },
          disconnect() { if (!port.disconnected) { port.disconnected = true; port.onDisconnect.emit(); } }
        };
        ports.push(port);
        return port;
      },
      sendNativeMessage() { throw new Error("Persistent connectNative is required."); }
    },
    storage: { session: {
      async setAccessLevel(level) { assert.equal(level.accessLevel, "TRUSTED_CONTEXTS"); },
      async get(key) { return { [key]:storage[key] ? JSON.parse(JSON.stringify(storage[key])) : undefined }; },
      async set(value) { if (options.storageFailure) throw new Error("Storage unavailable"); Object.assign(storage, JSON.parse(JSON.stringify(value))); }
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
    setTimeout(fn, delay) { const id = ++timerId; timers.set(id, { fn, at:now + delay }); return id; },
    clearTimeout(id) { timers.delete(id); }
  }, { filename:"background.js" });
  await flush();
  return {
    host, tabs, updates, nativeRequests, ports, storage, timers,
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
    elapse(milliseconds) { now += milliseconds; },
    async tick(milliseconds = 3000) {
      now += milliseconds;
      for (let guard = 0; guard < 20; guard++) {
        const due = [...timers].filter(([, timer]) => timer.at <= now);
        if (!due.length) break;
        for (const [id, timer] of due) { if (timers.delete(id)) void timer.fn(); }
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
  assert.equal(manifest.version, "1.3.0");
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

test("service failure is not replaced with a PIN page and reconnect is manual", async () => {
  const h = await harness({host:{healthy:false},tabs:[{id:1,url:"https://example.test/"}]});
  assert.equal(h.updates.length, 0);
  assert.equal((await h.popup("bridge.status")).connected, false);
  h.host.healthy = true;
  h.navigate(1, "https://next.test/");
  await h.tick(60000);
  assert.equal(h.ports.length, 1);
  assert.equal(h.updates.length, 0);
  await h.popup("bridge.reconnect");
  await flush();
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

test("native disconnect invalidates the capability; explicit reconnect migrates only our PIN tabs", async () => {
  const h = await harness({tabs:[{id:1,url:"https://example.test/"}]});
  h.ports[0].disconnect();
  await flush();
  assert.equal((await h.popup("bridge.status")).connected, false);
  h.host.portalUrl = portal2;
  await h.tick(30000);
  assert.equal(h.ports.length, 1);
  await h.popup("bridge.reconnect");
  await flush();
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
