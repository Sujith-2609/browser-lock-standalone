importScripts("auth.js");

const GATE = chrome.runtime.getURL("lock.html");
const IDLE_SECONDS = 60;
const ALLOW = 10;

let unlocked = false;
let generation = 0;
let queue = Promise.resolve();
let windows;
let windowUpdates = Promise.resolve();
const restoring = new Map();

function serial(job) {
  const result = queue.then(job);
  queue = result.catch(error => console.warn("Browser Lock:", error.message));
  return result;
}
function isGate(url = "") {
  return url === GATE || url.startsWith(GATE + "#");
}
function isWeb(url = "") {
  return /^https?:\/\//i.test(url);
}
function isStart(url = "") {
  return ["chrome://newtab/", "chrome://new-tab-page/", "about:newtab", "about:blank"].includes(url);
}
async function destination(url) {
  const target = url.slice(GATE.length + 1);
  if (isWeb(target)) return target;
  if (/^tab-[0-9a-f-]{36}$/.test(target)) {
    const saved = (await chrome.storage.local.get(target))[target];
    if (isWeb(saved?.url)) return saved.url;
  }
  return "chrome://newtab/";
}

// Ignore a tab that disappeared during the transition. Retry transient tab-strip locks.
async function navigate(id, url, stillRelevant) {
  for (let attempt = 0; attempt < 4 && stillRelevant(); attempt++) {
    try { await chrome.tabs.update(id, {url}); return; }
    catch (error) {
      if (/No tab|Invalid tab|closed/i.test(error.message)) return;
      if (attempt === 3) throw error;
      await new Promise(resolve => setTimeout(resolve, 150 * (attempt + 1)));
    }
  }
}
async function park(tab) {
  if (unlocked || tab.incognito) return;
  if (isWeb(tab.url)) {
    // An existing page can prompt before leaving. Conceal it while Chrome navigates.
    chrome.tabs.sendMessage(tab.id, {notice:"cover"}, {frameId:0}).catch(() => {});
  }
  const pending = tab.pendingUrl;
  if (isGate(pending)) return;
  const url = pending || tab.url || "";
  if (isWeb(url) || isStart(url)) {
    await navigate(tab.id, isWeb(url) ? GATE + "#" + url : GATE, () => !unlocked);
  }
}
async function sweep(action) {
  const tabs = await chrome.tabs.query({});
  const results = await Promise.allSettled(tabs.map(action));
  for (const result of results) if (result.status === "rejected") console.warn(result.reason.message);
}

function lockNow() {
  generation++;
  unlocked = false;
  withCredentials(cancelEnrollment).catch(console.error);
  return serial(async () => {
    unlocked = false;
    await chrome.declarativeNetRequest.updateSessionRules({removeRuleIds:[ALLOW]});
    await sweep(park);

    // Also hide enrollment secrets if an already-locked computer is left unattended.
    await chrome.runtime.sendMessage({notice:"clear-inputs"}).catch(() => {});
  });
}

async function unlock(proof) {
  const start = generation;
  await withCredentials(() => verify(proof.method, proof.value));
  return serial(async () => {
    const valid = () => start === generation;
    if (!valid() || await chrome.idle.queryState(IDLE_SECONDS) !== "active") {
      throw new Error("The computer locked or was idle. Try unlocking again.");
    }
    if (!valid()) throw new Error("The lock state changed. Try again.");
    await chrome.declarativeNetRequest.updateSessionRules({
      removeRuleIds:[ALLOW],
      addRules:[{id:ALLOW, priority:10, action:{type:"allow"},
        condition:{regexFilter:"^https?://", resourceTypes:["main_frame"]}}]
    });
    if (!valid()) {
      await chrome.declarativeNetRequest.updateSessionRules({removeRuleIds:[ALLOW]});
      throw new Error("The computer locked again.");
    }
    unlocked = true;

    await sweep(async tab => {
      const url = tab.pendingUrl || tab.url || "";
      if (!tab.incognito && isWeb(url)) {
        chrome.tabs.sendMessage(tab.id, {notice:"check-access"}, {frameId:0}).catch(() => {});
      }
      if (!tab.incognito && isGate(url)) {
        const target = await destination(url);
        const key = url.slice(GATE.length + 1);
        if (key.startsWith("tab-")) restoring.set(tab.id, {key, target});
        await navigate(tab.id, target, () => unlocked);
      }
    });
    return {};
  });
}

async function handle(message) {
  await ready;
  switch (message.type) {
    case "status":
      return statusFor(await readProfile());
    case "setup":
      return withCredentials(() => setupPassword(message.password));
    case "enroll":
      return withCredentials(() => beginEnrollment(message.password));
    case "confirm":
      return withCredentials(() => confirmEnrollment(message.ticket, message.code));
    case "unlock":
      return unlock({method:message.method, value:message.value});
    default:
      throw new Error("Unknown action.");
  }
}
chrome.runtime.onMessage.addListener((message, sender, reply) => {
  if (sender.id !== chrome.runtime.id || sender.frameId !== 0 || !sender.tab) return;
  if (message.type === "access" && isWeb(sender.url)) {
    ready.then(() => reply({unlocked}), () => reply({unlocked:false}));
    return true;
  }
  if (!isGate(sender.url)) return;
  handle(message).then(data => reply({ok:true, data}), error => reply({ok:false, message:error.message}));
  return true;
});
function consider(tabId) {
  ready.then(() => { if (!unlocked) return chrome.tabs.get(tabId).then(park); }).catch(() => {});
}
chrome.tabs.onCreated.addListener(tab => consider(tab.id));
chrome.tabs.onUpdated.addListener((id, change) => {
  const saved = restoring.get(id);
  if (saved && change.url === saved.target) {
    restoring.delete(id);
    chrome.storage.local.remove(saved.key).catch(() => {});
  }
  if (change.url || change.status === "complete") consider(id);
});
chrome.tabs.onRemoved.addListener(id => restoring.delete(id));
chrome.tabs.onActivated.addListener(info => consider(info.tabId));
// Keep the normal-window inventory through worker suspension. A close followed
// immediately by an open must still revoke the grant from the previous window.
function windowEvent(update) {
  windowUpdates = windowUpdates.then(async () => {
    await ready;
    await update();
    await chrome.storage.session.set({normalWindows:[...windows]});
  }).catch(error => { console.warn(error.message); return lockNow(); });
}
chrome.windows.onCreated.addListener(win => {
  if (win.type === "normal" && !win.incognito) windowEvent(() => windows.add(win.id));
});
chrome.windows.onRemoved.addListener(id => windowEvent(async () => {
  if (windows.delete(id) && !windows.size) await lockNow();
}));
chrome.idle.setDetectionInterval(IDLE_SECONDS);
chrome.idle.onStateChanged.addListener(state => {
  if (state === "idle" || state === "locked") lockNow();
});
chrome.action.onClicked.addListener(async tab => {
  await lockNow();
  const current = await chrome.tabs.get(tab.id).catch(() => null);
  // Offer the gate even from an internal page or a tab with a pending leave-page prompt.
  if (current && !isGate(current.url)) await chrome.tabs.create({url:GATE});
});
chrome.runtime.onInstalled.addListener(() => { lockNow().then(tidySavedTabs).catch(console.warn); });
async function tidySavedTabs() {
  // Keep closed tabs restorable for a day. Always retain entries for open tabs.
  const tabs = await chrome.tabs.query({});
  const live = new Set(tabs.flatMap(tab => [tab.url, tab.pendingUrl])
    .filter(url => url && isGate(url)).map(url => url.slice(GATE.length + 1)));
  const entries = await chrome.storage.local.get(null);
  const cutoff = Date.now() - 24 * 60 * 60 * 1000;
  const stale = Object.keys(entries).filter(key => key.startsWith("tab-") &&
    entries[key].created < cutoff && !live.has(key));
  if (stale.length) await chrome.storage.local.remove(stale);
}
chrome.runtime.onStartup.addListener(() => { lockNow().then(tidySavedTabs).catch(console.warn); });

// A session rule survives an ordinary service-worker nap but disappears when
// the browser session ends. Read it once on wake before answering content scripts.
const ready = serial(async () => {
  await chrome.storage.local.setAccessLevel({accessLevel:"TRUSTED_CONTEXTS"});
  const remembered = (await chrome.storage.session.get("normalWindows")).normalWindows;
  const open = await chrome.windows.getAll({windowTypes:["normal"]});
  windows = new Set(remembered ?? open.filter(win => !win.incognito).map(win => win.id));
  if (!remembered) await chrome.storage.session.set({normalWindows:[...windows]});
  const rules = await chrome.declarativeNetRequest.getSessionRules();
  const active = await chrome.idle.queryState(IDLE_SECONDS) === "active";
  unlocked = generation === 0 && active && open.some(win => !win.incognito) && rules.some(r => r.id === ALLOW);
  if (!unlocked) {
    await chrome.declarativeNetRequest.updateSessionRules({removeRuleIds:[ALLOW]});
    await sweep(park);
  }
});
