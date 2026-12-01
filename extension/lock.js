"use strict";
const el = id => document.getElementById(id);
let profile, mode, ticket, view = 0;
const settings = {
  setup:["Create your browser lock.", "Choose a password of at least 12 characters for this Chrome profile.", "Save password"],
  password:["Your tabs are locked.", "Enter your password to return to your tabs.", "Unlock tabs"],
  totp:["Your tabs are locked.", "Enter the current code for Browser Lock from Google Authenticator.", "Unlock tabs"],
  enroll:["Add Google Authenticator.", "Confirm your browser password to create a time-based setup key.", "Get setup key"],
  confirm:["Connect your authenticator.", "In Google Authenticator, tap +, then Enter a setup key. Name it Browser Lock, select Time based, and enter the key below. Confirm with the code from your phone.", "Verify code"]
};
function show(id, yes) { el(id).hidden = !yes; }
function feedback(message = "", error = false) {
  el("feedback").textContent = message;
  el("feedback").classList.toggle("error", error);
}
async function call(type, fields = {}) {
  const result = await chrome.runtime.sendMessage({type, ...fields});
  if (!result?.ok) throw new Error(result?.message || "The extension restarted. Reload this page.");
  return result.data;
}
function draw(next, note = "") {
  view++;
  mode = next;
  el("form").reset();
  el("submit").disabled = false;
  if (next !== "confirm") { ticket = null; el("seed").textContent = ""; }
  const [title, intro, submit] = settings[next];
  el("title").textContent = title; el("intro").textContent = intro; el("submit").textContent = submit;
  el("state").textContent = next === "setup" ? "First-time setup" : "Locked";
  const hasPassword = ["setup", "password", "enroll"].includes(next);
  const hasCode = next === "confirm" || next === "totp";
  show("form", true); show("retry", false);
  show("methods", profile.authenticator && ["totp","password"].includes(next));
  el("passwordMode").setAttribute("aria-pressed", String(next === "password"));
  el("codeMode").setAttribute("aria-pressed", String(next === "totp"));
  show("passRow", hasPassword);
  el("passLabel").textContent = next === "setup" ? "New password" : "Password";
  el("password").autocomplete = next === "setup" ? "new-password" : "off";
  show("repeatRow", next === "setup"); show("codeRow", hasCode); show("seedRow", next === "confirm");
  for (const [id, required] of Object.entries({repeat:next==="setup", password:hasPassword, code:hasCode})) {
    el(id).disabled = !required; el(id).required = required;
  }
  show("enroll", next === "password" && !profile.authenticator);
  show("back", next === "enroll" || next === "confirm");
  feedback(note);
  el(hasCode ? "code" : "password").focus();
}
async function hideDestination() {
  const url = location.hash.slice(1);
  if (!/^https?:\/\//i.test(url)) return;
  const key = "tab-" + crypto.randomUUID();
  await chrome.storage.local.set({[key]:{url, created:Date.now()}});
  if (location.hash.slice(1) === url) history.replaceState(null, "", "#" + key);
}
async function load() {
  try {
    await hideDestination();
    profile = await call("status");
    draw(profile.configured ? "password" : "setup");
  } catch (error) {
    el("intro").textContent = "Chrome could not open the lock profile. Try again.";
    feedback(error.message, true);
    show("form", false); show("retry", true);
  }
}
el("passwordMode").onclick = () => draw("password");
el("codeMode").onclick = () => draw("totp");
el("enroll").onclick = () => draw("enroll");
el("back").onclick = () => draw("password");
el("retry").onclick = load;
el("form").onsubmit = async event => {
  event.preventDefault();
  if (el("submit").disabled) return;
  const version = view;
  el("submit").disabled = true;
  feedback();
  try {
    const password = el("password").value, code = el("code").value.trim();
    switch (mode) {
      case "setup": {
        if (password !== el("repeat").value) throw new Error("The passwords do not match.");
        const updated = await call("setup", {password});
        if (view !== version) return;
        profile = updated; draw("password", "Password saved. Unlock now or set up Google Authenticator below.");
        break;
      }
      case "enroll": {
        const enrollment = await call("enroll", {password});
        if (view !== version) return;
        ticket = enrollment.ticket;
        el("seed").textContent = enrollment.secret;
        draw("confirm");
        break;
      }
      case "confirm": {
        const updated = await call("confirm", {ticket, code});
        if (view !== version) return;
        profile = updated; draw("totp", "Authenticator enabled. Wait for the next code, or use your password now.");
        break;
      }
      default:
        await call("unlock", {method:mode, value:mode === "password" ? password : code});
        if (view === version) feedback("Unlocked. Returning to your tabs…");
    }
  } catch (error) {
    if (view === version) feedback(error.message, true);
  } finally {
    if (view === version) {
      el("submit").disabled = false;
      el("password").value = ""; el("repeat").value = ""; el("code").value = "";
    }
  }
};
chrome.runtime.onMessage.addListener((msg, sender) => {
  if (sender.id === chrome.runtime.id && msg.notice === "clear-inputs" && profile) {
    draw(profile.configured ? "password" : "setup");
  }
});
document.addEventListener("visibilitychange", async () => {
  if (document.hidden || !profile) return;
  try {
    const current = await call("status");
    if (profile.configured !== current.configured || profile.authenticator !== current.authenticator) {
      profile = current;
      draw(profile.configured ? "password" : "setup");
    }
  } catch { /* The next submission reports the connection error. */ }
});
if (window.top === window.self) load();
