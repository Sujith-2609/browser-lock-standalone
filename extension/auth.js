// Only the extension service worker opens the credential database.
let database;
let authTail = Promise.resolve();
function withCredentials(operation) {
  const current = authTail.then(operation);
  authTail = current.catch(() => {});
  return current;
}
function openProfile() {
  if (database) return database;
  database = new Promise((resolve, reject) => {
    const request = indexedDB.open("browser-lock", 1);
    request.onupgradeneeded = () => request.result.createObjectStore("credentials");
    request.onsuccess = () => resolve(request.result);
    request.onerror = () => reject(new Error("Chrome could not open your lock profile."));
  }).catch(error => { database = null; throw error; });
  return database;
}
async function readProfile() {
  const db = await openProfile();
  return new Promise((resolve, reject) => {
    const req = db.transaction("credentials").objectStore("credentials").get("owner");
    req.onsuccess = () => resolve(req.result);
    req.onerror = () => reject(req.error);
  });
}
async function saveProfile(profile) {
  const db = await openProfile();
  return new Promise((resolve, reject) => {
    const tx = db.transaction("credentials", "readwrite", {durability:"strict"});
    tx.oncomplete = resolve;
    tx.onabort = () => reject(tx.error || new Error("Chrome could not save your lock profile."));
    tx.objectStore("credentials").put(profile, "owner");
  });
}
function statusFor(profile) {
  return {configured:Boolean(profile), authenticator:Boolean(profile?.authKey)};
}
function passwordBytes(value) {
  if (typeof value !== "string" || value.length > 1024) throw new Error("Enter a password of up to 1024 characters.");
  return new TextEncoder().encode(value);
}
async function derive(password, salt, iterations) {
  const material = await crypto.subtle.importKey("raw", passwordBytes(password), "PBKDF2", false, ["deriveBits"]);
  return new Uint8Array(await crypto.subtle.deriveBits({name:"PBKDF2", salt, iterations, hash:"SHA-256"}, material, 256));
}
async function setupPassword(value) {
  if (await readProfile()) throw new Error("A password has already been set.");
  if (typeof value !== "string" || [...value].length < 12) throw new Error("Choose a password with at least 12 characters.");
  const salt = crypto.getRandomValues(new Uint8Array(16)), iterations = 600000;
  const verifier = await derive(value, salt, iterations);
  const profile = {salt, iterations, verifier, failures:0, blockedUntil:0, lastStep:-1};
  await saveProfile(profile);
  return statusFor(profile);
}
async function checkPassword(profile, value) {
  const computed = await derive(value, profile.salt, profile.iterations);
  let different = 0;
  for (let i = 0; i < computed.length; i++) different |= computed[i] ^ profile.verifier[i];
  return different === 0;
}
async function readyProfile() {
  const profile = await readProfile();
  if (!profile) throw new Error("Set your browser password first.");
  const remaining = profile.blockedUntil - Date.now();
  if (remaining > 0) throw new Error("Too many attempts. Try again in " + Math.ceil(remaining / 1000) + " seconds.");
  return profile;
}
async function rejectCredential(p) {
  p.failures++;
  if (p.failures >= 5) {
    p.failures = 0;
    p.blockedUntil = Date.now() + 60000;
  }
  await saveProfile(p);
  throw new Error(p.blockedUntil > Date.now() ? "Too many attempts. Wait one minute." : "Incorrect password, expired code, or code already used.");
}
function clearFailures(p) {
  p.failures = 0;
  p.blockedUntil = 0;
}
function base32(bytes) {
  const alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";
  let result = "", bits = 0, value = 0;
  for (const byte of bytes) {
    value = (value << 8) | byte;
    bits += 8;
    while (bits >= 5) { bits -= 5; result += alphabet[(value >>> bits) & 31]; }
  }
  if (bits) result += alphabet[(value << (5 - bits)) & 31];
  return result;
}
async function codeAt(key, step) {
  const counter = new DataView(new ArrayBuffer(8));
  counter.setBigUint64(0, BigInt(step), false);
  const mac = new Uint8Array(await crypto.subtle.sign("HMAC", key, counter));
  const offset = mac[mac.length - 1] & 15;
  const value = new DataView(mac.buffer).getUint32(offset, false) & 0x7fffffff;
  return String(value % 1000000).padStart(6, "0");
}
async function matchStep(key, value, lastStep) {
  if (!key || typeof value !== "string" || !/^[0-9]{6}$/.test(value)) return -1;
  const now = Math.floor(Date.now() / 30000);
  for (const step of [now, now - 1, now + 1]) {
    if (step > lastStep && value === await codeAt(key, step)) return step;
  }
  return -1;
}
async function verify(method, value) {
  const p = await readyProfile();
  if (method === "password") {
    if (!await checkPassword(p, value)) return rejectCredential(p);
  } else if (method === "totp") {
    const step = await matchStep(p.authKey, value, p.lastStep);
    if (step < 0) return rejectCredential(p);
    p.lastStep = step;
  } else throw new Error("Choose an unlock method.");
  clearFailures(p);
  await saveProfile(p);
}
async function beginEnrollment(password) {
  const p = await readyProfile();
  if (p.authKey) throw new Error("Authenticator is already enabled.");
  if (!await checkPassword(p, password)) return rejectCredential(p);
  const bytes = crypto.getRandomValues(new Uint8Array(20));
  const key = await crypto.subtle.importKey("raw", bytes, {name:"HMAC",hash:"SHA-1"}, false, ["sign"]);
  p.pending = {key, ticket:crypto.randomUUID(), expires:Date.now() + 300000};
  clearFailures(p);
  await saveProfile(p);
  return {ticket:p.pending.ticket, secret:base32(bytes)};
}
async function confirmEnrollment(ticket, value) {
  const p = await readyProfile();
  if (!p.pending || p.pending.expires <= Date.now() || p.pending.ticket !== ticket) {
    throw new Error("Start Authenticator setup again.");
  }
  const step = await matchStep(p.pending.key, value, -1);
  if (step < 0) return rejectCredential(p);
  p.authKey = p.pending.key;
  delete p.pending;
  p.lastStep = step;
  clearFailures(p);
  await saveProfile(p);
  return statusFor(p);
}
async function cancelEnrollment() {
  const p = await readProfile();
  if (p?.pending) { delete p.pending; await saveProfile(p); }
}
