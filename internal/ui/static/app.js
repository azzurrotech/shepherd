"use strict";

const $ = (s) => document.querySelector(s);

const state = { key: localStorage.getItem("shepherd_admin_key") || "" };

function esc(v) {
  return String(v === null || v === undefined ? "" : v).replace(/[&<>"']/g, (c) => (
    { "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" }[c]
  ));
}

let toastTimer;
function toast(msg, ok = false) {
  const el = $("#toast");
  el.textContent = msg;
  el.className = "toast show" + (ok ? " ok" : "");
  clearTimeout(toastTimer);
  toastTimer = setTimeout(() => { el.className = "toast"; }, 3500);
}

async function api(path, opts = {}) {
  const headers = Object.assign({}, opts.headers || {});
  if (state.key) headers["Authorization"] = "Bearer " + state.key;
  let res;
  try {
    res = await fetch(path, {
      method: opts.method || (opts.body !== undefined ? "POST" : "GET"),
      headers,
      body: opts.body !== undefined ? JSON.stringify(opts.body) : undefined,
    });
  } catch (e) {
    throw new Error("network error");
  }
  if (res.status === 401) { toast("Invalid or expired admin key."); throw new Error("unauthorized"); }
  if (!res.ok) {
    let msg = "HTTP " + res.status;
    try { const j = await res.json(); if (j && j.error) msg = j.error; } catch (_) {}
    throw new Error(msg);
  }
  if (res.status === 204) return null;
  return res.json();
}

function fmtUptime(sec) {
  sec = Math.max(0, sec | 0);
  const d = (sec / 86400) | 0, h = ((sec % 86400) / 3600) | 0,
m = ((sec % 3600) / 60) | 0, s = sec % 60;
  return (d ? d + "d " : "") + h + "h " + m + "m " + s + "s";
}

function fmtTime(iso) { return iso && iso !== "\u003cnil\u003e" ? new Date(iso).toLocaleString() : "never"; }

function stat(label, value) {
  const div = document.createElement("div");
  div.className = "stat";
  const k = document.createElement("span"); k.className = "k"; k.textContent = label;
  const v = document.createElement("span"); v.className = "v"; v.textContent = value;
  div.append(k, v);
  return div;
}

function setAccessStatus(ok, text) {
  const el = $("#access-status");
  el.textContent = text;
  el.style.color = ok ? "var(--ok)" : "var(--muted)";
}

async function refreshAll() {
  await Promise.allSettled([refreshStatus(), refreshKeys(), refreshLinks()]);
}

async function refreshStatus() {
  const s = await api("/api/v1/status");
  const box = $("#status-stats");
  box.innerHTML = "";
  box.append(
    stat("uptime", fmtUptime(s.uptime_seconds)),
    stat("keys active", String(s.keys.total - s.keys.blocked)),
    stat("keys blocked", String(s.keys.blocked)),
    stat("magic links", s.links.total + " (" + s.links.used + " used)"),
    stat("rate limit", s.rate_limit.requests_per_minute + "/min · burst " + s.rate_limit.burst),
    stat("tracked clients", String(s.rate_limit.tracked_clients))
  );
  $("#fw-default").textContent = "Default action: " + s.firewall.default_action;
  const fwBody = $("#fw-tbody");
  fwBody.innerHTML = "";
  if (!s.firewall.rules.length) {
    fwBody.innerHTML = '<tr><td colspan="3" class="muted">No rules configured.</td></tr>';
  } else {
    for (const r of s.firewall.rules) {
      const tr = document.createElement("tr");
      tr.innerHTML = `<td><span class="badge ${r.action === "allow" ? "ok" : "blocked"}">${esc(r.action)}</span></td><td>${esc(r.network)}</td><td>${esc(r.comment || "")}</td>`;
      fwBody.append(tr);
    }
  }
  const rtBody = $("#routes-tbody");
  rtBody.innerHTML = "";
  if (!s.routes.length) {
    rtBody.innerHTML = '<tr><td colspan="2" class="muted">No routes configured.</td></tr>';
  } else {
    for (const r of s.routes) {
      const tr = document.createElement("tr");
      tr.innerHTML = `<td>${esc(r.prefix)}</td><td>${esc(r.target)}</td>`;
      rtBody.append(tr);
    }
  }
}

async function refreshKeys() {
  const out = await api("/api/v1/keys");
  const tb = $("#keys-tbody");
  tb.innerHTML = "";
  if (!out.keys.length) { tb.innerHTML = '<tr><td colspan="5" class="muted">No keys yet.</td></tr>'; return; }
  for (const k of out.keys) {
    const tr = document.createElement("tr");
    const tdId = document.createElement("td"); tdId.textContent = k.id.slice(0, 10) + "…";
    const tdSc = document.createElement("td"); tdSc.textContent = k.scopes.join(", ");
    const tdEx = document.createElement("td"); tdEx.textContent = fmtTime(k.expires);
    const tdSt = document.createElement("td");
    tdSt.innerHTML = `<span class="badge ${k.blocked ? "blocked" : "ok"}">${k.blocked ? "blocked" : "active"}</span>`;
    const tdAct = document.createElement("td");
    if (!k.blocked) {
      const b1 = document.createElement("button"); b1.className = "mini"; b1.textContent = "Block";
      b1.addEventListener("click", () => blockKey(k.id));
      tdAct.append(b1, " ");
    }
    const b2 = document.createElement("button"); b2.className = "mini"; b2.textContent = "Forget";
    b2.addEventListener("click", () => delKey(k.id));
    tdAct.append(b2);
    tr.append(tdId, tdSc, tdEx, tdSt, tdAct);
    tb.append(tr);
  }
}

async function refreshLinks() {
  const out = await api("/api/v1/magic-links");
  const tb = $("#links-tbody");
  tb.innerHTML = "";
  if (!out.links.length) { tb.innerHTML = '<tr><td colspan="4" class="muted">No links yet.</td></tr>'; return; }
  for (const l of out.links) {
    const tr = document.createElement("tr");
    const tdId = document.createElement("td"); tdId.textContent = l.id + "…";
    const tdPath = document.createElement("td"); tdPath.textContent = l.path;
    const tdEx = document.createElement("td"); tdEx.textContent = fmtTime(l.expires_at);
    const tdSt = document.createElement("td");
    tdSt.innerHTML = `<span class="badge ${l.used ? "blocked" : "ok"}">${l.used ? "used" : "live"}</span>`;
    tr.append(tdId, tdPath, tdEx, tdSt);
    tb.append(tr);
  }
}

function showNewSecret(sel, value) {
  const el = $(sel);
  el.textContent = value;
  el.classList.remove("hidden");
  if (navigator.clipboard) navigator.clipboard.writeText(value).catch(() => {});
}

async function connect() {
  const v = $("#admin-key").value.trim();
  if (!v.startsWith("shep.")) { toast("Admin keys start with shep."); return; }
  state.key = v;
  localStorage.setItem("shepherd_admin_key", v);
  try {
    await refreshAll();
    setAccessStatus(true, "connected — admin access granted");
  } catch (e) {
    state.key = "";
    localStorage.removeItem("shepherd_admin_key");
    setAccessStatus(false, "");
    toast(String((e && e.message) || e));
  }
}

async function issueKey() {
  const scopes = $("#key-scopes").value.split(",").map((s) => s.trim().toLowerCase()).filter(Boolean);
  if (!scopes.length) { toast("At least one scope is required."); return; }
  const noExp = $("#key-noexp").checked;
  const ttl = parseInt($("#key-ttl").value, 10) || 72;
  try {
    const out = await api("/api/v1/keys", { body: { scopes, ttl_hours: noExp ? 0 : ttl, no_expiry: noExp } });
    showNewSecret("#new-key", out.key);
    toast("Key generated — it is shown only once.", true);
    await refreshKeys();
  } catch (e) { toast(String((e && e.message) || e)); }
}

async function blockKey(id) {
  try {
    await api("/api/v1/keys/" + encodeURIComponent(id) + "/block", { method: "POST", body: {} });
    toast("Key blocked.", true);
    await refreshKeys();
  } catch (e) { toast(String((e && e.message) || e)); }
}

async function delKey(id) {
  try {
    await api("/api/v1/keys/" + encodeURIComponent(id), { method: "DELETE" });
    toast("Key forgotten.", true);
    await refreshKeys();
  } catch (e) { toast(String((e && e.message) || e)); }
}

async function issueLink() {
  const path = $("#link-path").value.trim();
  if (!path.startsWith("/")) { toast("Path must start with /."); return; }
  const ttl = parseInt($("#link-ttl").value, 10) || 900;
  try {
    const out = await api("/api/v1/magic-links", { body: { path, ttl_seconds: ttl } });
    showNewSecret("#new-link", location.origin + out.link.url);
    toast("Magic link issued — single use.", true);
    await refreshLinks();
  } catch (e) { toast(String((e && e.message) || e)); }
}

document.addEventListener("DOMContentLoaded", () => {
  $("#connect-btn").addEventListener("click", connect);
  $("#issue-key-btn").addEventListener("click", issueKey);
  $("#issue-link-btn").addEventListener("click", issueLink);
  if (state.key) {
    $("#admin-key").value = state.key;
    setAccessStatus(true, "restored session — verifying…");
    refreshAll().then(() => setAccessStatus(true, "connected — admin access granted"))
      .catch(() => { state.key = ""; localStorage.removeItem("shepherd_admin_key"); setAccessStatus(false, ""); });
  }
});
