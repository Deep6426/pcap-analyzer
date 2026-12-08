// PCAP HTTP Analyzer - dashboard logic (no framework, no build step).
// Everything that comes from the capture is untrusted, so it is always HTML-escaped.
const $ = (id) => document.getElementById(id);
const esc = (s) => String(s ?? "").replace(/[&<>"']/g, (c) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" }[c]));

let DATA = null;
let byId = new Map();
let sortKey = "count", sortAsc = false;

// ------------------------------------------------------------------ loading
async function load(promise, name) {
  $("error").classList.add("hidden");
  $("loading").classList.remove("hidden");
  try {
    const res = await promise;
    const body = await res.json();
    if (!res.ok) throw new Error(body.detail || res.statusText);
    DATA = body;
    byId = new Map(DATA.exchanges.map((e) => [e.id, e]));
    $("fileName").textContent = name || DATA.file;
    render();
  } catch (err) {
    $("error").textContent = "Could not analyze file: " + err.message;
    $("error").classList.remove("hidden");
  } finally {
    $("loading").classList.add("hidden");
  }
}

function upload(file) {
  const fd = new FormData();
  fd.append("file", file);
  load(fetch("/api/analyze", { method: "POST", body: fd }), file.name);
}

$("fileInput").addEventListener("change", (e) => e.target.files[0] && upload(e.target.files[0]));
$("sampleBtn").addEventListener("click", () => load(fetch("/api/sample"), "samples/sample.pcap"));
["dragover", "dragenter"].forEach((ev) => document.addEventListener(ev, (e) => { e.preventDefault(); $("empty").classList.add("over"); }));
["dragleave", "drop"].forEach((ev) => document.addEventListener(ev, (e) => { e.preventDefault(); $("empty").classList.remove("over"); }));
document.addEventListener("drop", (e) => e.dataTransfer.files[0] && upload(e.dataTransfer.files[0]));

// ------------------------------------------------------------------ helpers
const methodTag = (m) => `<span class="m ${esc(m)}">${esc(m)}</span>`;
const statusTag = (code, n) => {
  const cls = /^\d/.test(code) ? "c" + String(code)[0] : "";
  return `<span class="s ${cls}">${esc(code)}${n !== undefined ? ` <small>&times;${n}</small>` : ""}</span>`;
};
const fmtTime = (ts) => new Date(ts * 1000).toISOString().substring(11, 23);
function bars(el, rows) {
  const max = Math.max(1, ...rows.map((r) => r[1]));
  el.innerHTML = rows.map(([label, n, color]) => `
    <div class="row"><div class="label" title="${esc(label)}">${esc(label)}</div>
    <div class="track"><div class="fill" style="width:${(n / max) * 100}%;${color ? "background:" + color : ""}"></div></div>
    <div class="n">${n}</div></div>`).join("") || `<div class="muted">No data</div>`;
}

// ------------------------------------------------------------------ frequency (recomputed client-side for the toggles)
function frequency() {
  const byMethod = $("byMethod").checked, group = $("groupParams").checked;
  const ignoreQ = group || $("ignoreQuery").checked;
  const q = $("search").value.trim().toLowerCase();
  const groups = new Map();
  for (const e of DATA.exchanges) {
    const url = group ? `http://${e.host}${e.path_template}` : ignoreQ ? `http://${e.host}${e.path}` : e.url;
    const method = byMethod ? e.request.method : "*";
    const key = method + " " + url;
    if (!groups.has(key)) groups.set(key, { method, url, ids: [], statuses: {}, durs: [], urls: new Set() });
    const g = groups.get(key);
    g.ids.push(e.id);
    g.urls.add(e.url);
    const st = e.response ? String(e.response.status) : "none";
    g.statuses[st] = (g.statuses[st] || 0) + 1;
    if (e.duration_ms != null) g.durs.push(e.duration_ms);
  }
  let rows = [...groups.values()].map((g) => ({ ...g, count: g.ids.length, avg: g.durs.length ? g.durs.reduce((a, b) => a + b, 0) / g.durs.length : null }));
  if (q) rows = rows.filter((r) => r.url.toLowerCase().includes(q) || r.method.toLowerCase() === q);
  const dir = sortAsc ? 1 : -1;
  rows.sort((a, b) => {
    const x = a[sortKey], y = b[sortKey];
    if (x === y) return b.count - a.count || a.url.localeCompare(b.url);
    if (x == null) return 1; if (y == null) return -1;
    return (typeof x === "string" ? x.localeCompare(y) : x - y) * dir;
  });
  return rows;
}

function renderTable() {
  const rows = frequency();
  document.querySelectorAll("#freqTable th").forEach((th) => {
    th.classList.toggle("sorted", th.dataset.sort === sortKey);
    th.classList.toggle("asc", th.dataset.sort === sortKey && sortAsc);
  });
  $("freqTable").querySelector("tbody").innerHTML = rows.map((r, i) => `
    <tr data-i="${i}">
      <td class="num count">${r.count}</td>
      <td>${r.method === "*" ? '<span class="m">ANY</span>' : methodTag(r.method)}</td>
      <td class="url">${esc(r.url).replace(/\{(\w+)\}/g, '<span class="param">{$1}</span>')}${r.urls.size > 1 && $("groupParams").checked ? `<div class="variants">${r.urls.size} distinct URLs</div>` : ""}</td>
      <td>${Object.entries(r.statuses).map(([k, v]) => statusTag(k, v)).join("")}</td>
      <td class="num">${r.avg == null ? "-" : r.avg.toFixed(2)}</td>
    </tr>`).join("") || `<tr><td colspan="5" class="muted">No HTTP requests found in this capture.</td></tr>`;
  $("freqTable").querySelectorAll("tbody tr[data-i]").forEach((tr) =>
    tr.addEventListener("click", () => { const r = rows[+tr.dataset.i]; openDrawer(`${r.method === "*" ? "ANY" : r.method} ${r.url}`, r.ids); }));
}
document.querySelectorAll("#freqTable th.sortable").forEach((th) => th.addEventListener("click", () => {
  if (sortKey === th.dataset.sort) sortAsc = !sortAsc;
  else { sortKey = th.dataset.sort; sortAsc = sortKey === "url" || sortKey === "method"; }
  renderTable();
}));
["search", "byMethod", "ignoreQuery", "groupParams"].forEach((id) => $(id).addEventListener("input", () => {
  $("ignoreQuery").disabled = $("groupParams").checked;
  $("urlHead").textContent = $("groupParams").checked ? "Endpoint" : "URL";
  renderTable();
}));

// ------------------------------------------------------------------ main render
function render() {
  const s = DATA.summary;
  $("empty").classList.add("hidden");
  $("report").classList.remove("hidden");
  const avg = DATA.exchanges.filter((e) => e.duration_ms != null);
  const cards = [
    ["HTTP requests", s.http_requests], ["Unique URLs", s.unique_urls], ["Endpoints", s.unique_endpoints],
    ["Hosts", Object.keys(s.hosts).length], ["TCP connections", s.tcp_connections],
    ["Encrypted conns", s.encrypted_connections],
    ["Avg response", avg.length ? (avg.reduce((a, e) => a + e.duration_ms, 0) / avg.length).toFixed(2) + " ms" : "-"],
    ["Endpoint patterns", s.endpoint_templates],
  ];
  $("cards").innerHTML = cards.map(([k, v]) => `<div class="card"><div class="v">${esc(v)}</div><div class="k">${esc(k)}</div></div>`).join("");

  const top = DATA.url_frequency.slice(0, 8).map((r) => [`${r.method} ${r.url.replace(/^http:\/\/[^/]+/, "")}`, r.count]);
  bars($("topChart"), top);
  const colors = { 2: "var(--ok)", 3: "var(--redir)", 4: "var(--warn)", 5: "var(--err)" };
  bars($("statusChart"), Object.entries(s.status_codes).map(([k, v]) => [k, v, colors[k[0]]]));
  $("methodChips").innerHTML = Object.entries(s.methods).map(([m, n]) => `<span class="chip">${methodTag(m)} ${n}</span>`).join("");

  $("findingsPanel").classList.toggle("hidden", !DATA.findings.length);
  $("findings").innerHTML = DATA.findings.map((f, i) => `
    <div class="finding">
      <span class="sev ${esc(f.severity)}">${esc(f.severity)}</span>
      <span class="ftype">${esc(f.type)}</span>
      <span><span class="url">${esc(f.endpoint)}</span><br><span class="muted">${esc(f.detail)}</span></span>
      <button class="btn ghost" data-f="${i}" style="color:var(--ink)">${f.exchange_ids.length} request${f.exchange_ids.length > 1 ? "s" : ""}</button>
    </div>`).join("");
  $("findings").querySelectorAll("button[data-f]").forEach((b) => b.addEventListener("click", () => {
    const f = DATA.findings[+b.dataset.f]; openDrawer(`${f.type} - ${f.endpoint}`, f.exchange_ids);
  }));

  const others = DATA.non_http_connections;
  $("tlsPanel").classList.toggle("hidden", !others.length);
  const agg = {};
  for (const o of others) {
    const k = `${o.protocol}|${o.sni || o.server}`;
    agg[k] = agg[k] || { proto: o.protocol, host: o.sni || o.server, n: 0, bytes: 0 };
    agg[k].n++; agg[k].bytes += o.bytes_client + o.bytes_server;
  }
  $("tls").innerHTML = `<table class="table"><thead><tr><th>Protocol</th><th>Server (SNI)</th><th class="num">Connections</th><th class="num">Bytes</th></tr></thead><tbody>` +
    Object.values(agg).sort((a, b) => b.n - a.n).map((o) => `<tr style="cursor:default"><td>${esc(o.proto)}</td><td class="url">${esc(o.host)}</td><td class="num">${o.n}</td><td class="num">${o.bytes.toLocaleString()}</td></tr>`).join("") +
    `</tbody></table>`;
  renderTable();
}

// ------------------------------------------------------------------ detail drawer
function openDrawer(title, ids) {
  $("drawerTitle").textContent = title;
  const items = ids.map((id) => byId.get(id)).filter(Boolean);
  $("callList").innerHTML = items.map((e, i) => `
    <div class="call" data-id="${e.id}">
      <div>${methodTag(e.request.method)} ${e.response ? statusTag(e.response.status) : '<span class="s">-</span>'}</div>
      <div class="t">#${e.id} &middot; ${fmtTime(e.request.ts)}${e.duration_ms != null ? " &middot; " + e.duration_ms + " ms" : ""}</div>
    </div>`).join("");
  $("callList").querySelectorAll(".call").forEach((el) => el.addEventListener("click", () => showCall(+el.dataset.id)));
  $("drawer").classList.remove("hidden");
  $("scrim").classList.remove("hidden");
  if (items.length) showCall(items[0].id);
}
function closeDrawer() { $("drawer").classList.add("hidden"); $("scrim").classList.add("hidden"); }
$("closeDrawer").addEventListener("click", closeDrawer);
$("scrim").addEventListener("click", closeDrawer);
document.addEventListener("keydown", (e) => e.key === "Escape" && closeDrawer());

function bodyHtml(b) {
  if (!b || b.kind === "empty") return `<div class="body-meta">No body</div>`;
  let meta = `Body &middot; ${b.size.toLocaleString()} bytes`;
  if (b.wire_size !== b.size) meta += ` (${b.wire_size.toLocaleString()} on the wire)`;
  if (b.content_type) meta += ` &middot; ${esc(b.content_type)}`;
  const notes = (b.notes || []).map((n) => `<span class="note">${esc(n)}</span>`).join("");
  let content;
  if (b.kind === "binary") content = `binary data - first bytes:\n${esc(b.hex_preview)}`;
  else content = esc(b.text) + (b.display_truncated ? "\n\n... (truncated for display)" : "");
  return `<div class="body-meta">${meta}${notes}</div><pre class="body">${content}</pre>`;
}
const headersHtml = (h) => `<table class="hdrs">${h.map(([k, v]) => `<tr><td>${esc(k)}</td><td>${esc(v)}</td></tr>`).join("")}</table>`;

function showCall(id) {
  const e = byId.get(id);
  $("callList").querySelectorAll(".call").forEach((el) => el.classList.toggle("active", +el.dataset.id === id));
  const rq = e.request, rs = e.response;
  $("callDetail").innerHTML = `
    <div class="meta">#${e.id} &middot; ${esc(e.client)} &rarr; ${esc(e.server)} &middot; connection ${e.connection} &middot; ${fmtTime(rq.ts)}${e.duration_ms != null ? ` &middot; ${e.duration_ms} ms` : ""}</div>
    <div class="url" style="margin-bottom:12px">${esc(e.url)}</div>
    <div class="sides">
      <div class="side"><h4>Request</h4>
        <div class="startline">${esc(rq.method)} ${esc(rq.target)} ${esc(rq.version)}</div>
        ${headersHtml(rq.headers)}${bodyHtml(rq.body)}</div>
      <div class="side"><h4>Response</h4>
        ${rs ? `<div class="startline">${esc(rs.version)} ${statusTag(rs.status)} ${esc(rs.reason)}</div>${headersHtml(rs.headers)}${bodyHtml(rs.body)}`
             : `<div class="muted">No response captured for this request.</div>`}</div>
    </div>`;
}
