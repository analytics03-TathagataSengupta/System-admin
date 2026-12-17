"use strict";
const $ = s => document.querySelector(s);
const view = $("#view"), CSRF = $("meta[name=csrf]").content, BASE = $("meta[name=base]").content;
let state = null, range = "24h", asTable = false, historyKey = "", historyAt = 0;

/* All text goes in as text nodes, so names from servers or AWS can never become markup. */
function h(tag, props, ...kids) {
  const e = document.createElement(tag);
  for (const [k, v] of Object.entries(props || {})) {
    if (v == null || v === false) continue;
    if (k.startsWith("on")) e.addEventListener(k.slice(2), v);
    else if (k === "style") for (const p in v) e.style.setProperty(p, v[p]);
    else e.setAttribute(k, v === true ? "" : v);
  }
  e.append(...kids.flat(3).filter(k => k != null && k !== false));
  return e;
}

/* formatting */
const pct = v => v == null ? "–" : `${Math.round(v)}%`;
const ms = v => v == null ? "–" : v > 0 && v < 1 ? "<1 ms" : `${Math.round(v)} ms`;
function bytes(v) {
  if (v == null) return "–";
  const u = ["B", "KB", "MB", "GB", "TB"];
  let i = 0;
  while (v >= 999.5 && i < 4) { v /= 1000; i++; }
  return `${v < 10 && i ? v.toFixed(1).replace(".0", "") : Math.round(v)} ${u[i]}`;
}
/* network speed in bits, the unit ISPs quote */
function rate(v) {
  if (v == null) return "–";
  const u = ["bit/s", "kbit/s", "Mbit/s", "Gbit/s"];
  let i = 0; v *= 8;
  while (v >= 999.5 && i < 3) { v /= 1000; i++; }
  return `${v < 10 && i ? v.toFixed(1).replace(".0", "") : Math.round(v)} ${u[i]}`;
}
function duration(s) {
  if (s == null) return "–";
  if (s < 60) return `${Math.max(0, Math.round(s))} s`;
  if (s < 3600) return `${Math.floor(s / 60)} min`;
  if (s < 86400) return `${Math.floor(s / 3600)} h ${Math.floor(s % 3600 / 60)} min`;
  return `${Math.floor(s / 86400)} days`;
}
const ago = ts => `${duration(state.now - ts)} ago`;
const stamp = ts => new Date(ts * 1000).toLocaleString([], { day: "numeric", month: "short", hour: "2-digit", minute: "2-digit", hour12: false });
const level = (kind, v) => v >= state.thresholds[kind].critical ? "critical" : v >= state.thresholds[kind].warning ? "warning" : "";

/* status marks: the shape differs as well as the colour */
const LABEL = { ok: "OK", warning: "Warning", critical: "Critical", down: "Down", limited: "Ping only", standby: "Standby", setup: "Not set up", pending: "Checking", unknown: "Unknown" };
const SHAPE = {
  ok: ["circle", { cx: 7, cy: 7, r: 5.5 }], warning: ["path", { d: "M7 1 13.5 12.5H.5Z" }],
  critical: ["path", { d: "M7 .5 13.5 7 7 13.5.5 7Z" }], down: ["path", { d: "M2.5 2.5l9 9m0-9-9 9", stroke: "currentColor", "stroke-width": 3 }],
};
function mark(status) {
  const [tag, a] = SHAPE[status] || ["circle", { cx: 7, cy: 7, r: 5, fill: "none", stroke: "currentColor", "stroke-width": 2 }];
  return svg("svg", { viewBox: "0 0 14 14", "aria-hidden": "true", class: `s-${SHAPE[status] ? status : "none"}` }, svg(tag, { fill: "currentColor", ...a }));
}
const badge = (status, text) => h("span", { class: "status" }, mark(status), h("b", {}, text || LABEL[status] || status));

/* A collector that stopped reporting must not look healthy. */
const stale = s => s.checked_at && state.now - s.checked_at > s.interval * 3 + 60;
const RANK = ["standby", "down", "critical", "unknown", "warning", "pending"];
function statusOf(s) {
  const all = [s, ...(s.deep ? [s.deep] : [])].map(x => stale(x) ? "unknown" : x.status);
  return RANK.find(r => all.includes(r)) || s.status;
}
const problemsOf = s => [...s.problems, ...(s.deep?.problems || [])];

/* server calls */
async function api(path, body) {
  const r = await fetch(BASE + path, body === undefined ? {} : {
    method: "POST", body: JSON.stringify(body), headers: { "Content-Type": "application/json", "X-CSRF-Token": CSRF } });
  if (r.status === 401) { location.href = BASE + "/login"; throw new Error("Signed out"); }
  const data = await r.json().catch(() => ({}));
  if (!r.ok) throw new Error(data.error || `The dashboard answered with error ${r.status}`);
  return data;
}
let toastTimer;
function toast(text) {
  const t = $("#toast");
  t.textContent = text; t.hidden = false;
  clearTimeout(toastTimer);
  toastTimer = setTimeout(() => { t.hidden = true; }, 6000);
}
async function attempt(button, fn) {
  button.disabled = true;
  try { await fn(); } catch (e) { toast(e.message); } finally { button.disabled = false; }
}
function confirmAction({ title, what, target, label, body }) {
  const d = $("#confirm"), input = d.querySelector("input"), yes = d.querySelector(".danger");
  d.querySelector("h2").textContent = title;
  d.querySelector(".what").textContent = what;
  d.querySelector(".prompt").textContent = `Type ${target} to confirm`;
  yes.textContent = label; yes.disabled = true; input.value = "";
  input.oninput = () => { yes.disabled = input.value !== target; };
  input.onkeydown = e => { if (e.key === "Enter") { e.preventDefault(); if (!yes.disabled) yes.click(); } };
  d.onclose = async () => {
    if (d.returnValue !== "yes") return;
    toast(`${label}: working…`);
    try { toast((await api("/api/actions", { ...body, target, confirm: target })).message); refresh(); } catch (e) { toast(e.message); }
  };
  d.returnValue = ""; d.showModal(); input.focus();
}

/* overview */
function headline() {
  const bad = state.alerts.filter(a => a.severity === "critical").length, warn = state.alerts.length - bad;
  const live = [...state.hosts, state.frontdoor, state.internet, state.firewall, state.aws, state.backups];
  const unset = live.filter(s => s.status === "setup").length;
  const n = (k, w) => `${k} ${w}${k === 1 ? "" : "s"}`;
  const pending = live.some(s => s.status === "pending");
  const found = live.filter(s => ["critical", "down", "warning", "unknown"].includes(statusOf(s))).length;
  const title = bad && warn ? `${n(bad, "critical problem")}, ${n(warn, "warning")}` : bad ? n(bad, "critical problem")
    : warn ? n(warn, "warning") : pending ? "Running the first checks" : found ? "Confirming a possible problem" : "No problems found";
  const needed = state.hosts.filter(x => x.status !== "standby"), up = needed.filter(x => x.up && !stale(x)).length;
  return h("div", {}, h("h1", {}, title), h("p", { class: "lead" },
    `${up} of ${needed.length} servers answer.`, unset ? ` ${n(unset, "section")} below still ${unset === 1 ? "needs" : "need"} setting up.` : ""));
}
const F = { severity: "all", text: "", app: "", appState: "all" };
const search = (id, value, hint, set) => {
  const i = h("input", { id, type: "search", placeholder: hint, "aria-label": hint, value });
  i.addEventListener("input", () => set(i.value));
  return i;
};
function alertList() {
  if (!state.alerts.length) return null;
  const list = h("ul", { class: "alerts panel" }), count = k => state.alerts.filter(a => k === "all" || a.severity === k).length;
  const paint = () => {
    const f = F.text.toLowerCase(), rows = state.alerts.filter(a => (F.severity === "all" || a.severity === F.severity) && (!f || a.message.toLowerCase().includes(f)));
    list.replaceChildren(...(rows.length ? rows.map(alertRow) : [h("li", { class: "muted" }, "No problem matches.")]));
  };
  paint();
  return [state.alerts.length > 3 && h("div", { class: "head controls alert-tools" }, h("div", { class: "seg" }, [["all", "All"], ["critical", "Critical"], ["warning", "Warnings"]].map(([k, t]) =>
    h("button", { "aria-pressed": String(F.severity === k), onclick: e => { F.severity = k; e.currentTarget.parentNode.childNodes.forEach(b => b.setAttribute("aria-pressed", String(b === e.currentTarget))); e.currentTarget.blur(); paint(); } }, `${t} (${count(k)})`))),
    "Notification" in window && h("button", { id: "notify", onclick: toggleNotify }, notifying() ? "Stop notifying me" : "Notify me"),
    search("alertfilter", F.text, "Filter problems", v => { F.text = v; paint(); })), list];
}
function alertRow(a) {
  const [type, id] = a.source.split(":"), where = { host: `#/server/${id}`, deep: `#/server/${id}`, internet: "#/internet", firewall: "#/firewall", frontdoor: "#/sites", aws: "#/aws" }[type];
  return h("li", {}, mark(a.severity), h("span", { class: "msg" + (a.acked_at ? " acked" : "") }, where ? h("a", { class: "plain", href: where }, a.message) : a.message),
    h("span", { class: "muted num" }, a.sticky ? `${duration(state.now - a.opened_at)} ago` : `for ${duration(state.now - a.opened_at)}`),
    a.acked_at ? h("span", { class: "muted" }, `Seen by ${a.acked_by}`)
      : h("button", { onclick: e => attempt(e.target, async () => { await api(`/api/alerts/${a.id}/ack`, {}); e.target.blur(); await refresh(); }) }, a.sticky ? "Mark as handled" : "Acknowledge"));
}
function meter(label, kind, v, trend) {
  if (v == null) return h("div", {}, h("span", { class: "cell-label" }, label), "–");
  return h("div", { class: `meter num ${level(kind, v)}` }, h("span", { class: "reading" }, h("span", {}, h("span", { class: "cell-label" }, label), pct(v)), trend?.filter(x => x != null).length > 2 && sparkline(trend)),
    h("i", { style: { "--v": `${Math.min(100, v)}%` } }));
}
function serverRow(s) {
  const apps = s.deep?.apps?.filter(a => a.state !== "stopped" && !a.ignored), up = apps?.filter(a => a.state === "running").length;
  const extra = apps?.length ? ` · ${up} of ${apps.length} container apps healthy` : "";
  const y = s.system, cell = (l, v) => h("div", { class: "r num" }, h("span", { class: "cell-label" }, l), v);
  return h("a", { class: "row", href: `#/server/${s.id}` },
    h("div", { class: "id" }, h("div", { class: "name" }, s.name), h("div", { class: "sub" }, `${s.address} · ${s.role}${extra}`)),
    h("div", { class: "st" }, badge(statusOf(s))),
    y ? [meter("CPU", "cpu", y.cpu, s.trend.cpu), meter("Memory", "memory", y.memory, s.trend.memory), meter("Fullest disk", "disk", y.disks[0]?.percent, s.trend.disk),
      cell("Ping", ms(s.latency)), cell("In / out", [h("div", {}, rate(y.rx)), h("div", {}, rate(y.tx))]), cell("Up, 24 h", availability(s))]
      : h("div", { class: "wide" }, s.status === "limited" ? `Answers ping in ${ms(s.latency)}. ${(s.notes || [])[0] || ""}` : s.summary));
}
const availability = s => s.availability.percent == null ? "–" : `${s.availability.percent.toFixed(s.availability.percent > 99.99 ? 0 : 1)}%`;
function servers() {
  return h("section", {}, h("div", { class: "head" }, h("h2", {}, "Servers"), h("span", { class: "muted" }, "Small lines show the last 6 hours.")),
    h("div", { class: "panel servers" },
      h("div", { class: "row cols", "aria-hidden": "true" }, h("span", {}, "Server"), h("span", {}, "Status"), h("span", {}, "CPU"), h("span", {}, "Memory"),
        h("span", {}, "Fullest disk"), h("span", { class: "r" }, "Ping"), h("span", { class: "r" }, "In / out"), h("span", { class: "r" }, "Up, 24 h")),
      state.hosts.map(serverRow)));
}
const section = (title, s, links, ...body) => h("section", {}, h("div", { class: "head" }, h("h2", {}, title), badge(statusOf(s)),
  h("div", { class: "end" }, links.map(([t, u]) => h("a", { href: u, ...(u[0] === "#" ? {} : { target: "_blank", rel: "noopener noreferrer" }) }, t)))), h("div", { class: "panel" }, body));

function internet() {
  const n = state.internet, gw = view.dataset.gateway;
  const links = [["Open FortiGate", `https://${gw}`], ...(n.online != null ? [["History", "#/internet"]] : [])];
  const known = n.online != null && !stale(n);
  const hop = (status, name, ...lines) => h("li", { class: ["down", "critical"].includes(status) ? "bad" : "" }, mark(status), h("strong", {}, name), lines.map(l => h("span", {}, l)));
  const relay = state.hosts.find(x => x.id === view.dataset.relay);
  const path = h("ol", { class: "path" },
    relay && hop(relay.up && !stale(relay) ? "ok" : "down", relay.name, relay.address, relay.up ? `Ping ${ms(relay.latency)}` : "Not answering"),
    hop(known ? (n.gateway.ms == null ? "down" : "ok") : "none", "FortiGate firewall", gw, known ? (n.gateway.ms == null ? "Not answering" : `Ping ${ms(n.gateway.ms)}`) : "Not checked"),
    hop(known ? (n.online ? (n.status === "ok" ? "ok" : n.status === "critical" ? "critical" : "warning") : "down") : "none", "Internet",
      known ? (n.online ? `Ping ${ms(n.latency)}, ${pct(n.loss)} loss` : "Down") : "Not checked", known && n.online ? `DNS ${n.dns_ms == null ? "failing" : ms(n.dns_ms)}` : null));
  const f = n.fortigate;
  return section("Internet", n, links, path,
    n.status === "setup" || n.status === "unknown" ? h("p", { class: "setup" }, n.summary) : n.note ? h("p", { class: "setup" }, n.note) : null,
    f && h("p", { class: "setup" }, `FortiOS ${f.version || "version unknown"}: CPU ${pct(f.cpu)}, memory ${pct(f.memory)}, ${f.sessions ?? "–"} sessions`),
    f && table(["Link", "State", "Address", ">In", ">Out"], f.links.map(l => [l.alias ? `${l.alias} (${l.name})` : l.name, badge(l.up ? "ok" : "down", l.up ? "Up" : "Down"), l.ip || "–", rate(l.rx), rate(l.tx)])),
    f && f.sla.length > 0 && table(["SD-WAN check", "Link", "State", ">Latency", ">Loss"], f.sla.map(l => [l.check, f.links.find(k => k.name === l.link)?.alias || l.link, badge(l.up ? "ok" : "down", l.up ? "Up" : "Down"), ms(l.latency), pct(l.loss)])));
}
/* the Caddy front door: sites, app servers, deploys */
const siteTable = rows => table(["Site", "State", "Served by", ">Time to answer", ">Certificate left"], rows.map(s => [
  h("a", { class: "plain", href: `https://${s.host}`, target: "_blank", rel: "noopener noreferrer" }, s.host),
  badge(s.ok ? "ok" : "critical", s.ok ? "Answers" : !s.trusted ? "Certificate not trusted" : s.code ? `Error ${s.code}` : "No answer"),
  { balanced: "All servers in service", prod: "Production only", pinned: "Production first", lease: "Lease holder first" }[s.mode] || s.mode,
  s.code ? ms(s.ms) : "–", s.cert_days == null ? "–" : `${Math.floor(s.cert_days)} days`]));
const adminLinks = () => JSON.parse(view.dataset.tools).map(([t, p]) => [t, view.dataset.admin + p]);
function sites() {
  const f = state.frontdoor, bad = (f.sites || []).filter(s => !s.ok), last = f.commits?.[0];
  return section("Sites and deploys", f, [["All sites and deploys", "#/sites"]], h("p", { class: "setup" }, f.summary + (f.sites ? "." : "")),
    bad.length > 0 && siteTable(bad),
    last && h("p", { class: "setup" }, `Latest commit ${ago(last.at)} by ${last.author}: ${last.subject}. ${last.summary}.`));
}
const STAGE = { done: "ok", failed: "critical", warning: "warning", none: "none" };
function commitRow(c) {
  const stage = s => h("li", {}, badge(STAGE[s.state] || "pending", s.title), s.detail && h("div", { class: "muted" }, s.detail));
  return [
    [h("div", {}, c.subject), c.url ? h("a", { href: c.url, target: "_blank", rel: "noopener noreferrer" }, c.short) : c.short],
    c.author, h("span", { class: "num" }, stamp(c.at)), badge(STAGE[c.overall] || "pending", c.summary),
    h("details", {}, h("summary", {}, `${c.stages.filter(s => s.state === "done").length} of ${c.stages.length} done`), h("ul", { class: "stages" }, c.stages.map(stage)))];
}
function sitesPage() {
  const f = state.frontdoor, part = (title, note, body) => h("section", {}, h("div", { class: "head" }, h("h2", {}, title), note && h("span", { class: "muted" }, note)), h("div", { class: "panel" }, body));
  return [h("div", { class: "head" }, h("h1", {}, "Sites and deploys"), badge(statusOf(f))), h("p", { class: "muted" }, f.summary),
    view.dataset.admin && h("div", { class: "chips" }, adminLinks().map(([t, u]) => h("a", { class: "button", href: u, target: "_blank", rel: "noopener noreferrer" }, t))),
    view.dataset.admin && h("p", { class: "muted note" }, "These tools open from the office lines and the VPN only."),
    f.problems.length > 0 && h("ul", { class: "alerts panel" }, f.problems.map(p => h("li", {}, mark(p.severity), h("span", { class: "msg" }, p.message)))),
    f.sites && [part("Sites", "Each is opened once every two minutes, from the front door's server.", siteTable(f.sites)), historySection("sites"),
      part("App servers behind the load balancer", "A server joins when its apps are ready and leaves when they are not.", table(["Server", "State", "Address", ">Weight", "Runs employee projects"], f.servers.map(s => [s.name,
        badge(s.in_service ? "ok" : "none", s.in_service ? "In service" : s.drained ? "Drained on purpose" : "Not in service"), s.address, s.weight ?? "–", s.lease ? "Yes" : "No"]))),
      part("Commits", f.gate === "warn" ? "The release gate only warns, so commits with failed tests still go live." : "",
        f.commits.length ? table(["Commit", "By", "When", "Result", "Stages"], f.commits.map(commitRow)) : h("p", { class: "setup" }, "No commits listed."))]];
}
const cut = (rows, n) => rows.slice(0, n);
function databases() {
  const rows = state.hosts.flatMap(x => (x.checks || []).filter(c => /sql/i.test(c.name)).map(c => ({ c, x })));
  const extra = state.hosts.flatMap(x => (x.deep?.services || []).filter(v => /^(mysql|postgresql|mssql)/.test(v.name) && !(x.checks || []).length)
    .map(v => ({ x, c: { name: v.name, ok: v.ok, detail: `Service is ${v.state}` } })));
  const all = [...rows, ...extra];
  if (!all.length) return null;
  const bad = all.some(r => r.c.ok === false);
  return h("section", {}, h("div", { class: "head" }, h("h2", {}, "Databases"), badge(bad ? "critical" : "ok")), h("div", { class: "panel" },
    table(["Database", "State", "Details"], all.map(({ c, x }) => [[c.name, h("div", { class: "muted" }, `${x.name}, ${x.address}${c.port ? `:${c.port}` : ""}`)],
      badge(c.ok == null ? "none" : c.ok ? "ok" : "critical", c.ok == null ? "Not checked" : c.ok ? "OK" : "Failing"), c.detail]))));
}
function firewall() {
  const f = state.firewall;
  return section("Firewall security", f, f.rules ? [["Rules and attacks", "#/firewall"]] : [], h("p", { class: "setup" }, f.summary + (f.rules ? "." : "")),
    f.threats?.length > 0 && threatTable(cut(f.threats, 5)));
}
const threatTable = rows => table(["Attack", "From", "Towards", "Result", "Last seen", ">Events"], rows.map(t => [t.what, [t.source, t.country && h("div", { class: "muted" }, t.country)],
  t.target || "–", badge(t.blocked ? "ok" : "critical", t.blocked ? "Blocked" : "Not blocked"), stamp(t.at), t.count.toLocaleString()]));
function firewallPage() {
  const f = state.firewall;
  return [h("a", { class: "back", href: "#/" }, "← Overview"), h("div", { class: "head" }, h("h1", {}, "Firewall security"), badge(statusOf(f))), h("p", { class: "muted" }, f.summary),
    f.rules && [
      f.problems.length > 0 && h("ul", { class: "alerts panel" }, f.problems.map(p => h("li", {}, mark(p.severity), h("span", { class: "msg" }, p.message)))),
      h("section", {}, h("div", { class: "head" }, h("h2", {}, "Attacks in the firewall's log")), h("div", { class: "panel" }, f.threats.length ? threatTable(f.threats) : h("p", { class: "setup" }, "None."))),
      h("section", {}, h("div", { class: "head" }, h("h2", {}, "Rules"), h("span", { class: "muted" }, "Any change raises an alert.")), h("div", { class: "panel" },
        table(["Rule", "State", "From", "To", "Service", "Note", ">Uses"], f.rules.map(r => [[r.name || "Unnamed", h("div", { class: "muted" }, `ID ${r.policyid}`)],
          badge("none", r.status !== "enable" ? "Off" : r.action === "accept" ? "Allow" : "Block"), [r.srcintf, h("div", { class: "muted" }, r.srcaddr)], [r.dstintf, h("div", { class: "muted" }, r.dstaddr)],
          r.service, r.risk ? badge(r.risk.startsWith("Open") ? "critical" : "warning", r.risk) : "", r.hits == null ? "–" : r.hits.toLocaleString()])))),
      h("section", {}, h("div", { class: "head" }, h("h2", {}, "Port forwards"), h("span", { class: "muted" }, "Open only while a rule that is on uses them.")), h("div", { class: "panel" },
        table(["Name", "Outside", "Inside"], f.forwards.map(v => [v.name, v.outside, v.inside]))))]];
}
/* a leading ">" right-aligns the column */
const sorts = {};
/* Numbers with units sort by size: "1 h 31 min" after "49 s", "2 GB" after "900 MB". */
const SCALE = { s: 1, min: 60, h: 3600, days: 86400, B: 1, KB: 1e3, MB: 1e6, GB: 1e9, TB: 1e12, "bit/s": 1, "kbit/s": 1e3, "Mbit/s": 1e6, "Gbit/s": 1e9, K: 1e3, M: 1e6 };
function sortValue(cell) {
  const t = (cell?.textContent ?? cell ?? "").trim(), parts = [...t.replace(/,/g, "").matchAll(/(-?[\d.]+)\s*([A-Za-z/]+|%)?/g)];
  return parts.length ? parts.slice(0, 2).reduce((n, [, v, u], i) => n + (i && !SCALE[u] ? 0 : v * (SCALE[u] || 1)), 0) : -Infinity;
}
function table(heads, rows) {
  const key = location.hash + heads.join(), body = h("tbody"), ths = [];
  const sort = () => {
    const s = sorts[key], list = rows.map(r => r.map((c, i) => h("td", { class: right[i] }, c)));
    if (s) list.sort((a, b) => s.dir * (right[s.col] ? sortValue(a[s.col]) - sortValue(b[s.col]) : a[s.col].textContent.localeCompare(b[s.col].textContent, undefined, { numeric: true })));
    body.replaceChildren(...list.map(c => h("tr", {}, c)));
    ths.forEach((t, i) => s?.col === i ? t.setAttribute("aria-sort", s.dir > 0 ? "ascending" : "descending") : t.removeAttribute("aria-sort"));
  };
  const right = heads.map(t => t.startsWith(">") ? "r" : null);
  heads.forEach((t, i) => {
    const text = t.replace(/^>/, "");
    ths.push(h("th", { class: right[i], scope: "col" }, text && rows.length > 1 ? h("button", { class: "sort", onclick: e => {
      const was = sorts[key]?.col === i ? sorts[key].dir : 0, first = right[i] ? -1 : 1;
      if (was === -first) delete sorts[key]; else sorts[key] = { col: i, dir: was ? -was : first };
      sort(); e.currentTarget.blur();
    } }, text) : text));
  });
  sort();
  return h("div", { class: "scroll" }, h("table", {}, h("thead", {}, h("tr", {}, ths)), body));
}
function awsLinks() {
  const base = `https://${view.dataset.region}.console.aws.amazon.com`, q = `region=${view.dataset.region}`;
  return [["AWS console", `${base}/console/home?${q}`], ["EC2", `${base}/ec2/home?${q}`], ["CloudWatch", `${base}/cloudwatch/home?${q}`]];
}
const aws = () => section("AWS", state.aws, [["AWS tools", "#/aws"], ...awsLinks()], h("p", { class: "setup" }, `${state.aws.summary}${state.aws.instances ? ` in ${state.aws.region}.` : ""}`), state.aws.instances?.length > 0 && instanceTable(state.aws));
function instanceTable(a) {
  const title = op => op[0].toUpperCase() + op.slice(1);
  const act = (i, op) => h("button", { onclick: () => confirmAction({
    title: `${title(op)} ${i.name}?`, label: `${title(op)} instance`, target: i.id, body: { kind: "ec2", op },
    what: op === "stop" ? "Everything on it goes offline until it is started again. Without an Elastic IP its public address changes." : op === "reboot" ? "It will be offline for a minute or two." : "AWS starts charging for it again." }) }, title(op));
  const canAct = a.instances.some(i => i.managed);
  return table(["Instance", "State", "Type", "Private IP", "Public IP", ">CPU", ...(canAct ? [""] : [])], a.instances.map(i => [
    [i.name, i.name !== i.id && h("div", { class: "muted" }, i.id)],
    badge(i.health === "impaired" ? "critical" : i.state === "running" && i.health !== "initializing" ? "ok" : "none", i.health === "impaired" ? "Failing checks" : i.health === "initializing" ? "Starting up" : title(i.state)),
    i.type, i.private_ip || "–", i.public_ip || "–", pct(i.cpu),
    ...(canAct ? [h("div", { class: "row-actions" }, i.managed && (i.state === "running" ? [act(i, "reboot"), act(i, "stop")] : i.state === "stopped" ? act(i, "start") : null))] : [])]));
}
function awsTables(a) {
  return [a.missing?.length > 0 && h("p", { class: "lead" }, `Some readings are missing because the AWS role lacks: ${a.missing.join(", ")}. The policy in deploy/aws-readonly-policy.json adds them.`),
    a.instances && h("section", {}, h("div", { class: "head" }, h("h2", {}, "Instances")), h("div", { class: "panel" }, instanceTable(a))),
    a.alarms?.length > 0 && h("section", {}, h("div", { class: "head" }, h("h2", {}, "CloudWatch alarms")), h("div", { class: "panel" }, table(["Alarm", "State", "Since", "Reason"], a.alarms.map(x => [x.name,
      badge(x.state === "ALARM" ? "critical" : x.state === "OK" ? "ok" : "none", x.state === "ALARM" ? "Firing" : x.state === "OK" ? "OK" : "No data"), stamp(x.since), x.reason]))))];
}
function backups() {
  const b = state.backups;
  if (!b.jobs?.length) return section("Backups and failover test", b, [], h("p", { class: "setup" }, b.summary));
  return section("Backups and failover test", b, [], h("p", { class: "setup" }, b.summary + "."), table(["Job", "State", ">Last finished", ">Took", ">Limit"], b.jobs.map(j => [
    [j.name, h("div", { class: "muted" }, `${j.what} on ${j.where}`)],
    [badge(j.ok == null ? "none" : j.ok ? "ok" : "critical", j.ok == null ? "Unknown" : j.ok ? "Current" : "Problem"), j.note && h("div", { class: "muted" }, j.note)],
    j.at ? ago(j.at) : "–", duration(j.took), `${j.max_age_hours} h`])));
}

/* server and internet detail */
const CHARTS = {
  host: [["CPU", ["cpu"], pct, 100], ["Memory", ["memory"], pct, 100], ["Fullest disk", ["disk"], pct, 100], ["Network", ["rx", "tx"], rate], ["MySQL connections", ["mysql_connections"], v => v == null ? "–" : String(Math.round(v))], ["Ping", ["latency"], ms]],
  sites: [["Average time to answer", ["site_ms"], ms], ["Sites that answer", ["sites_up"], v => v == null ? "–" : String(+v.toFixed(1))]],
  internet: [["Ping to the internet", ["latency"], ms], ["Traffic on all lines", ["rx", "tx"], rate], ["Packet loss", ["loss"], pct, 100]],
};
const NAMES = { rx: "In", tx: "Out" };
function historySection(kind) {
  const seg = (items, now, set) => h("div", { class: "seg" }, items.map(([v, t]) => h("button", { "aria-pressed": String(v === now), onclick: () => { set(v); historyKey = ""; render(); } }, t)));
  return h("section", { id: "history" }, h("div", { class: "head" }, h("h2", {}, "History"), h("div", { class: "end" },
    seg([["1h", "1 hour"], ["6h", "6 hours"], ["24h", "24 hours"], ["7d", "7 days"]], range, v => { range = v; }),
    seg([[false, "Charts"], [true, "Tables"]], asTable, v => { asTable = v; }))),
    h("div", { class: "charts loading" }, CHARTS[kind].map(([t]) => h("div", { class: "panel chart", style: { "min-height": "226px" } }, h("div", { class: "title" }, h("h3", {}, t))))));
}
async function loadHistory(source, kind, force) {
  const key = [source, range, asTable].join();
  if (!force && key === historyKey && Date.now() - historyAt < 60000) return;
  historyKey = key; historyAt = Date.now();
  let defs = CHARTS[kind];
  if (kind === "host") {
    const s = state.hosts.find(x => `host:${x.id}` === source);
    defs = defs.filter(d => d[0] === "Ping" || (d[0] === "MySQL connections" ? s.checks?.some(c => c.type === "mysql_exporter") : s.system));
  }
  const data = await api(`/api/history?source=${encodeURIComponent(source)}&range=${range}&metrics=${defs.flatMap(d => d[1])}`);
  const box = $("#history .charts");
  if (!box || historyKey !== key) return; // the page changed while loading
  box.className = "charts";
  const cards = defs.map(([title, metrics, format, max]) => {
    const series = metrics.map((m, i) => ({ name: NAMES[m] || title, values: data.series[m], color: `var(--series-${i + 1})` }));
    const last = s => s.values.findLast(v => v != null);
    const card = h("div", { class: "panel chart" }, h("div", { class: "title" }, h("h3", {}, title),
      series.length > 1 && series.map(s => h("span", { class: "key", style: { "--c": s.color } }, s.name)),
      h("span", { class: "now num" }, series.some(s => last(s) != null) ? "Latest " + series.map(s => format(last(s))).join(" / ") : "")));
    return { card, opts: { times: data.times, series, format, max, label: `${title}, last ${range}` } };
  });
  box.replaceChildren(...cards.map(c => c.card));
  for (const { card, opts } of cards) {
    if (asTable) card.append(table(["Time", ...opts.series.map(s => ">" + s.name)], opts.times.map((t, i) => [stamp(t), ...opts.series.map(s => opts.format(s.values[i]))]).reverse()));
    else lineChart(card, opts);
  }
}
function serverPage(id) {
  const s = state.hosts.find(x => x.id === id);
  if (!s) return [h("a", { class: "back", href: "#/" }, "← Overview"), h("p", {}, "No such server.")];
  const y = s.system, fact = (t, v) => v && h("div", {}, h("dt", {}, t), h("dd", {}, v));
  const disks = y && h("section", {}, h("div", { class: "head" }, h("h2", {}, "Disks")), h("div", { class: "panel" },
    table(["Mounted at", ">Size", ">Free", ">Used"], y.disks.map(d => [[d.mount, h("div", { class: "muted" }, d.device)], bytes(d.size), bytes(d.avail),
      h("div", { class: `meter ${level("disk", d.percent)}` }, h("span", {}, pct(d.percent)), h("i", { style: { "--v": `${d.percent}%` } }))]))));
  const d = s.deep || {}, panel = (title, note, t) => h("section", {}, h("div", { class: "head" }, h("h2", {}, title), note && h("span", { class: "muted" }, note)), h("div", { class: "panel" }, t));
  const checks = s.checks?.length > 0 && panel("Databases and ports", "", table(["Name", "State", "Details"], s.checks.map(c => [[c.name, h("div", { class: "muted" }, `Port ${c.port}`)],
    badge(c.ok == null ? "none" : c.ok ? "ok" : "critical", c.ok == null ? "Not checked" : c.ok ? "OK" : "Failing"), h("span", { class: "muted" }, c.detail)])));
  const services = d.services?.length > 0 && panel("Services", "", table(["Service", "State", ">Restarts", ""], d.services.map(v => [v.name,
    badge(v.ok ? "ok" : "critical", v.state), v.restarts.toLocaleString(), h("div", { class: "row-actions" }, v.state !== "not found" && h("button", { onclick: () => openLogs(s.id, "service", v.name, `${v.name} on ${s.name}`) }, "Logs"), v.control && h("button", { onclick: () => confirmAction({
      title: `Restart ${v.name}?`, what: `${v.name} on ${s.name} will be unavailable while it restarts.`, target: v.name, label: "Restart service", body: { kind: "service", op: "restart", host: s.id } }) }, "Restart"))])));
  const vms = d.vms?.length > 0 && panel("Virtual machines", "", table(["Name", "State"], d.vms.map(v => [v.name, badge(v.ok ? "ok" : "critical", v.ok ? "Running" : "Not running")])));
  const tone = { running: "ok", unhealthy: "warning", stopped: "none" };
  const logs = (kind, name) => h("button", { onclick: () => openLogs(s.id, kind, name, `${name} on ${s.name}`) }, "Logs");
  const appBox = h("div"), paintApps = () => {
    const f = F.app.toLowerCase(), rows = d.apps.filter(x => (F.appState === "all" || (F.appState === "problem") === !["running", "stopped"].includes(x.state)) && (!f || `${x.name} ${x.image}`.toLowerCase().includes(f)));
    appBox.replaceChildren(rows.length ? table(["App", "State", ">Restarts", "Image", ""], rows.map(x => [x.name, badge(tone[x.state] || "critical", x.state[0].toUpperCase() + x.state.slice(1) + (x.ignored ? " (ignored)" : "")),
      x.restarts.toLocaleString(), h("span", { class: "muted" }, x.image), h("div", { class: "row-actions" }, logs("container", x.name))])) : h("p", { class: "setup" }, d.apps.length ? "No container matches." : "No containers on this server."));
  };
  if (d.apps) paintApps();
  const apps = d.apps && h("section", {}, h("div", { class: "head" }, h("h2", {}, "Containers"), h("span", { class: "muted" }, "A blue and green pair counts as one app."), h("div", { class: "end" },
    h("div", { class: "seg" }, [["all", "All"], ["problem", "Problems"]].map(([k, t]) => h("button", { "aria-pressed": String(F.appState === k), onclick: e => { F.appState = k; e.currentTarget.parentNode.childNodes.forEach(b => b.setAttribute("aria-pressed", String(b === e.currentTarget))); e.currentTarget.blur(); paintApps(); } }, t))),
    search("appfilter", F.app, "Filter containers", v => { F.app = v; paintApps(); }))), h("div", { class: "panel" }, appBox));
  return [h("a", { class: "back", href: "#/" }, "← Overview"),
    h("div", { class: "head" }, h("h1", {}, s.name), badge(statusOf(s))),
    h("p", { class: "muted" }, `${s.address} · ${s.role}`),
    problemsOf(s).length > 0 && h("ul", { class: "alerts panel" }, problemsOf(s).map(p => h("li", {}, mark(p.severity), h("span", { class: "msg" }, p.message)))),
    [...(s.notes || []), ...(d.notes || []), ...(d.status === "setup" || d.status === "unknown" ? [`Services, containers and crashes are not checked. ${d.summary}`] : [])].map(n => h("p", { class: "lead" }, n)),
    h("dl", { class: "facts" }, fact("Host name", y?.hostname), fact("System", y?.os), fact("Running for", y && duration(y.uptime)),
      fact("Cores", y?.cores), fact("Load, 1 / 5 / 15 min", y && y.load.map(v => v?.toFixed(2)).join(" / ")), fact("Memory free", y && `${bytes(y.memory_available)} of ${bytes(y.memory_total)}`),
      fact("Swap used", y?.swap != null && pct(y.swap)), fact("Hottest sensor", y?.temperature && `${Math.round(y.temperature)} °C`), fact("Answered, 24 h", `${availability(s)} of ${s.availability.checks} checks`)),
    s.deep && s.status !== "standby" && h("section", {}, h("div", { class: "head" }, h("h2", {}, "Ask this server"), h("span", { class: "muted" }, "Runs now and changes nothing.")),
      h("div", { class: "chips" }, CHECKS.map(c => h("button", { onclick: () => openDiag(s, c) }, c.title)))),
    Object.entries(SERVERS).filter(([, v]) => v === s.id).map(([label]) => h("p", { class: "lead" }, h("a", { href: "#/metrics", onclick: () => { M.server = label; M.tab = "board"; M.zoom = null; } }, "Prometheus charts for this server"))),
    historySection("host"), h("div", { class: "two", style: { "margin-top": "36px" } }, h("div", { class: "stack" }, checks, disks, vms), services), apps];
}
async function activityPage() {
  const d = await api("/api/activity"), who = s => state.hosts.find(x => `host:${x.id}` === s)?.name || { internet: "Internet", aws: "AWS", backups: "Backups", firewall: "Firewall", frontdoor: "Sites" }[s] || state.hosts.find(x => `deep:${x.id}` === s)?.name || s;
  return [h("h1", {}, "Activity"),
    h("section", {}, h("div", { class: "head" }, h("h2", {}, "Resolved problems")), h("div", { class: "panel" }, d.alerts.length
      ? table(["Problem", "Where", "Started", ">Lasted"], d.alerts.map(a => [badge(a.severity, a.message), who(a.source), stamp(a.opened_at), duration(a.closed_at - a.opened_at)]))
      : h("p", { class: "setup" }, "None yet. Problems move here once they clear."))),
    h("section", {}, h("div", { class: "head" }, h("h2", {}, "Who did what")), h("div", { class: "panel" },
      table(["When", "User", "Action", "Target", "Result"], d.audit.map(a => [stamp(a.ts), a.user, a.action, a.target || "–", badge(a.ok ? "ok" : "critical", a.ok ? "Done" : "Failed"), ]))))];
}

/* routing and refresh */
async function render() {
  const here = location.hash, [, page = "", id] = here.split("/");
  document.querySelectorAll("nav a").forEach(a => a.toggleAttribute("aria-current", a.dataset.page === (["activity", "sites", "metrics", "aws"].includes(page) ? page : "overview")));
  let kids, history;
  if (page === "activity") kids = await activityPage();
  else if (page === "metrics") { try { kids = await metricsPage(); } catch (e) { kids = [h("h1", {}, "Metrics"), h("p", { class: "form-error" }, e.message)]; } }
  else if (page === "aws") kids = awsPage();
  else if (page === "server") { kids = serverPage(id); history = state.hosts.some(x => x.id === id) && [`host:${id}`, "host"]; }
  else if (page === "sites") { kids = sitesPage(); history = state.frontdoor.sites && ["frontdoor", "sites"]; }
  else if (page === "firewall") kids = firewallPage();
  else if (page === "internet") {
    kids = [h("a", { class: "back", href: "#/" }, "← Overview"), h("div", { class: "head" }, h("h1", {}, "Internet"), badge(statusOf(state.internet))), h("p", { class: "muted" }, state.internet.summary), historySection("internet")];
    history = ["internet", "internet"];
  } else kids = [headline(), alertList(), pinnedCharts(), servers(), sites(), databases(), internet(), firewall(), aws(), backups()];
  if (here !== location.hash) return; // the reader moved on while this was loading
  const old = $("#history .charts"), same = history && historyKey === [history[0], range, asTable].join();
  kids = kids.flat(3).filter(Boolean);
  view.replaceChildren(...kids);
  if (history) {
    if (same && old) $("#history .charts").replaceWith(old); // keep drawn charts between refreshes
    try { await loadHistory(...history, !old); } catch (e) { historyKey = ""; toast(e.message); }
  }
}
/* Desktop notifications, for as long as the dashboard is open in some tab. */
const notifying = () => "Notification" in window && Notification.permission === "granted" && localStorage.getItem("idash.notify") === "1";
let known = null;
async function toggleNotify(e) {
  e.currentTarget.blur();
  if (notifying()) { localStorage.removeItem("idash.notify"); toast("Notifications are off"); return render(); }
  if (await Notification.requestPermission() !== "granted") return toast("This browser blocks notifications for this page. Allow them in its site settings.");
  localStorage.setItem("idash.notify", "1");
  toast("You will get a notification for each new critical problem while this page is open in a tab"); render();
}
function announce() {
  const critical = state.alerts.filter(a => a.severity === "critical"), fresh = known ? critical.filter(a => !known.has(a.id)) : [];
  known = new Set(critical.map(a => a.id));
  if (!fresh.length || !notifying()) return;
  const n = new Notification(fresh.length === 1 ? "Critical problem" : `${fresh.length} new critical problems`, { body: fresh.slice(0, 4).map(a => a.message).join("\n"), tag: `idash-${fresh[0].id}` });
  n.onclick = () => { focus(); location.hash = "#/"; n.close(); };
}
async function refresh() {
  try {
    state = await api("/api/state");
    announce();
    if (document.hidden) return;
    const b = $("#offline");
    b.hidden = !state.hosts.every(x => ["down", "standby"].includes(x.status));
    b.textContent = "No server answers at all. The fault may be this machine's own network or WireGuard connection.";
    // Redrawing under someone's typing or tabbing would throw away their place.
    const own = ["#/metrics", "#/aws"].includes(location.hash) && view.childElementCount > 1; // these pages refresh themselves
    if (!own && !document.querySelector("dialog[open]") && !view.contains(document.activeElement) && !view.querySelector("details[open]")) await render();
  } catch (e) {
    const b = $("#offline");
    b.textContent = `These readings are old: the dashboard itself is not answering (${e.message}).`;
    b.hidden = false;
  }
}
$("#check").onclick = e => attempt(e.target, async () => { await api("/api/check", {}); toast("Checking everything now"); setTimeout(refresh, 6000); });
$("#logout").onclick = async () => { await api("/api/logout", {}); location.href = BASE + "/login"; };
addEventListener("hashchange", () => { document.activeElement?.blur(); scrollTo(0, 0); if (state) render().catch(e => toast(e.message)); });
let resizeTimer;
addEventListener("resize", () => { clearTimeout(resizeTimer); resizeTimer = setTimeout(() => { if ($("#history") && state) { historyKey = ""; render(); } }, 200); });
refresh();
let turn = 0;
setInterval(() => { turn++; if (!document.hidden || (notifying() && turn % 6 === 0)) refresh(); }, 10000);
document.addEventListener("visibilitychange", () => { if (!document.hidden) refresh(); });
