"use strict";
/* Metrics (Prometheus), AWS and log viewer pages. Uses the helpers in app.js. */

/* ---------- Metrics ---------- */
const SLOTS = 8, SPANS = [["900", "15 min"], ["3600", "1 hour"], ["21600", "6 hours"], ["86400", "24 hours"], ["604800", "7 days"], ["1296000", "15 days"]];
const PRESETS = [
  ["Servers", [
    ["CPU used", '100 * (1 - avg by (server) (rate(node_cpu_seconds_total{mode="idle"}[5m])))', "percent"],
    ["Memory used", "100 * (1 - node_memory_MemAvailable_bytes / node_memory_MemTotal_bytes)", "percent"],
    ["Disk used", '100 * (1 - node_filesystem_avail_bytes{fstype=~"ext4|xfs"} / node_filesystem_size_bytes)', "percent"],
    ["Disk space left", 'node_filesystem_avail_bytes{mountpoint="/"}', "bytes"],
    ["Hours until disk is full", '(node_filesystem_avail_bytes{mountpoint="/"} / -deriv(node_filesystem_avail_bytes{mountpoint="/"}[1h]) / 3600) > 0 < 240', "number"],
    ["Load per core", 'max by (server) (node_load5) / count by (server) (node_cpu_seconds_total{mode="idle"})', "number"],
    ["Network in", 'sum by (server) (rate(node_network_receive_bytes_total{device=~"e.*|wg0"}[5m]))', "rate"],
    ["Network out", 'sum by (server) (rate(node_network_transmit_bytes_total{device=~"e.*|wg0"}[5m]))', "rate"],
    ["Disk busy", "100 * rate(node_disk_io_time_seconds_total[5m])", "percent"],
    ["Open connections", "node_netstat_Tcp_CurrEstab", "number"]]],
  ["MySQL", [
    ["Connections", "mysql_global_status_threads_connected", "number"],
    ["Share of connection limit", "100 * mysql_global_status_threads_connected / mysql_global_variables_max_connections", "percent"],
    ["Queries per second", "rate(mysql_global_status_queries[5m])", "number"],
    ["Slow queries per minute", "60 * rate(mysql_global_status_slow_queries[10m])", "number"],
    ["Refused connections per hour", 'increase(mysql_global_status_connection_errors_total{error="max_connections"}[1h])', "number"],
    ["Failed logins per minute", "60 * rate(mysql_global_status_aborted_connects[10m])", "number"],
    ["Data read from disk", "rate(mysql_global_status_innodb_data_read[5m])", "bytes"]]],
  ["Monitoring", [["Targets up", "up", "number"], ["Scrape time, seconds", "scrape_duration_seconds", "number"]]],
];
function compact(v) {
  if (v == null) return "–";
  const a = Math.abs(v);
  if (a >= 1e4) return Intl.NumberFormat("en", { notation: "compact", maximumFractionDigits: 1 }).format(v);
  return String(+v.toPrecision(a >= 100 ? 4 : 3));
}
const UNITS = { percent: v => v == null ? "–" : `${+v.toFixed(v < 10 ? 1 : 0)}%`, bytes: v => v != null && v < 0 ? `-${bytes(-v)}` : bytes(v), rate, number: compact };
const CAP = { percent: 100 };
const store = (k, v) => v === undefined ? JSON.parse(localStorage.getItem(`idash.${k}`) || "null") : localStorage.setItem(`idash.${k}`, JSON.stringify(v));
/* Every chart here has one line per server, so a server keeps one colour on the whole board. */
const BOARD = [
  ["Server", [
    ["CPU used", PRESETS[0][1][0][1], "percent"],
    ["Memory used", "100 * (1 - sum by (server) (node_memory_MemAvailable_bytes) / sum by (server) (node_memory_MemTotal_bytes))", "percent"],
    ["Main disk used", '100 * (1 - max by (server) (node_filesystem_avail_bytes{mountpoint="/"}) / max by (server) (node_filesystem_size_bytes{mountpoint="/"}))', "percent"],
    ["Disk busy", "100 * max by (server) (rate(node_disk_io_time_seconds_total[5m]))", "percent"],
    ["Load per core", PRESETS[0][1][5][1], "number"],
    ["Swap used", "sum by (server) (node_memory_SwapTotal_bytes - node_memory_SwapFree_bytes)", "bytes"],
    ["Network in", PRESETS[0][1][6][1], "rate"],
    ["Network out", PRESETS[0][1][7][1], "rate"],
    ["Open connections", "max by (server) (node_netstat_Tcp_CurrEstab)", "number"],
    ["Files open", "max by (server) (node_filefd_allocated)", "number"]]],
  ["MySQL", [
    ["Connections", "max by (server) (mysql_global_status_threads_connected)", "number"],
    ["Share of connection limit", "100 * max by (server) (mysql_global_status_threads_connected) / max by (server) (mysql_global_variables_max_connections)", "percent"],
    ["Queries per second", "sum by (server) (rate(mysql_global_status_queries[5m]))", "number"],
    ["Slow queries per minute", "60 * sum by (server) (rate(mysql_global_status_slow_queries[10m]))", "number"],
    ["Reads served from memory", "100 * (1 - sum by (server) (rate(mysql_global_status_innodb_buffer_pool_reads[5m])) / sum by (server) (rate(mysql_global_status_innodb_buffer_pool_read_requests[5m])))", "percent"],
    ["Temporary tables written to disk, per minute", "60 * sum by (server) (rate(mysql_global_status_created_tmp_disk_tables[5m]))", "number"],
    ["Refused connections per hour", 'sum by (server) (increase(mysql_global_status_connection_errors_total{error="max_connections"}[1h]))', "number"],
    ["Failed logins per minute", "60 * sum by (server) (rate(mysql_global_status_aborted_connects[10m]))", "number"]]],
];
const M = { tab: "board", query: PRESETS[0][1][0][1], title: "CPU used", unit: "percent", span: "86400", zoom: null, live: false, server: "", shows: "", data: null, slots: {}, names: null, seq: 0 };

const SERVERS = JSON.parse(view.dataset.servers); // Prometheus label: host id
const serverHost = label => state.hosts.find(x => x.id === SERVERS[label]);
const serverName = label => serverHost(label) ? `${serverHost(label).address} (${label})` : label;
const seriesName = l => {
  const { __name__: n, ...rest } = l, keep = Object.entries(rest).filter(([k]) => !(k === "job" && rest.server) && !(k === "instance" && rest.server) && k !== "fstype");
  return keep.length ? keep.map(([k, v]) => k === "server" ? serverName(v) : `${k}=${v}`).join(", ") : n || "Result";
};
const pins = () => store("pins") || [];
function segment(items, now, set) {
  return h("div", { class: "seg" }, items.map(([v, t]) => h("button", { type: "button", "aria-pressed": String(v === now), onclick: () => set(v) }, t)));
}
async function metricsPage() {
  const tabs = segment([["board", "Board"], ["explore", "Explore"], ["targets", "Targets"], ["rules", "Alert rules"], ["status", "Server"]], M.tab, v => { M.tab = v; render(); });
  const head = [h("div", { class: "head" }, h("h1", {}, "Metrics"), h("div", { class: "end" }, view.dataset.prometheus && h("a", { href: view.dataset.prometheus, target: "_blank", rel: "noopener noreferrer" }, "Open Prometheus"))), tabs];
  if (M.tab === "board") return [...head, ...boardPage()];
  if (M.tab === "targets") {
    const t = await api("/api/prom/targets");
    return [...head, h("section", {}, h("div", { class: "head" }, h("h2", {}, `${t.filter(x => x.health === "up").length} of ${t.length} targets up`)), h("div", { class: "panel" },
      table(["Job", "State", "Server", "Address", "Problem", ">Scrape time"], t.map(x => [x.job, badge(x.health === "up" ? "ok" : "down", x.health === "up" ? "Up" : "Down"), x.server ? serverName(x.server) : "–", x.url, h("span", { class: "muted" }, x.error || "–"), `${Math.round(x.seconds * 1000)} ms`]))))];
  }
  if (M.tab === "rules") {
    const r = await api("/api/prom/rules");
    return [...head, h("section", {}, h("div", { class: "panel" }, r.length ? table(["Rule", "State", "Group", "Query"], r.map(x => [x.name, badge(x.state === "firing" ? "critical" : x.state === "pending" ? "warning" : "ok", x.state || x.type), x.group, h("code", {}, x.query)]))
      : h("p", { class: "setup" }, "Prometheus has no alert rules. This dashboard raises its own alerts on the Overview page.")))];
  }
  if (M.tab === "status") {
    const s = await api("/api/prom/status");
    return [...head, h("dl", { class: "facts" }, [["Version", s.version], ["History kept", s.retention], ["Series stored", s.series.toLocaleString()], ["Running since", stamp(Date.parse(s.started) / 1000)]].map(([t, v]) => h("div", {}, h("dt", {}, t), h("dd", {}, v)))),
      h("section", {}, h("div", { class: "head" }, h("h2", {}, "Metrics with the most series")), h("div", { class: "panel" }, table(["Metric", ">Series"], s.biggest.map(b => [h("button", { class: "link", onclick: () => explore(b.name, b.name, "number") }, b.name), b.value.toLocaleString()]))))];
  }
  const box = h("textarea", { id: "promql", rows: 2, spellcheck: "false", "aria-label": "PromQL query", "aria-controls": "suggest" });
  box.value = M.query;
  const list = h("ul", { id: "suggest", class: "suggest", hidden: true });
  suggest(box, list);
  const form = h("form", { class: "query panel", onsubmit: e => { e.preventDefault(); explore(box.value, "", "number"); } },
    h("div", { class: "grow" }, box, list),
    h("div", { class: "query-actions" }, h("button", { class: "primary" }, "Run"),
      h("button", { type: "button", onclick: () => { const p = pins(), i = p.findIndex(x => x.query === M.query); i < 0 ? p.push({ title: M.title || M.query, query: M.query, unit: M.unit }) : p.splice(i, 1); store("pins", p.slice(-8)); toast(i < 0 ? "Pinned to Overview" : "Removed from Overview"); render(); } }, pins().some(p => p.query === M.query) ? "Unpin" : "Pin to Overview")));
  setTimeout(runQuery);
  return [...head, h("div", { class: "explore" },
    h("aside", { "aria-label": "Ready-made charts" }, PRESETS.map(([g, items]) => h("div", {}, h("h3", {}, g), items.map(([t, q, u]) => h("button", { class: "preset", "aria-pressed": String(q === M.query), onclick: () => explore(q, t, u) }, t))))),
    h("div", { class: "explore-main" },
      serverPicker(), form,
      h("div", { class: "head controls" }, segment(SPANS, M.zoom ? "" : M.span, v => { M.span = v; M.zoom = null; render(); }), M.zoom && h("button", { onclick: () => { M.zoom = null; render(); } }, "Reset zoom"),
        h("div", { class: "end" }, h("label", { class: "pick" }, "Unit ", h("select", { onchange: e => { M.unit = e.target.value; drawQuery(); } }, [["number", "Number"], ["percent", "Percent"], ["bytes", "Bytes"], ["rate", "Bits per second"]].map(([v, t]) => h("option", { value: v, selected: v === M.unit }, t)))),
          h("label", { class: "pick" }, h("input", { type: "checkbox", checked: M.live, onchange: e => { M.live = e.target.checked; if (M.live) { M.zoom = null; runQuery(); } } }), " Live"))),
      h("div", { id: "result" }, h("div", { class: "panel chart big" }, h("p", { class: "muted" }, "Loading…")))))];
}
function serverPicker() {
  return h("div", { class: "head servers-pick" }, segment([["", "All servers"], ...Object.keys(SERVERS).filter(serverHost).map(k => [k, serverHost(k).address])], M.server, v => { M.server = v; M.zoom = null; render(); }),
    M.server && h("a", { href: `#/server/${SERVERS[M.server]}` }, serverHost(M.server).name));
}
const slotOf = label => Object.keys(SERVERS).sort().indexOf(label) + 1 || SLOTS;
function boardPage() {
  setTimeout(loadBoard);
  return [h("div", { class: "board-tools" }, serverPicker(),
    h("div", { class: "head controls" }, segment(SPANS, M.zoom ? "" : M.span, v => { M.span = v; M.zoom = null; render(); }), M.zoom && h("button", { onclick: () => { M.zoom = null; render(); } }, "Reset zoom"),
      !M.server && Object.keys(SERVERS).filter(serverHost).map(k => h("span", { class: "key", style: { "--c": `var(--series-${slotOf(k)})` } }, serverHost(k).address)),
      h("div", { class: "end" }, h("span", { class: "muted" }, "Drag across any chart to zoom them all"),
        h("label", { class: "pick" }, h("input", { type: "checkbox", checked: M.live, onchange: e => { M.live = e.target.checked; if (M.live) { const was = M.zoom; M.zoom = null; was ? render() : loadBoard(); } } }), " Live")))),
    h("div", { id: "lastrun" }),
    h("div", { id: "board" }, BOARD.map(([g, items]) => h("section", { "data-group": g }, h("div", { class: "head" }, h("h2", {}, g)), h("div", { class: "charts" }, items.map(([t, q, u]) =>
      h("div", { class: "panel chart loading" }, h("div", { class: "title" }, h("h3", {}, h("button", { class: "link", title: "Open in Explore", onclick: () => explore(q, t, u) }, t)), h("span", { class: "now num" })), h("div", { class: "space" })))))))];
}
async function loadBoard() {
  const me = ++M.seq, end = M.zoom ? M.zoom[1] : Math.floor(Date.now() / 1000), start = M.zoom ? M.zoom[0] : end - Number(M.span);
  const marks = [], sections = [...document.querySelectorAll("#board section")];
  lastRun(me);
  await Promise.all(BOARD.map(async ([, items], g) => {
    const cards = [...sections[g].querySelectorAll(".chart")];
    const found = await Promise.all(items.map(async ([title, query, unit], i) => {
      const card = cards[i], now = card.querySelector(".now");
      try {
        const d = await api(rangeUrl(query, start, end, M.server));
        if (me !== M.seq || !card.isConnected) return true;
        card.querySelectorAll(".space, .form-error").forEach(x => x.remove());
        const series = d.series.sort((a, b) => slotOf(a.labels.server) - slotOf(b.labels.server)).map(s => ({ name: serverHost(s.labels.server)?.address || seriesName(s.labels), values: s.values, color: `var(--series-${slotOf(s.labels.server)})` }));
        now.textContent = series.map(s => UNITS[unit](s.values.findLast(v => v != null))).join(" / ");
        const mine = marks.length;
        marks.push(null);
        marks[mine] = lineChart(card, { times: d.times, series, format: UNITS[unit], cap: CAP[unit], label: title, onzoom: (a, b) => { M.zoom = [a, Math.max(b, a + 300)]; M.live = false; render(); },
          onhover: at => marks.forEach((m, k) => { if (k !== mine) m?.(at); }) });
        return series.length > 0;
      } catch (e) {
        if (me !== M.seq) return true;
        now.textContent = ""; card.querySelector(".space")?.remove(); card.querySelector(".form-error")?.remove();
        card.append(h("p", { class: "form-error" }, e.message));
        return true;
      } finally { if (me === M.seq) card.classList.remove("loading"); }
    }));
    if (me === M.seq) sections[g].hidden = g > 0 && !found.some(Boolean); // this server has no such database
  }));
}
/* A standby server is nearly always off, so offer the last time it ran. */
async function lastRun(me) {
  const host = M.server && serverHost(M.server), box = $("#lastrun");
  if (!host || host.status !== "standby" || M.zoom) return;
  try {
    const r = await api(`/api/prom/instant?query=${encodeURIComponent(`max(max_over_time(timestamp(up{server="${M.server}"} == 1)[15d:1m]))`)}`), at = r.series[0]?.value;
    if (me !== M.seq || !box.isConnected) return;
    box.replaceChildren(h("div", { class: "panel pad note-row" }, h("span", {}, at ? `${host.address} is switched off until it is needed. It last ran on ${stamp(at)}.` : `${host.address} is switched off until it is needed. It has not run in the last 15 days.`),
      at && h("button", { onclick: () => { M.zoom = [Math.floor(at) - 3000, Math.floor(at) + 600]; M.live = false; render(); } }, "Show that run")));
  } catch { /* the charts say what is wrong */ }
}
function explore(query, title, unit) {
  Object.assign(M, { tab: "explore", query: query.trim(), title, unit, zoom: null, data: null, slots: {}, shows: "" });
  if (location.hash === "#/metrics") render(); else location.hash = "#/metrics";
}
/* Complete the metric name under the cursor. */
async function suggest(box, list) {
  let picks = [], at = 0;
  const word = () => /[a-zA-Z_:][\w:]*$/.exec(box.value.slice(0, box.selectionStart))?.[0] || "";
  const choose = m => {
    const end = box.selectionStart, start = end - word().length;
    box.setRangeText(m.name, start, end, "end"); list.hidden = true; box.focus();
  };
  const show = () => {
    const w = word().toLowerCase();
    picks = w.length < 2 || !M.names ? [] : M.names.filter(m => m.name.toLowerCase().includes(w) && m.name !== word()).sort((a, b) => a.name.toLowerCase().indexOf(w) - b.name.toLowerCase().indexOf(w)).slice(0, 12);
    at = 0; paint();
  };
  const paint = () => {
    list.hidden = !picks.length;
    list.replaceChildren(...picks.map((m, i) => h("li", { class: i === at ? "on" : "", onpointerdown: e => { e.preventDefault(); choose(m); } }, h("strong", {}, m.name), h("span", {}, m.help))));
  };
  box.addEventListener("input", show);
  box.addEventListener("blur", () => { list.hidden = true; });
  box.addEventListener("keydown", e => {
    if (!list.hidden && ["ArrowDown", "ArrowUp"].includes(e.key)) { e.preventDefault(); at = (at + (e.key === "ArrowDown" ? 1 : picks.length - 1)) % picks.length; paint(); }
    else if (!list.hidden && (e.key === "Tab" || e.key === "Enter")) { e.preventDefault(); choose(picks[at]); }
    else if (e.key === "Escape") list.hidden = true;
    else if (e.key === "Enter" && !e.shiftKey) { e.preventDefault(); box.form.requestSubmit(); }
  });
  if (!M.names) try { M.names = await api("/api/prom/metrics"); } catch { /* typing still works without suggestions */ }
}
const rangeUrl = (q, start, end, server = "") => `/api/prom/range?query=${encodeURIComponent(q)}&start=${start}&end=${end}&server=${encodeURIComponent(server)}`;
async function runQuery() {
  const me = ++M.seq, end = M.zoom ? M.zoom[1] : Math.floor(Date.now() / 1000), start = M.zoom ? M.zoom[0] : end - Number(M.span);
  $("#result")?.classList.add("loading");
  try {
    const data = await api(rangeUrl(M.query, start, end, M.server));
    if (me !== M.seq) return; // a newer query replaced this one
    M.data = data;
    // A series keeps its colour while it stays on the chart. Another query or server fills the free ones.
    const ids = data.series.map(s => JSON.stringify(s.labels)), shows = M.query + M.server;
    M.slots = Object.fromEntries(Object.entries(M.slots).filter(([k]) => ids.includes(k)));
    if (M.shows !== shows) ids.forEach(k => {
      const free = [...Array(SLOTS).keys()].map(i => i + 1).find(i => !Object.values(M.slots).includes(i));
      if (free && !M.slots[k]) M.slots[k] = free;
    });
    M.shows = shows;
    drawQuery();
  } catch (e) {
    if (me === M.seq) $("#result")?.replaceChildren(h("div", { class: "panel pad" }, h("p", { class: "form-error", role: "alert" }, e.message)));
  } finally { $("#result")?.classList.remove("loading"); }
}
function drawQuery() {
  const box = $("#result"), d = M.data;
  if (!box || !d) return;
  const fmt = UNITS[M.unit], shown = d.series.filter(s => M.slots[JSON.stringify(s.labels)]);
  const card = h("div", { class: "panel chart big" }, h("div", { class: "title" }, h("h2", {}, M.title || M.query), h("span", { class: "now" }, d.series.length ? "Drag across the chart to zoom in" : "")));
  const rows = d.series.map(s => {
    const k = JSON.stringify(s.labels), slot = M.slots[k], v = s.values.filter(x => x != null);
    return [h("label", { class: "pick series" }, h("input", { type: "checkbox", checked: !!slot, onchange: e => {
      if (!e.target.checked) delete M.slots[k];
      else {
        const free = [...Array(SLOTS).keys()].map(i => i + 1).find(i => !Object.values(M.slots).includes(i));
        if (!free) { e.target.checked = false; toast(`The chart shows ${SLOTS} at a time. Untick one first.`); return; }
        M.slots[k] = free;
      }
      drawQuery();
    } }), h("i", { class: "swatch", style: { background: slot ? `var(--series-${slot})` : "transparent" } }), seriesName(s.labels)),
    fmt(s.values.findLast(x => x != null)), fmt(v.length ? Math.min(...v) : null), fmt(v.length ? v.reduce((a, b) => a + b, 0) / v.length : null), fmt(v.length ? Math.max(...v) : null)];
  });
  const off = M.server && !d.series.length && serverHost(M.server);
  if (off) card.append(h("p", { class: "muted" }, off.status === "standby" ? `${off.address} sent nothing in this period: it is switched off until it is needed. A longer period shows when it last ran.`
    : `This query has no result for ${off.address} in this period.`));
  box.replaceChildren(card, d.series.length ? h("div", { class: "panel" }, table(["Series", ">Latest", ">Lowest", ">Average", ">Highest"], rows), d.total > d.series.length && h("p", { class: "setup" }, `Showing ${d.series.length} of ${d.total} series. Narrow the query to see the rest.`)) : "");
  lineChart(card, { times: d.times, format: fmt, cap: CAP[M.unit], label: M.title || M.query, height: 320, onzoom: (a, b) => { M.zoom = [a, Math.max(b, a + 300)]; M.live = false; render(); },
    series: shown.map(s => ({ name: seriesName(s.labels), values: s.values, color: `var(--series-${M.slots[JSON.stringify(s.labels)]})` })) });
}
/* Charts pinned to Overview */
const pinData = {};
function pinnedCharts() {
  const p = pins();
  if (!p.length) return null;
  const cards = p.map(x => h("div", { class: "panel chart pin" }, h("div", { class: "title" }, h("h3", {}, h("button", { class: "link", onclick: () => explore(x.query, x.title, x.unit) }, x.title)), h("span", { class: "now" }, "24 hours"),
    h("button", { class: "quiet small", "aria-label": `Remove ${x.title}`, onclick: () => { store("pins", pins().filter(y => y.query !== x.query)); render(); } }, "✕"))));
  setTimeout(() => p.forEach(async (x, i) => {
    const draw = d => cards[i].isConnected && lineChart(cards[i], { times: d.times, format: UNITS[x.unit], cap: CAP[x.unit], label: x.title, series: d.series.slice(0, SLOTS).map((s, n) => ({ name: seriesName(s.labels), values: s.values, color: `var(--series-${n + 1})` })) });
    const old = pinData[x.query];
    if (old) draw(old.d);
    if (old && Date.now() - old.at < 60000) return;
    const end = Math.floor(Date.now() / 1000);
    try { const d = await api(rangeUrl(x.query, end - 86400, end)); pinData[x.query] = { d, at: Date.now() }; draw(d); }
    catch (e) { if (!old) cards[i].append(h("p", { class: "muted" }, e.message)); }
  }));
  return h("section", {}, h("div", { class: "head" }, h("h2", {}, "Pinned charts"), h("div", { class: "end" }, h("a", { href: "#/metrics" }, "Add more"))), h("div", { class: "charts" }, cards));
}
setInterval(() => { if (M.live && location.hash === "#/metrics" && !document.hidden) { if (M.tab === "explore") runQuery(); else if (M.tab === "board") loadBoard(); } }, 20000);
let redraw;
addEventListener("resize", () => { clearTimeout(redraw); redraw = setTimeout(() => { if (location.hash !== "#/metrics") return; if (M.tab === "explore") drawQuery(); else if (M.tab === "board") loadBoard(); }, 300); });

/* ---------- AWS ---------- */
const monthStart = () => new Date(Date.now() - 30 * 864e5).toISOString().slice(0, 10), today = () => new Date().toISOString().slice(0, 10);
const TOOLS = [
  ["Servers and disks", [["Volumes", "ec2 describe-volumes"], ["Unattached volumes", "ec2 describe-volumes --filters Name=status,Values=available"], ["Snapshots", "ec2 describe-snapshots --owner-ids self"], ["Images", "ec2 describe-images --owners self"], ["Instance checks", "ec2 describe-instance-status --include-all-instances"], ["Elastic IPs", "ec2 describe-addresses"]]],
  ["Network", [["Security groups", "ec2 describe-security-groups"], ["Ports open to everyone", "ec2 describe-security-group-rules --query \"SecurityGroupRules[?CidrIpv4=='0.0.0.0/0' && IsEgress==`false`]\""], ["VPCs", "ec2 describe-vpcs"], ["Subnets", "ec2 describe-subnets"], ["Load balancers", "elbv2 describe-load-balancers"], ["DNS zones", "route53 list-hosted-zones"], ["Certificates", "acm list-certificates"]]],
  ["Monitoring", [["Alarms", "cloudwatch describe-alarms"], ["Alarm history", "cloudwatch describe-alarm-history --max-items 50"], ["EC2 metrics", "cloudwatch list-metrics --namespace AWS/EC2"], ["Log groups", "logs describe-log-groups"], ["Recent account activity", "cloudtrail lookup-events --max-items 50"]]],
  ["Storage and databases", [["S3 buckets", "s3api list-buckets"], ["RDS databases", "rds describe-db-instances"], ["Container images", "ecr describe-repositories"], ["Backup vaults", "backup list-backup-vaults"]]],
  ["Access and cost", [["Who am I", "sts get-caller-identity"], ["Users", "iam list-users"], ["Roles", "iam list-roles"], ["Secrets (names only)", "secretsmanager list-secrets"], ["Cost by service, 30 days", () => `ce get-cost-and-usage --time-period Start=${monthStart()},End=${today()} --granularity MONTHLY --metrics UnblendedCost --group-by Type=DIMENSION,Key=SERVICE`]]],
];
const A = { command: "", result: null, error: "", mode: "table", busy: false };
function awsPage() {
  const a = state.aws, input = h("input", { id: "awscmd", spellcheck: "false", autocomplete: "off", "aria-label": "AWS CLI command", placeholder: "ec2 describe-volumes --query 'Volumes[].VolumeId'", list: "awshistory" });
  input.value = A.command;
  return [h("div", { class: "head" }, h("h1", {}, "AWS"), badge(statusOf(a)), h("div", { class: "end" }, awsLinks().map(([t, u]) => h("a", { href: u, target: "_blank", rel: "noopener noreferrer" }, t)))),
    h("p", { class: "muted" }, `${a.summary} in ${view.dataset.region}`), awsTables(a),
    h("section", {}, h("div", { class: "head" }, h("h2", {}, "AWS CLI"), h("span", { class: "muted" }, "Commands that read. Anything that changes AWS or reveals secrets is refused.")),
      h("div", { class: "tools" }, TOOLS.map(([g, items]) => h("div", {}, h("h3", {}, g), h("div", { class: "chips" }, items.map(([t, c]) => h("button", { onclick: () => awsRun(typeof c === "function" ? c() : c) }, t)))))),
      h("p", { class: "muted note" }, "Each cost query costs about $0.01 on your AWS bill. The others are free or nearly so."),
      h("form", { class: "query panel", onsubmit: e => { e.preventDefault(); awsRun(input.value); } }, h("span", { class: "prefix" }, "aws"), h("div", { class: "grow" }, input, h("datalist", { id: "awshistory" }, (store("aws") || []).map(c => h("option", { value: c })))), h("button", { class: "primary" }, "Run")),
      h("div", { id: "awsout" }, awsOutput()))];
}
async function awsRun(command) {
  command = command.trim().replace(/^aws\s+/, "");
  if (!command || A.busy) return;
  Object.assign(A, { command, busy: true, error: "", result: null });
  const paint = () => { const i = $("#awscmd"); if (i) { i.value = A.command; $("#awsout").replaceChildren(...[awsOutput()].flat().filter(Boolean)); } };
  paint(); $("#awsout")?.scrollIntoView({ block: "nearest" });
  try { A.result = (await api("/api/aws", { command })).result; store("aws", [command, ...(store("aws") || []).filter(c => c !== command)].slice(0, 30)); } catch (e) { A.error = e.message; }
  A.busy = false; paint();
}
/* Find the list inside an AWS answer and choose columns that fit. */
function awsRows(r) {
  let list = Array.isArray(r) ? r : Object.values(r).find(v => Array.isArray(v) && v.length) || (Object.values(r).some(Array.isArray) ? [] : [r]);
  if (list[0]?.Instances) list = list.flatMap(x => x.Instances);
  if (list[0]?.Groups && list[0].TimePeriod) list = list.flatMap(x => x.Groups.map(g => ({ From: x.TimePeriod.Start, To: x.TimePeriod.End, Service: g.Keys.join(", "), Cost: `${(+Object.values(g.Metrics)[0].Amount).toFixed(2)} ${Object.values(g.Metrics)[0].Unit}` }))).filter(x => parseFloat(x.Cost) > 0);
  return list.map(x => {
    if (x === null || typeof x !== "object") return { Value: x };
    const name = x.Tags?.find?.(t => t.Key === "Name")?.Value;
    return name && !x.Name ? { Name: name, ...x } : x;
  });
}
function cellText(v) {
  if (v == null || v === "") return "–";
  if (typeof v === "boolean") return v ? "Yes" : "No";
  if (typeof v === "string" && /^\d{4}-\d\d-\d\dT[\d:.]+(Z|[+-]\d\d:\d\d)$/.test(v)) return new Date(v).toLocaleString([], { year: "numeric", month: "short", day: "numeric", hour: "2-digit", minute: "2-digit", hour12: false });
  if (typeof v !== "object") return String(v);
  if (Array.isArray(v) && !v.length) return "–";
  const t = JSON.stringify(v);
  return h("details", {}, h("summary", {}, Array.isArray(v) ? `${v.length} item${v.length === 1 ? "" : "s"}` : "Details"), h("pre", {}, JSON.stringify(v, null, 1).slice(0, 4000) + (t.length > 4000 ? "…" : "")));
}
function awsOutput() {
  if (A.busy) return h("p", { class: "muted note" }, `Running aws ${A.command}…`);
  if (A.error) return h("div", { class: "panel pad" }, h("p", { class: "form-error", role: "alert" }, A.error), /Not permitted/.test(A.error) && h("p", { class: "muted" }, "Add deploy/aws-readonly-policy.json to the role alcove-db-builder in IAM to allow every button on this page."));
  if (!A.result) return null;
  const rows = awsRows(A.result), seen = {};
  rows.forEach(r => Object.entries(r).forEach(([k, v]) => { seen[k] = (seen[k] || 0) + (v !== null && typeof v === "object" ? .5 : 1); }));
  const keys = Object.keys(seen), cols = keys.sort((a, b) => (b === "Name") - (a === "Name") || /Id$|Name$/.test(b) - /Id$|Name$/.test(a) || seen[b] - seen[a]).slice(0, 9);
  const again = () => $("#awsout").replaceChildren(...[awsOutput()].flat().filter(Boolean));
  return [h("div", { class: "head controls" }, h("h3", {}, `${rows.length} result${rows.length === 1 ? "" : "s"}`), keys.length > cols.length && h("span", { class: "muted" }, `Showing ${cols.length} of ${keys.length} columns. JSON has them all.`),
    h("div", { class: "end" }, segment([["table", "Table"], ["json", "JSON"]], A.mode, v => { A.mode = v; again(); }), h("button", { onclick: () => navigator.clipboard.writeText(JSON.stringify(A.result, null, 2)).then(() => toast("Copied"), () => toast("The browser did not allow copying")) }, "Copy JSON"))),
    h("div", { class: "panel" }, A.mode === "json" ? h("pre", { class: "output" }, JSON.stringify(A.result, null, 2)) : rows.length ? table(cols.map(c => c.replace(/([a-z])([A-Z])/g, "$1 $2")), rows.slice(0, 500).map(r => cols.map(c => cellText(r[c])))) : h("p", { class: "setup" }, "Nothing found."))];
}

/* ---------- Logs ---------- */
const L = {}, CHECKS = JSON.parse(view.dataset.checks);
const openDiag = (s, c) => openLogs(s.id, "diag", c.id, `${c.title} on ${s.name}`, c.live);
function openLogs(host, kind, name, title, live = true) {
  Object.assign(L, { host, kind, name, text: "", follow: false, filter: "" });
  const d = $("#logs");
  d.querySelector("h2").textContent = title;
  d.querySelector("[name=filter]").value = ""; d.querySelector("[name=follow]").checked = false;
  d.querySelector(".lines").hidden = kind === "diag"; d.querySelector(".follow").hidden = !live;
  d.querySelector("pre").classList.toggle("columns", kind === "diag");
  d.querySelector("pre").textContent = live ? "Loading…" : "Asking the server. This can take up to a minute.";
  delete d.querySelector("pre").dataset.name;
  if (!d.open) d.showModal();
  loadLogs();
}
async function loadLogs() {
  const { host, kind, name } = L, pre = $("#logs pre");
  if (L.busy === host + kind + name) return; // the last answer is still on its way
  const me = L.busy = host + kind + name, url = kind === "diag" ? `/api/diag?host=${host}&check=${name}` : `/api/logs?host=${host}&kind=${kind}&name=${encodeURIComponent(name)}&lines=${$("#logs [name=lines]").value}`;
  try {
    const { text } = await api(url);
    if (me !== L.busy) return;
    L.text = text; paintLogs();
  } catch (e) { if (me === L.busy) pre.textContent = e.message; } finally { if (me === L.busy) L.busy = ""; }
}
function paintLogs() {
  const pre = $("#logs pre"), f = L.filter.toLowerCase(), end = pre.scrollHeight - pre.scrollTop - pre.clientHeight < 40 || pre.dataset.name !== L.name;
  const lines = L.text.replace(/\x1b\[[0-9;]*m/g, "").split("\n").filter(l => !f || l.toLowerCase().includes(f));
  pre.replaceChildren(...lines.map(l => h("span", { class: /\b(error|fatal|critical|exception|traceback|panic|failed)\b/i.test(l) ? "bad-line" : "" }, l + "\n")));
  if (!L.text.trim()) pre.textContent = "The log is empty."; else if (!lines.length) pre.textContent = "No lines match.";
  pre.dataset.name = L.name;
  if (end && L.kind !== "diag") pre.scrollTop = pre.scrollHeight;
}
$("#logs [name=filter]").oninput = e => { L.filter = e.target.value; paintLogs(); };
$("#logs [name=follow]").onchange = e => { L.follow = e.target.checked; if (L.follow) loadLogs(); };
$("#logs [name=lines]").onchange = () => { L.busy = ""; loadLogs(); };
$("#logs .copy").onclick = () => navigator.clipboard.writeText(L.text).then(() => toast("Copied"), () => toast("The browser did not allow copying"));
$("#logs .close").onclick = () => $("#logs").close();
setInterval(() => { if (L.follow && $("#logs").open && !document.hidden) loadLogs(); }, 6000);

/* ---------- Find (Ctrl+K) ---------- */
const P = { items: [], found: [], at: 0 };
function everything() {
  const go = hash => () => { location.hash = hash; };
  return [
    ...state.hosts.map(s => [s.name, `Server, ${s.address}`, go(`#/server/${s.id}`)]),
    ...[["Overview", "#/"], ["Metrics", "#/metrics"], ["Sites and deploys", "#/sites"], ["AWS", "#/aws"], ["Activity", "#/activity"], ["Internet", "#/internet"], ["Firewall rules and attacks", "#/firewall"]].map(([t, u]) => [t, "Page", go(u)]),
    ...state.hosts.filter(s => s.deep && s.status !== "standby").flatMap(s => CHECKS.map(c => [c.title, `Ask ${s.name}`, () => openDiag(s, c)])),
    ...state.hosts.flatMap(s => [...(s.deep?.apps || []).map(a => [a.name, `Container log, ${s.name}, ${a.state}`, () => openLogs(s.id, "container", a.name, `${a.name} on ${s.name}`)]),
      ...(s.deep?.services || []).filter(v => v.state !== "not found").map(v => [v.name, `Service log, ${s.name}, ${v.state}`, () => openLogs(s.id, "service", v.name, `${v.name} on ${s.name}`)])]),
    ...(view.dataset.admin ? adminLinks() : []).map(([t, u]) => [t, "Admin tool, opens in a new tab", () => open(u, "_blank", "noopener")]),
    ...(state.frontdoor.sites || []).map(s => [s.host, `Site, ${s.ok ? "answers" : "failing"}`, () => open(`https://${s.host}`, "_blank", "noopener")]),
    ...PRESETS.flatMap(([g, items]) => items.map(([t, q, u]) => [t, `Chart, ${g}`, () => explore(q, t, u)])),
    ...TOOLS.flatMap(([, items]) => items.map(([t, c]) => [t, "AWS", () => { const run = () => awsRun(typeof c === "function" ? c() : c); if (location.hash === "#/aws") run(); else { location.hash = "#/aws"; setTimeout(run, 100); } }])),
    ...(M.names || []).map(m => [m.name, "Prometheus metric", () => explore(m.name, m.name, "number")])];
}
function openFind() {
  const d = $("#palette"), i = d.querySelector("input");
  if (!state || document.querySelector("dialog[open]")) return;
  P.items = everything(); i.value = ""; d.showModal(); find("");
  if (!M.names) api("/api/prom/metrics").then(n => { M.names = n; if (d.open) { P.items = everything(); find(i.value); } }, () => { /* the rest still works */ });
}
function find(text) {
  const words = text.toLowerCase().split(/\s+/).filter(Boolean);
  const score = ([t, k]) => { const a = t.toLowerCase(), w = words[0] || ""; return (a.startsWith(w) ? 0 : a.includes(w) ? 1 : 2) + (k === "Prometheus metric" ? 3 : 0); };
  P.found = P.items.filter(([t, k]) => { const a = `${t} ${k}`.toLowerCase(); return words.every(w => a.includes(w)); });
  if (words.length) P.found.sort((a, b) => score(a) - score(b));
  P.found = P.found.slice(0, 40); P.at = 0; paintFind();
}
function paintFind() {
  const list = $("#found");
  list.replaceChildren(...(P.found.length ? P.found.map(([t, k], i) => h("li", { role: "option", id: `found-${i}`, "aria-selected": String(i === P.at), onclick: () => pick(i) }, h("strong", {}, t), h("span", {}, k))) : [h("li", { class: "muted" }, "Nothing found.")]));
  $("#palette input").setAttribute("aria-activedescendant", P.found.length ? `found-${P.at}` : "");
  list.children[P.at]?.scrollIntoView({ block: "nearest" });
}
function pick(i) { const f = P.found[i]; if (!f) return; $("#palette").close(); f[2](); }
$("#palette input").oninput = e => find(e.target.value);
$("#palette input").onkeydown = e => {
  const step = { ArrowDown: 1, ArrowUp: -1 }[e.key];
  if (step && P.found.length) { e.preventDefault(); P.at = (P.at + step + P.found.length) % P.found.length; paintFind(); }
  if (e.key === "Enter") { e.preventDefault(); pick(P.at); }
};
$("#palette").onclick = e => { if (e.target === e.currentTarget) e.target.close(); };
$("#find").onclick = openFind;
addEventListener("keydown", e => { if ((e.ctrlKey || e.metaKey) && !e.shiftKey && !e.altKey && e.key.toLowerCase() === "k") { e.preventDefault(); openFind(); } });
