/* vlan1 terminal. Every piece of config text goes in as textContent, never as HTML. */
(function () {
"use strict";
const E = window.Vlan1, DATA = window.VLAN1_DATA, $ = id => document.getElementById(id);
const view = $("view"), side = $("side"), log = $("log"), input = $("cmd"), promptEl = $("prompt");
// view: {text, name} is the command on screen. side: {key, at} is the open finding, by key so renumbering cannot swap it.
const S = { cfgs: [], base: [], errors: [], report: null, groups: [], acks: new Map(), enabled: false, domainLookup: true,
  view: null, side: null, pending: null, history: [], hpos: 0, pastes: 0, started: Date.now() };
const SEV = E.SEVERITIES, MAX_FILE = 64 * 1024 * 1024;

// ---- output ----------------------------------------------------------------
// A row is {cls, parts, run}. A part is a string, or {t, c: class, run: command, fill: prompt text, href, title}.
const R = (cls, ...parts) => ({ cls, parts });
const line = (...parts) => R("", ...parts);
const dim = t => ({ t, c: "dim" }), bright = t => ({ t, c: "bright" }), link = (t, run, title) => ({ t, c: "link", run, title });
const act = (t, run) => link(`[${t}]`, run), fill = (t, text) => ({ t, c: "link", fill: text, title: "Puts this in the prompt for you to finish" });
const err = t => R("err", t);
const rowText = r => r.parts.map(p => typeof p === "string" ? p : p.t).join(" ");

function draw(r) {
  const div = document.createElement("div");
  div.className = "row " + r.cls;
  if (r.run) div.dataset.run = r.run;
  for (const p of r.parts) {
    const o = typeof p === "string" ? { t: p } : p;
    const el = document.createElement(o.href ? "a" : o.run || o.fill ? "button" : "span");
    el.textContent = o.t;
    if (o.c) el.className = o.c;
    if (o.title) el.title = o.title;
    if (o.run || o.fill) el.type = "button";
    if (o.run) el.dataset.run = o.run;
    if (o.fill) el.dataset.fill = o.fill;
    if (o.href) { el.href = o.href; el.target = "_blank"; el.rel = "noopener noreferrer"; }
    div.append(el);
  }
  return div;
}
const show = (el, rows) => el.replaceChildren(...rows.map(draw));
const say_ = rows => { log.append(...rows.map(draw)); log.scrollTop = 0; };
const prompt = () => `vlan1${S.enabled ? "#" : ">"}`;

// ---- state -----------------------------------------------------------------
async function sha256(bytes) {
  if (!(window.crypto && crypto.subtle)) return null;   // plain http
  return [...new Uint8Array(await crypto.subtle.digest("SHA-256", bytes))].map(b => b.toString(16).padStart(2, "0")).join("");
}
function rebuild() {
  S.report = S.cfgs.length ? E.buildReport(S.cfgs, DATA.rules, S.base.length ? S.base : null, S.errors, "ios_xe.json", S.enabled) : null;
  const groups = new Map();
  for (const f of S.report ? S.report.findings : []) {
    const k = JSON.stringify([f.device, f.rule_id]);
    if (!groups.has(k)) groups.set(k, { device: f.device, f, hits: [] });
    groups.get(k).hits.push(f);
  }
  S.groups = [...groups.values()].sort((a, b) => SEV.indexOf(a.f.severity) - SEV.indexOf(b.f.severity) || (a.f.kind < b.f.kind ? 1 : a.f.kind > b.f.kind ? -1 : 0));
  // The sign-off is tied to the exact hits. If any of them change, the finding reopens.
  S.groups.forEach((g, i) => { g.n = i + 1; g.key = JSON.stringify([g.device, g.f.rule_id, g.hits.map(h => [h.file, h.line, h.detail])]); g.isNew = g.hits.some(h => h.new); });
}
const acked = g => S.acks.has(g.key);
const short = id => id.replace(/^IOS-/, "");

const sideGroup = () => S.side && S.groups.find(g => g.key === S.side.key);
const el = (tag, cls, text, data) => { const e = document.createElement(tag); if (cls) e.className = cls; if (text !== undefined) e.textContent = text; if (tag === "button") e.type = "button"; Object.assign(e.dataset, data || {}); return e; };
const plural = (n, w) => `${n} ${w}${n === 1 ? "" : "s"}`;
const total = c => c.last - c.first + 1;   // of the running-config, which in a show tech is one part of the file

function refresh() {   // everything outside the view: context strip, faceplate, shortcut bar
  promptEl.textContent = prompt();
  const open = S.groups.filter(g => !acked(g)).length, cur = sideGroup(), name = S.view ? S.view.name : "";

  const item = (k, v, run, cls) => { const d = el("span", "ctx"); d.append(el("span", "dim", k + " "), run ? el("button", "link " + (cls || ""), v, { run }) : el("span", cls || "", v)); return d; };
  const ctx = [];
  if (!S.cfgs.length) ctx.push(item("Device", "none loaded"));
  else {   // the device being looked at: from the open finding, or from a view of one device
    const arg = S.view && ["show running-config", "show remediation"].includes(S.view.name) ? resolve(S.view.text.split("|")[0]).args[0] : null;
    const c = S.cfgs.length === 1 ? S.cfgs[0] : (cur && S.cfgs.find(c => c.hostname === cur.device)) || (arg && findDevice(arg)) || (name === "show running-config" && S.cfgs[0]) || null;
    ctx.push(item("Device", c ? `${c.hostname} (${c.lines.length} active of ${plural(total(c), "line")})` : `all ${S.cfgs.length}`, "show devices"));
    if (c && S.cfgs.length > 1) ctx.push(item("Loaded", String(S.cfgs.length), "show devices"));
  }
  const based = S.cfgs.filter(c => S.base.some(b => b.hostname === c.hostname)).length;
  ctx.push(item("Baseline", !S.base.length ? "none" : S.cfgs.length > 1 ? `${based} of ${S.cfgs.length}` : "loaded", S.base.length && S.cfgs.length ? "show drift" : "load baseline"));
  ctx.push(item("Secrets", S.enabled ? "unmasked" : "masked", S.enabled ? "disable" : "enable", S.enabled ? "HIGH" : ""));
  if (S.cfgs.length) ctx.push(item("View", (name.replace(/^show /, "") || "start") + (cur ? ` > #${cur.n} ${short(cur.f.rule_id)}` : "")));
  $("context").replaceChildren(...ctx);

  const face = $("ports");
  const keep = face.scrollLeft;
  face.replaceChildren();
  for (const sev of SEV) {
    const mine = S.groups.filter(g => g.f.severity === sev);
    if (!mine.length) continue;
    const box = el("div", "bank"), ports = el("div", "ports");
    const head = el("button", `bankhead ${sev}`, `${sev} ${mine.length}`, { run: `show findings ${sev.toLowerCase()}` });
    head.title = `List ${sev.toLowerCase()} findings`;
    for (const g of mine) {
      const b = el("button", `port ${sev}${acked(g) ? " done" : ""}`, String(g.n), { run: `show finding ${g.n}` });
      b.title = `${g.n}. ${g.device}: ${g.f.title}${acked(g) ? " (reviewed)" : ""}`;
      b.setAttribute("aria-label", `${b.title}, ${sev.toLowerCase()}`);
      if (g === cur) b.setAttribute("aria-current", "true");
      ports.append(b);
    }
    box.append(head, ports); face.append(box);
  }
  if (!S.groups.length) { const p = el("div", "ports"); p.setAttribute("aria-hidden", "true"); for (let i = 1; i <= 24; i++) p.append(el("span", "port", String(i))); face.append(p); }
  face.scrollLeft = keep;
  $("status").textContent = !S.cfgs.length ? "no link" : open ? `${open} of ${S.groups.length} to review` : "all ports green";

  const key = (t, run, o = {}) => { const b = el("button", o.cls || "", t, { run }); if (o.on !== undefined) b.setAttribute("aria-current", o.on ? "page" : "false"); if (o.pressed !== undefined) b.setAttribute("aria-pressed", String(o.pressed)); return b; };
  const tab = (t, run) => key(t, run, { on: name === run });
  const groups = S.cfgs.length
    ? [[tab("Findings", "show findings"), tab("Config", "show running-config"), ...(S.report.drift ? [tab("Changes", "show drift")] : []), ...(S.cfgs.length > 1 ? [tab("Topology", "show topology")] : []), tab("Fixes", "show remediation")],
       [key("Load config", "load"), key("Load baseline", "load baseline")],
       [key(S.enabled ? "Secrets: unmasked" : "Secrets: masked", S.enabled ? "disable" : "enable", { pressed: S.enabled, cls: S.enabled ? "warn" : "" })],
       [key("Export CSV", "copy findings csv"), tab("Help", "help")]]
    : [[key("Load config", "load", { cls: "first" }), key("Try a sample", "load sample")], [tab("Help", "help")]];
  $("keys").replaceChildren(...groups.map(g => { const d = el("div", "keygroup"); d.append(...g); return d; }));
}

// Views replace each other. Redrawing in place keeps the scroll position, so marking something reviewed never loses your spot.
function redraw() {
  if (!S.view) welcome();
  else {
    const r = resolve(S.view.text.split("|")[0]), at = view.scrollTop, bar = S.view.text.indexOf("|");
    let rows = r.cmd.fn(r.args);
    if (rows === NEED) { S.view = null; welcome(); }
    else { if (bar >= 0) rows = pipe(rows, S.view.text.slice(bar + 1)); drawView(rows); view.scrollTop = at; }
  }
  const g = sideGroup();
  if (!g) S.side = null;
  drawSide();
  refresh();
}
function drawView(rows) { show(view, [R("echo", `${prompt()}${S.view.text}`), ...rows]); }
function drawSide() {
  const g = sideGroup();
  side.hidden = !g;
  $("work").classList.toggle("split", !!g);
  if (g) show(side, findingRows(g, S.side.at));
}

async function ingest(items, asBaseline) {   // items: [{name, bytes}]
  const rows = [], target = asBaseline ? S.base : S.cfgs;
  let good = 0;
  for (const { name, bytes, error } of items) {
    const label = (asBaseline ? "baseline/" : "") + name;
    S.errors = S.errors.filter(e => e.file !== label);
    try {
      if (error) throw new E.InputError(error);
      const cfg = E.parse(name, bytes, await sha256(bytes));
      const at = target.findIndex(c => c.file === name);
      if (at >= 0) target[at] = cfg; else target.push(cfg);
      good++;
      const t = new Date().toTimeString().slice(0, 8);
      rows.push(line(`*${t}: %SYS-5-CONFIG_I: ${asBaseline ? "Baseline" : "Config"} ${cfg.hostname} loaded from ${name}, ${plural(cfg.lines.length, "active line")} of ${total(cfg)}`));
    } catch (e) {
      if (!(e instanceof E.InputError)) throw e;
      S.errors.push({ file: label, error: e.message });
      rows.push(err(`%Error opening ${name} (not audited: ${e.message})`));
    }
  }
  rebuild();
  const warn = new Map();   // one line per problem, not per device
  for (const d of good && S.report ? S.report.devices : []) for (const w of d.warnings) warn.set(w, (warn.get(w) || []).concat(d.hostname));
  for (const [w, hosts] of warn) rows.push(R("MEDIUM", `%Warning: ${hosts.join(", ")}: ${w}`));
  return { rows, good };
}
async function ingestAndShow(items, asBaseline) {
  const { rows, good } = await ingest(items, asBaseline);
  if (good && S.cfgs.length) go(asBaseline ? "show drift" : "show findings");
  else redraw();
  if (good && !S.cfgs.length) rows.push(line("Baseline ready. Now load the current config to compare against it."));
  log.replaceChildren();
  say_(rows);
}
const toBytes = text => new TextEncoder().encode(text);
async function readFiles(list, asBaseline) {
  const items = [];
  for (const f of list) {
    if (f.size > MAX_FILE) { items.push({ name: f.name, error: "over 64 MB, which is more than a running-config or show tech should be" }); continue; }
    try { items.push({ name: f.name, bytes: new Uint8Array(await f.arrayBuffer()) }); }
    catch (e) { items.push({ name: f.name, error: "could not be read; if it is a folder, drop the files inside it" }); }
  }
  if (items.length) await ingestAndShow(items, asBaseline);
}
let pickBaseline = false;
function pick(asBaseline) { pickBaseline = asBaseline; $("file").value = ""; $("file").click(); }

// ---- views -----------------------------------------------------------------
async function loadSample(current, baseline) {
  const as = l => l.map(s => ({ name: s.name, bytes: toBytes(s.text) }));
  const b = await ingest(as(baseline), true), c = await ingest(as(current), false);
  go("show findings");
  return [...b.rows.filter(r => r.cls === ""), ...c.rows];
}
const NEED = [line("% No config loaded. Use ", link("load", "load"), ", paste one in, or try ", link("load sample", "load sample"), ".")];
const need = fn => (...a) => S.report ? fn(...a) : NEED;

const findRow = g => ({ ...R(`find ${acked(g) ? "reviewed" : ""}${g === sideGroup() ? " on" : ""}`, dim(String(g.n)), { t: acked(g) ? "reviewed" : g.f.severity, c: acked(g) ? "ok" : g.f.severity },
  { t: g.device, title: g.device }, dim(short(g.f.rule_id)), link(g.f.title, `show finding ${g.n}`),
  { t: [g.isNew && "new", g.f.kind === "lead" && "lead", g.hits.length > 1 && `x${g.hits.length}`].filter(Boolean).join(" "), c: g.isNew ? "MEDIUM" : "dim" }), run: `show finding ${g.n}` });

// One list in severity order. Leads are tagged, not parked at the bottom: the worst finding is often a lead.
function list(groups, title) {
  if (!groups.length) return [line(`${title}: none. `, act("show all", "show findings"))];
  return [R("find head dim", "#", "severity", "device", "rule", "finding", ""), ...groups.map(findRow),
    ...(groups.some(g => g.f.kind === "lead") ? [line(dim("lead = normal on some networks, so check it against what you expect"))] : [])];
}
const huntable = g => g.hits.some(h => h.hunt_for);
const showFindings = need(args => {
  const q = args.join(" ").toLowerCase(), n = S.groups.length, some = f => S.groups.filter(f).length;
  if (!q) return [line(dim(`${plural(n, "finding")}. Show only: `), act(`open ${some(g => !acked(g))}`, "show findings open"),
    ...(some(g => g.isNew) ? [" ", act(`new ${some(g => g.isNew)}`, "show findings new")] : []), " ", act(`leads ${some(g => g.f.kind === "lead")}`, "show findings leads"), " ", act(`huntable ${some(huntable)}`, "show findings huntable"),
    ...(S.cfgs.length > 1 ? S.cfgs.flatMap(c => [" ", act(c.hostname, `show findings ${c.hostname}`)]) : [])), ...list(S.groups, "Findings")];
  const sev = SEV.find(s => q.length > 1 && s.toLowerCase().startsWith(q));
  const g = S.groups.filter(g => sev ? g.f.severity === sev : q === "new" ? g.isNew : q === "open" ? !acked(g) : q === "reviewed" ? acked(g) : q === "leads" ? g.f.kind === "lead" : q === "huntable" ? huntable(g)
    : [g.f.rule_id, g.f.title, g.f.category, g.device].some(v => v.toLowerCase().includes(q)));
  return g.length ? [line(dim(`Showing ${g.length} of ${n}, filter: ${q}. `), act("show all", "show findings")), ...list(g)] : list(g, `Findings matching "${q}"`);
});
const pickGroup = arg => S.groups[+arg - 1];
const RULES = new Map(DATA.rules.rules.map(r => [r.rule_id, r]));

// Every config line a finding points at. Cross-device findings name theirs as HOST:line in the text.
function refs(h) {
  if (h.file) { const c = S.cfgs.find(c => c.file === h.file); return c && h.line ? [{ c, n: h.line }] : []; }
  return [...`${h.evidence} ${h.detail || ""}`.matchAll(/(\S+?):(\d+)\b/g)].flatMap(m => { const c = S.cfgs.find(c => c.hostname === m[1]); return c ? [{ c, n: +m[2] }] : []; });
}
// Every different command block for a finding. The preview and the copy both use this, so they cannot disagree.
const groupFixes = g => [...new Map(g.hits.map(h => E.fixLines(h, RULES.get(g.f.rule_id))).filter(Boolean).map(x => [x.text, x])).values()];
function findingRows(g, at) {
  const f = g.f, all = g.hits.flatMap(refs), focus = all.find(r => at && r.n === at.n && r.c.hostname === at.host) || all[0];
  const next = S.groups.slice(g.n).concat(S.groups.slice(0, g.n - 1)).find(x => !acked(x));
  const rows = [R("bar", ...(acked(g) ? [act("reopen", `finding ${g.n}`)] : [act("mark reviewed", `no finding ${g.n}`), fill("[with reason]", `no finding ${g.n} `)]),
    ...(next ? [act("next open", `show finding ${next.n}`)] : []), act("close", "close")),
    line({ t: f.severity, c: f.severity }, " ", bright(`#${g.n} ${f.title}`)), line(dim(`${g.device}, rule ${f.rule_id}, ${f.kind === "lead" ? "lead: confirm before acting" : "misconfiguration"}`))];
  if (acked(g)) rows.push(R("ok", `Reviewed${S.acks.get(g.key) ? ": " + S.acks.get(g.key) : "."}`));
  rows.push(line(""));
  for (const h of g.hits.slice(0, 10)) {
    for (const r of refs(h)) rows.push(line(act(h.file ? `line ${r.n}` : `${r.c.hostname} line ${r.n}`, `show finding ${g.n} line ${r.n} ${r.c.hostname}`)));
    if (!refs(h).length) rows.push(line(dim("[whole config]")));
    rows.push(R("ev", `${h.new ? "NEW  " : ""}${h.parent ? h.parent + " / " : ""}${h.evidence}`, ...(h.decoded ? [{ t: ` (decoded: "${h.decoded}")`, c: "MEDIUM" }] : []), dim(h.detail ? `  ${h.detail}` : "")));
  }
  if (g.hits.length > 10) rows.push(line(dim(`and ${g.hits.length - 10} more, marked in `), link("the config", `show running-config ${g.device}`)));
  rows.push(line(""), line(bright(f.kind === "lead" ? "Check: " : "Fix: "), f.remediation));
  const fixes = groupFixes(g);
  if (fixes.length) {
    const live = fixes.every(x => x.ready);
    rows.push(live ? R("ok", "Tier 1: safe to paste") : R("MEDIUM", "Tier 2: check first"));
    rows.push(line(act("copy fix", `copy fix ${g.n}`), dim(`${fixes.length > 1 ? `  all ${fixes.length} blocks` : ""}${live ? "" : `${fixes.length > 1 ? "," : " "} copies commented out, with the check and risk`}`)));
    fixes.slice(0, 10).forEach((x, i) => {
      const was = fixes[i - 1];
      if (!live && !(was && was.check === x.check && was.risk === x.risk)) rows.push(line(bright("CHECK: "), x.check), line(bright("RISK: "), x.risk));
      rows.push(...x.text.split("\n").map(t => R("paste", t)));
    });
    if (fixes.length > 10) rows.push(line(dim(`and ${fixes.length - 10} more like these, all included in the copy. `), link("See them all", `show remediation ${g.device}`)));
  }
  const hunts = [...new Map(g.hits.filter(h => h.hunt_for).map(h => [h.hunt_for, h])).values()];
  if (hunts.length) {
    rows.push(line(""), line(bright("Hunt it on TONK")));
    for (const [i, h] of hunts.entries()) {
      if (h.hunt_url && h.hunt_url !== (hunts[i - 1] || {}).hunt_url) rows.push(R("ev", { t: `NET: ${h.hunt_row} \u2197`, href: h.hunt_url }));
      rows.push(R("ev", h.hunt_for));
    }
    const ips = hunts[0].hunt_addresses;
    rows.push(R("ev", dim(`Device addresses${findDevice(g.device) ? "" : ", all involved"} (for $NETWORK_DEVICES): `), ips.length ? ips.join(", ") + " " : "no addresses in this config", ...(ips.length ? [act("copy addresses", `copy addresses ${findDevice(g.device) ? g.device : g.n}`)] : [])));
    if (hunts.some(h => h.hunt_url)) rows.push(R("ev", dim("HUNT THIS on that row adds it to your case.")), line(""));
  }
  if (f.mitre.length) rows.push(line(bright("ATT&CK: "), ...f.mitre.flatMap((t, i) => [i ? ", " : "", { t, href: `https://attack.mitre.org/techniques/${t.replace(".", "/")}/` }])));
  if (focus) rows.push(line(""), line(bright(`${focus.c.hostname}, around line ${focus.n} `), act("open full config", `show running-config ${focus.c.hostname} line ${focus.n}`)),
    ...codeRows(focus.c, Math.max(focus.c.first, focus.n - 5), Math.min(focus.c.last, focus.n + 7), focus.n, false));
  return rows;
}
const showFinding = need(args => {
  const g = pickGroup(args[0]);
  if (!g) return [err(`% No finding ${args[0] || "number given"}. There are ${S.groups.length}.`)];
  S.side = { key: g.key, at: args[1] && "line".startsWith(args[1].toLowerCase()) ? { n: +args[2], host: args[3] } : null };
  return null;
});
function ack(args) {
  if (!S.report) return NEED;
  const g = pickGroup(args[0]);
  if (!g) return [err("% Usage: no finding <number> [reason]")];
  S.acks.set(g.key, args.slice(1).join(" "));
  redraw();
  const left = S.groups.filter(x => !acked(x)), next = left.find(x => x.n > g.n) || left[0];
  return [R("ok", `Finding ${g.n} reviewed. ${left.length ? left.length + " to go." : "All ports green. Go get lunch."}`),
    ...(next ? [line("Next: ", link(`#${next.n} ${next.f.title}`, `show finding ${next.n}`))] : [line(act("export the review", "copy findings csv"))])];
}
function unack(args) {
  if (!S.report) return NEED;
  const g = pickGroup(args[0]);
  if (!g) return [err("% Usage: finding <number>")];
  S.acks.delete(g.key); redraw();
  return [line(`Finding ${g.n} is open again.`)];
}

const findDevice = name => S.cfgs.find(c => c.hostname.toLowerCase() === name.toLowerCase()) || S.cfgs.find(c => c.hostname.toLowerCase().startsWith(name.toLowerCase()));
const masked = raw => { const b = raw.trim(); return !b ? "" : S.enabled ? raw : raw.slice(0, raw.length - raw.trimStart().length) + E.redact(b); };
function codeRows(c, lo, hi, target, withLinks) {
  const notes = new Map(), rows = [];
  for (const g of S.groups) for (const h of g.hits) for (const r of refs(h)) if (r.c === c) { if (!notes.has(r.n)) notes.set(r.n, new Set()); notes.get(r.n).add(g); }
  for (let n = lo; n <= hi; n++) {
    const raw = c.src[n - 1], plain = S.enabled && E.decoded(raw.trim()), hits = [...(notes.get(n) || [])];
    rows.push(R(`code${hits.length ? " hit" : ""}${n === target ? " target" : ""}`, String(n), masked(raw) + (plain ? `  (decoded: "${plain}")` : "")));
    if (withLinks) for (const g of hits) rows.push(R("note", dim("^ "), { t: acked(g) ? "reviewed" : g.f.severity, c: acked(g) ? "ok" : g.f.severity }, " ", link(`#${g.n} ${g.f.title}`, `show finding ${g.n}`)));
  }
  return rows;
}
const showRun = need(args => {
  const at = args.findIndex(a => a.toLowerCase() === "line"), target = at >= 0 ? +args[at + 1] : null;
  if (at >= 0) args = args.slice(0, at);
  const cur = sideGroup();
  const c = args.length ? findDevice(args[0]) : (cur && S.cfgs.find(c => c.hostname === cur.device)) || S.cfgs[0];
  if (!c) return [err(`% No device named ${args[0]}.`)];
  const rows = [];
  if (S.cfgs.length > 1) rows.push(line(dim("Device: "), ...S.cfgs.flatMap(d => d === c ? [bright(d.hostname), " "] : [act(d.hostname, `show running-config ${d.hostname}`), " "])));
  rows.push(line(dim(`! ${c.hostname}, ${plural(total(c), "line")}, ${c.lines.length} active${c.first > 1 ? `, from line ${c.first} of a show tech` : ""}. Findings are marked under the line they came from.`)));
  const absent = S.groups.filter(g => g.hits.some(h => h.file === c.file && !h.line));
  if (absent.length) rows.push(line(dim("! Expected but not in this config:")), ...absent.map(g => line("!   ", { t: g.f.severity, c: g.f.severity }, " ", link(`#${g.n} ${g.f.title}`, `show finding ${g.n}`))));
  return rows.concat(codeRows(c, c.first, c.last, target, true));
});

const showDrift = need(() => {
  const d = S.report.drift;
  if (!d) return [line("No baseline loaded. ", link("load baseline", "load baseline"), " with a known-good copy to see what changed.")];
  if (!d.length) return [R("ok", "No changes since baseline.")];
  const rows = [], sign = { added: ["+", "add"], removed: ["-", "del"], reordered: ["~", "MEDIUM"] };
  let dev = null;
  for (const r of d) {
    if (r.device !== dev) { dev = r.device; rows.push(R("bright", `${dev}: ${d.filter(x => x.device === dev).length} changes since baseline`)); }
    const [s, c] = sign[r.change];
    rows.push(R(`code ${c}`, String(r.line), `${s} ${r.parent ? r.parent + " / " : ""}${r.text}${S.enabled && E.decoded(r.text) ? `  (decoded: "${E.decoded(r.text)}")` : ""}${r.change === "reordered" ? "  (same entries, new order)" : ""}`));
  }
  rows.push(line(dim("Removed lines show their line number in the baseline.")));
  return rows;
});
const showSummary = need(() => {
  const rows = [R("tbl dim", "Device", ...["crit", "high", "med", "low"], "Status", "Protocol")];
  for (const d of [...S.cfgs.map(c => c.hostname), ...(S.groups.some(g => g.device === "(fleet)") ? ["(fleet)"] : [])].filter((x, i, a) => a.indexOf(x) === i)) {
    const mine = S.groups.filter(g => g.device === d), n = s => mine.filter(g => g.f.severity === s).length, open = mine.filter(g => !acked(g)).length;
    rows.push(R("tbl", link(d, `show findings ${d}`), ...SEV.map(s => ({ t: String(n(s)), c: n(s) ? s : "dim" })), { t: open ? "up" : "reviewed", c: open ? "" : "ok" },
      open ? (n("CRITICAL") ? "on fire" : "needs work") : "up"));
  }
  return rows;
});
const showDevices = need(() => S.report.devices.flatMap(d => [line(bright(d.hostname), dim(`  ${d.file}`)),
  line(`  SHA-256      ${d.sha256 || "not available here"}`), line(`  Last change  ${d.last_change || "not recorded in the capture"}`),
  line(`  Last saved   ${d.nvram_saved || "not recorded in the capture"}`), ...d.warnings.map(w => R("MEDIUM", `  ${w}`))])
  .concat(S.errors.map(e => err(`${e.file}: not audited, ${e.error}`))));
const byCategory = (cat, intro) => need(() => [...(intro ? [line(dim(intro))] : []), ...list(S.groups.filter(g => cat.includes(g.f.category)), "Findings")]);
function showRules([q]) {
  const rules = DATA.rules.rules.filter(r => !q || [r.rule_id, r.title, r.category].some(v => v.toLowerCase().includes(q.toLowerCase())));
  return [line(`${rules.length} rules, ATT&CK v${DATA.rules.attack_version}`), ...rules.map(r => line({ t: r.severity.padEnd(9), c: r.severity }, dim(short(r.rule_id).padEnd(10)), r.title))];
}
function showVersion() {
  const up = Math.floor((Date.now() - S.started) / 60000);
  return [line(bright(`vlan1 Software, Version ${E.VERSION}, RELEASE SOFTWARE (feature set: judgement)`)), line("Reviews Cisco IOS and IOS-XE running-configs. NX-OS, IOS-XR, ASA and JunOS are refused, not guessed at."),
    line(`vlan1 uptime is ${up} minute${up === 1 ? "" : "s"}`), line("System returned to ROM by opening a tab"), line(`${DATA.rules.rules.length} rules, ATT&CK v${DATA.rules.attack_version}`),
    line("0 bytes of non-volatile storage: close the tab and your configs are gone"), line("Configuration register is 0x2102, for luck"), line(dim("Part of TONK. Built by KT · 6b74. Not affiliated with Cisco.")),
    line("Trunked to: ", ...FAMILY.flatMap(([t, href]) => [{ t, href }, " "]))];
}
function showVlan() {
  const rows = [line(dim("VLAN  Name          Status    Ports"))];
  let ports = 0;
  for (const g of S.groups.filter(g => g.f.rule_id === "IOS-L2-004")) { ports += g.hits.length; rows.push(line("1     default       active    ", link(`${g.hits.length} access port${g.hits.length > 1 ? "s" : ""} on ${g.device}`, `show finding ${g.n}`))); }
  return rows.concat(line(ports ? "It's a name, not a recommendation." : "1     default       active    Nobody. Proud of you."));
}
const showTopology = need(() => {
  if (S.cfgs.length < 2) return [line("One device has no neighbors. ", act("load another config", "load"))];
  const links = E.topology(S.cfgs), linked = new Set(links.flatMap(l => l.ends.map(([d]) => d)));
  const rows = [line(dim("Worked out from the configs, not from CDP: shared subnets, and trunks whose descriptions name each other."))];
  for (const l of links) rows.push(R("topo", l.ends.map(([d, i]) => `${d} ${i}`).join("  <->  "), dim(l.via), { t: l.issue || "ok", c: l.issue ? "HIGH" : "ok" }));
  for (const c of S.cfgs) if (!linked.has(c.hostname)) rows.push(R("topo", c.hostname, dim("no link found"), dim("describe its uplinks, or load its neighbor")));
  const g = S.groups.filter(g => g.device === "(fleet)" || g.f.rule_id === "IOS-LOOP-010");
  return rows.concat(line(""), g.length ? [line(bright("Cross-device findings")), ...list(g)] : [R("ok", "No cross-device problems found.")]);
});
const openReport = host => ({ ...S.report, devices: S.report.devices.filter(d => !host || d.hostname === host), findings: S.groups.filter(g => !acked(g)).flatMap(g => g.hits) });
function fixTarget(args) {
  const c = args[0] ? findDevice(args[0]) : null;
  return args[0] && !c ? { error: [err(`% No device named ${args[0]}.`)] } : { host: c ? c.hostname : "", text: E.renderFixes(openReport(c && c.hostname), DATA.rules) };
}
const showFixes = need(args => {
  const t = fixTarget(args);
  if (t.error) return t.error;
  const h = t.host ? " " + t.host : "", skipped = S.groups.filter(acked).length, fleet = S.groups.filter(g => g.device === "(fleet)" && !acked(g)).length;
  return [line(act("copy to clipboard", `copy remediation${h || " all"} clipboard`), " ", act("download", `copy remediation${h}`), ...(S.cfgs.length > 1 ? [dim("  Device: "), ...(h ? [act("all", "show remediation")] : [bright("all")]),
    ...S.cfgs.flatMap(c => [" ", c.hostname === t.host ? bright(c.hostname) : act(c.hostname, `show remediation ${c.hostname}`)])] : [])),
    line(dim(`Open findings only${skipped ? `, ${skipped} reviewed left out` : ""}. Lines starting with ! do nothing when pasted.${fleet ? ` ${plural(fleet, "cross-device finding")} need a decision, not a command.` : ""}`)), line(""),
    ...t.text.trimEnd().split("\n").map(l => R(/^! (TIER|INVESTIGATE)/.test(l) ? "fixhead" : /^! RISK:/.test(l) ? "MEDIUM" : /^! CHECK:/.test(l) ? "check-cmd" : /^! \[/.test(l) ? "bright" : l.startsWith("!") ? "dim" : "add", l))];
});
const copyFixes = need(async args => {
  const clip = args.length && args[args.length - 1].length > 2 && "clipboard".startsWith(args[args.length - 1].toLowerCase());
  if (clip) args = args.slice(0, -1);
  if (args[0] === "all") args = [];
  const t = fixTarget(args);
  if (t.error) return t.error;
  const warn = S.enabled ? [R("HIGH", "% This text contains cleartext secrets.")] : [];
  const name = `vlan1-fixes${t.host ? "-" + t.host.replace(/[^\w.-]/g, "_") : ""}.txt`;
  if (clip) return [await toClipboard(t.text, name, "Fixes copied. Read them before you paste them."), ...warn];
  save(name, "text/plain", t.text);
  return [R("ok", `Saved ${name}`), ...warn];
});
async function toClipboard(text, name, done) {
  try { await navigator.clipboard.writeText(text); return R("ok", done); }
  catch (e) { save(name, "text/plain", text); return R("ok", `The clipboard is not available here, so this was saved as ${name}`); }
}
const copyAddresses = need(async ([name]) => {
  const c = name ? findDevice(name) : S.cfgs.length === 1 ? S.cfgs[0] : null;
  const g = !c && /^\d+$/.test(name || "") && pickGroup(name);   // a finding number: every device it involves
  if (!c && !g) return [err(name ? `% No device named ${name}.` : "% Usage: copy addresses <device or finding number>")];
  const ips = c ? E.deviceAddresses(c) : [...new Set(g.hits.flatMap(h => h.hunt_addresses))];
  return ips.length ? [await toClipboard(ips.join(", "), "vlan1-addresses.txt", `${plural(ips.length, "address")} copied. Paste into $NETWORK_DEVICES in TONK's environment panel.`.replace("addresss", "addresses"))] : [line(`${c ? c.hostname : `Finding ${g.n}`} has no device addresses to copy.`)];
});
// One finding's commands, every affected block. Only tier 1 is live, same as the full fix list.
const copyFix = need(async ([n]) => {
  const g = pickGroup(n);
  if (!g) return [err("% Usage: copy fix <number>")];
  const fixes = groupFixes(g);
  if (!fixes.length) return [err(`% Finding ${g.n} has no command to copy. It needs a decision first.`)];
  const live = fixes.every(x => x.ready), out = [`! ${g.device}: ${g.f.title} (${g.f.rule_id})`];
  if (live) out.push("configure terminal", ...fixes.map(x => x.text), "end");
  else {
    let last = "";
    for (const x of fixes) {
      const head = `! CHECK: ${x.check}\n! RISK: ${x.risk}`;
      if (head !== last) out.push(head);
      last = head;
      out.push(...x.text.split("\n").map(l => "! " + l));
    }
  }
  const blocks = fixes.length > 1 ? ` (${fixes.length} blocks)` : "";
  return [await toClipboard(out.join("\n") + "\n", `vlan1-fix-${g.n}.txt`, `Fix ${g.n} copied${blocks}.`),
    ...(live ? [] : [R("MEDIUM", "% Tier 2: every line is commented out. Run the check, then remove the ! to use it.")]),
    ...(S.enabled ? [R("HIGH", "% This text may contain cleartext secrets.")] : [])];
});
const FAMILY = [["tonk", "https://tonk.6b74.dev/"], ["intel", "https://intel.6b74.dev/"], ["purple", "https://purple.6b74.dev/"], ["detect", "https://detect.6b74.dev/"]];

// ---- export ----------------------------------------------------------------
function save(name, type, text) {
  const a = document.createElement("a");
  a.href = URL.createObjectURL(new Blob([text], { type }));
  a.download = name; a.click();
  setTimeout(() => URL.revokeObjectURL(a.href), 10000);
}
const exporter = fmt => need(() => {
  const status = new Map();
  for (const g of S.groups) for (const h of g.hits) status.set(h, { review: acked(g) ? "reviewed" : "open", review_note: S.acks.get(g.key) || "" });
  const rows = S.report.findings.map(f => ({ ...f, ...status.get(f) }));
  const safe = v => { v = Array.isArray(v) ? v.join(";") : v === null ? "" : String(v); if (/^[=+\-@\t]/.test(v)) v = "'" + v; return /[",\n]/.test(v) ? `"${v.replace(/"/g, '""')}"` : v; };
  const name = `vlan1-findings.${fmt}`;
  if (fmt === "json") save(name, "application/json", JSON.stringify({ ...S.report, findings: rows }, null, 2) + "\n");
  else { const cols = Object.keys(rows[0] || { rule_id: "" }); save(name, "text/csv", [cols.join(","), ...rows.map(r => cols.map(c => safe(r[c])).join(","))].join("\n") + "\n"); }
  return [line(`Destination filename [${name}]?`), line("!!!!!"), R("ok", `[OK - ${rows.length} findings]`), ...(S.enabled ? [R("HIGH", "% This file contains cleartext secrets. Use disable first if you are going to share it.")] : []),
    ...(fmt === "csv" ? [line(dim("Also available: "), link("copy findings json", "copy findings json"))] : [])];
});

// ---- commands --------------------------------------------------------------
// [words, help, handler, options]. Words may be shortened the way IOS allows.
const say = (...t) => () => t.map(x => line(x));
const CMDS = [
  ["load", "Pick config files from this computer", () => { pick(false); return []; }],
  ["load baseline", "Pick known-good configs to compare against", () => { pick(true); return []; }],
  ["load sample", "Load example devices and a baseline", () => loadSample(DATA.samples, DATA.baseline)],
  ["load compromised", "Load a made-up router after an intrusion, with its clean config as the baseline", () => loadSample(DATA.compromised, DATA.known_good)],
  ["show findings", "All findings. Add critical, high, new, open, huntable, a device or a word", showFindings, { args: "[filter]", view: 1 }],
  ["show finding", "One finding with evidence, fix and config context", showFinding, { args: "<number>", side: 1 }],
  ["no finding", "Mark a finding reviewed, with an optional reason", ack, { args: "<number> [reason]" }],
  ["finding", "Reopen a reviewed finding", unack, { args: "<number>" }],
  ["show running-config", "The config, with findings marked in place", showRun, { args: "[device]", view: 1 }],
  ["show drift", "What changed since the baseline", showDrift, { view: 1 }],
  ["show topology", "How the loaded devices connect, and where they disagree", showTopology, { view: 1 }],
  ["show remediation", "Fix commands in two tiers: safe, and check first", showFixes, { args: "[device]", view: 1 }],
  ["show ip interface brief", "One line per device", showSummary, { view: 1 }],
  ["show devices", "Files, hashes and last change times", showDevices, { view: 1 }],
  ["show users", "Credential and account findings", byCategory(["credentials"]), { view: 1 }],
  ["show spanning-tree", "Loop findings", byCategory(["loops"], "A config shows loop risk, not a live loop. Confirm on the device."), { view: 1 }],
  ["show logging", "Logging findings", byCategory(["logging"]), { view: 1 }],
  ["show rules", "Every rule, or those matching a word", showRules, { args: "[word]", view: 1 }],
  ["copy findings csv", "Download findings and review status as CSV", exporter("csv")],
  ["copy findings json", "Download findings and review status as JSON", exporter("json")],
  ["copy remediation", "Download the fixes, or add clipboard to copy them", copyFixes, { args: "[device] [clipboard]" }],
  ["copy fix", "Copy one finding's commands to the clipboard", copyFix, { args: "<number>" }],
  ["copy addresses", "Copy a device's IPs for $NETWORK_DEVICES in TONK", copyAddresses, { args: "<device>" }],
  ["close", "Close the open finding (or press Esc, then arrows or j and k to walk the list)", () => { S.side = null; redraw(); return []; }],
  ["enable", "Show secrets in cleartext", () => {
    if (S.enabled) return [];
    S.enabled = true; rebuild(); redraw();
    return [line("Password required, but none set. That's a finding."), R("HIGH", "% Secrets are now visible on screen and in exports. Use disable to mask them again.")];
  }],
  ["disable", "Mask secrets again", () => { S.enabled = false; rebuild(); redraw(); return [line("Secrets masked.")]; }],
  ["clear", "Back to the start screen. Configs stay loaded", () => { S.view = S.side = null; redraw(); return []; }],
  ["reload", "Forget every config and start over", () => { S.pending = () => { Object.assign(S, { cfgs: [], base: [], errors: [], acks: new Map(), enabled: false, view: null, side: null }); rebuild(); redraw(); return [line("Clean slate.")]; }; return [line("Proceed with reload? Configs and review notes will be lost. [confirm]")]; }],
  ["show vlan brief", "You know why", showVlan, { view: 1 }],
  ["show version", "About this tool", showVersion, { view: 1 }],
  ["show cdp neighbors", "", showTopology, { hidden: 1, view: 1 }],
  ["show history", "Commands you have typed", () => S.history.map(h => line("  " + h))],
  ["help", "This list", () => help(""), { view: 1 }],
  // Not listed in help. Muscle memory will find them.
  ["configure terminal", "", say("% This tool reads configs. It does not write them. One of us has to be responsible."), { hidden: 1 }],
  ["write memory", "", say("Building configuration...", "% There is no memory. Use copy findings csv to keep your review."), { hidden: 1 }],
  ["copy running-config startup-config", "", say("% There is no startup-config here. Please do run this on the actual device, though."), { hidden: 1 }],
  ["write erase", "", say("% Absolutely not."), { hidden: 1 }],
  ["debug all", "", say("This may severely impact network performance. Continue? [confirm]", "Just kidding. Never type that again."), { hidden: 1 }],
  ["ping", "", say("Type escape sequence to abort.", ".....", "Success rate is 0 percent (0/5). This page is blocked from using the network, which is the point."), { hidden: 1, args: "" }],
  ["switchport trunk allowed vlan", "", say("% You forgot the word add. Everyone is now in your office."), { hidden: 1, args: "" }],
  ["terminal length", "", say("% There is no --More-- here. You're welcome."), { hidden: 1, args: "" }],
  ["no ip domain-lookup", "", () => { S.domainLookup = false; return [line("Typos will no longer be sent to DNS. You have done this before.")]; }, { hidden: 1 }],
  ["exit", "", say("There is no escape. Or close the tab, that works too."), { hidden: 1 }],
].map(([w, desc, fn, o]) => ({ words: w.split(" "), name: w, desc, fn, ...(o || {}) }));

function resolve(text) {
  const toks = [...text.matchAll(/\S+/g)].map(m => ({ t: m[0].toLowerCase(), raw: m[0], at: m.index }));
  let set = CMDS, i = 0;
  for (; i < toks.length; i++) {
    const t = toks[i].t, here = set.filter(c => c.words.length > i);
    let words = [...new Set(here.map(c => c.words[i]).filter(w => w.startsWith(t)))];
    if (words.includes(t)) words = [t];
    else if (words.length > 1) {
      const pub = [...new Set(here.filter(c => !c.hidden).map(c => c.words[i]).filter(w => w.startsWith(t)))];
      if (pub.length === 1) words = pub;                                   // hidden jokes never make a real command ambiguous
      else if (words.every(w => w.startsWith("finding"))) words = ["findings"];   // "sh fin" is always the list
    }
    const done = set.find(c => c.words.length === i);
    if (words.length > 1) return { error: "ambiguous", toks, i, words };
    if (!words.length) return done && done.args !== undefined ? { cmd: done, args: toks.slice(i).map(x => x.raw) } : { error: i ? "invalid" : "unknown", toks, i };
    set = here.filter(c => c.words[i] === words[0]);
  }
  const done = set.find(c => c.words.length === i);
  return done ? { cmd: done, args: [] } : { error: "incomplete", toks, i, set };
}
function help(text) {
  const q = text.trim(), rows = [];
  let list = CMDS.filter(c => !c.hidden);
  if (q) {
    const toks = q.toLowerCase().split(/\s+/), partial = !/\s$/.test(text);
    list = list.filter(c => toks.every((t, i) => c.words[i] ? c.words[i].startsWith(t) : c.args !== undefined) && (partial || c.words.length > toks.length || c.args !== undefined));
    if (!list.length) return [err("% Unrecognized command")];
  }
  for (const c of list) rows.push(R("help", (/^</.test(c.args || "") ? fill(`${c.name} ${c.args}`, c.name + " ") : link(`${c.name}${c.args ? " " + c.args : ""}`, c.name)), c.desc));
  if (!q) rows.push(line(dim("Shorten anything (sh run, sh fin). Tab completes, ? helps mid-command, Esc moves between the prompt and the list. Filter output with | include, exclude, section or count.")),
    line(dim("Commands with a <number> go to the prompt for you to finish. The rest run when clicked.")));
  return rows;
}
function pipe(rows, expr) {
  const m = /^(\S+)\s*(.*)$/.exec(expr.trim()), verb = m && ["include", "exclude", "begin", "section", "count"].find(v => v.startsWith(m[1].toLowerCase()));
  if (!verb || (!m[2] && verb !== "count")) return [err("% Usage: | {include | exclude | begin | section | count} <text>")];
  let re;
  try { re = new RegExp(m[2] || ".", "i"); } catch (e) { return [err("% That is not a valid regular expression.")]; }
  const hit = r => re.test(rowText(r));
  if (verb === "count") return [line(`Number of lines which match regexp = ${rows.filter(hit).length}`)];
  if (verb === "begin") { const i = rows.findIndex(hit); return i < 0 ? [] : rows.slice(i); }
  if (verb === "section") {
    const keep = [];
    let on = false;
    for (const r of rows) {
      const code = r.cls.startsWith("code"), t = code ? r.parts[1] : "";
      if (code && !/^\s/.test(t)) on = re.test(t);
      if (on && (code || r.cls === "note")) keep.push(r);
    }
    return keep;
  }
  return rows.filter(r => hit(r) === (verb === "include"));
}

// Run a view command without echoing it: used after loading, where the log already has something to say.
function go(text) {
  S.view = { text, name: resolve(text).cmd.name }; S.side = null;
  view.scrollTop = 0;
  redraw();
  view.scrollTop = 0;
}
// A filter pattern or a review reason can contain a real question mark.
const freeText = t => t.includes("|") || /^\s*no\s+f\w*\s+\d+\s/i.test(t);
async function exec(raw) {
  log.replaceChildren();
  const lead = S.pending ? "[confirm] " : prompt(), reply = rows => say_([R("echo", lead + raw), ...rows]);
  if (S.pending) {
    const yes = S.pending; S.pending = null;
    return reply(/^\s*(y(es)?)?\s*$/i.test(raw) ? yes() : [line("Reload cancelled.")]);
  }
  if (!raw.trim()) return;
  if (/^\s*\?\s*$/.test(raw)) raw = "help";
  if (/\?\s*$/.test(raw) && !freeText(raw)) return reply(help(raw.replace(/\?\s*$/, "")));
  if (S.history[S.history.length - 1] !== raw) S.history.push(raw);
  S.hpos = S.history.length;
  const bar = raw.indexOf("|"), body = bar < 0 ? raw : raw.slice(0, bar), r = resolve(body);
  if (r.cmd && r.cmd.name === "show findings" && /^\d+$/.test(r.args[0] || "")) r.cmd = CMDS.find(c => c.name === "show finding");
  if (r.cmd) {
    const before = prompt();
    let rows = await r.cmd.fn(r.args);
    if (r.cmd.side && rows === null) {
      redraw(); side.scrollTop = 0;
      const on = view.querySelector(".find.on"), port = $("ports").querySelector("[aria-current]");
      if (on) on.scrollIntoView({ block: "nearest" });
      if (port) port.scrollIntoView({ block: "nearest", inline: "nearest" });
      return;
    }
    if (bar >= 0) rows = pipe(rows, raw.slice(bar + 1));
    if (r.cmd.view && rows !== NEED && !(rows[0] && rows[0].cls === "err")) {
      // On a narrow screen the finding covers the view, so a new view has to close it.
      S.view = { text: raw.trim(), name: r.cmd.name };
      if (narrow.matches || ["help", "show version"].includes(r.cmd.name)) S.side = null;
      redraw();
      const target = view.querySelector(".target");
      if (target) target.scrollIntoView({ block: "center" }); else view.scrollTop = 0;
      return;
    }
    return say_([...(rows.length ? [R("echo", before + raw)] : []), ...rows]);
  }
  if (r.error === "ambiguous") return reply([err(`% Ambiguous command: "${body.trim()}"`), line(dim(`  could be ${r.words.join(", ")}`))]);
  if (r.error === "incomplete") return reply([err("% Incomplete command."), ...help(body.trimEnd() + " ")]);
  if (r.error === "invalid") return reply([R("err", " ".repeat(prompt().length + r.toks[r.i].at) + "^"), err("% Invalid input detected at '^' marker.")]);
  if (S.domainLookup) return reply([line(`Translating "${r.toks[0].raw}"...domain server (255.255.255.255)`), err("% Unknown command or computer name, or unable to find computer address"), line(dim("  Type ? for commands. Or no ip domain-lookup, like a professional."))]);
  reply([err("% Unknown command. Type ? for a list.")]);
}

// ---- input -----------------------------------------------------------------
const touch = matchMedia("(pointer: coarse)").matches, narrow = matchMedia("(max-width: 1000px)");
function prefill(t) { input.value = t; input.focus(); input.setSelectionRange(t.length, t.length); }
$("form").addEventListener("submit", e => { e.preventDefault(); const v = input.value; input.value = ""; exec(v); });
input.addEventListener("keydown", e => {
  if (e.key === "?" && !freeText(input.value)) {
    e.preventDefault();
    if (!input.value.trim()) exec("help");
    else { log.replaceChildren(); say_([R("echo", `${prompt()}${input.value}?`), ...help(input.value)]); }
  } else if (e.key === "Tab" && !e.shiftKey && input.value.trim()) {
    e.preventDefault(); complete();
  } else if (e.key === "ArrowUp" || e.key === "ArrowDown") {
    e.preventDefault();
    S.hpos = Math.max(0, Math.min(S.history.length, S.hpos + (e.key === "ArrowUp" ? -1 : 1)));
    input.value = S.history[S.hpos] || "";
  } else if (e.ctrlKey && e.key === "l") { e.preventDefault(); exec("clear"); }
  else if (e.ctrlKey && e.key === "u") { e.preventDefault(); input.value = ""; }
});
function complete() {
  const toks = input.value.toLowerCase().trimStart().split(/\s+/), i = toks.length - 1;
  const set = CMDS.filter(c => toks.slice(0, -1).every((t, k) => c.words[k] && c.words[k].startsWith(t)) && c.words[i] && c.words[i].startsWith(toks[i]));
  const words = [...new Set(set.map(c => c.words[i]))];
  if (words.length === 1) input.value = input.value.replace(/\S*$/, words[0] + " ");
  else if (words.length > 1) {
    let p = words[0];
    while (!words.every(w => w.startsWith(p))) p = p.slice(0, -1);
    input.value = input.value.replace(/\S*$/, p);
  }
}
document.addEventListener("click", e => {
  if (e.target.closest("a")) return;
  const b = e.target.closest("[data-run], [data-fill]");
  if (b && b.dataset.fill) return prefill(b.dataset.fill);
  if (b && (b.tagName === "BUTTON" || !String(getSelection()))) {
    const byKey = e.detail === 0 && b.closest(".find");   // Enter on a row: stay in the list
    exec(b.dataset.run).then(() => { if (byKey && focusRow(b.dataset.run)) return; if (!touch) input.focus({ preventScroll: true }); }); return; }
  if (!b && e.target.closest("main, .console") && e.target !== input && !String(getSelection()) && !touch) input.focus({ preventScroll: true });
});
// Esc closes a finding, then moves between the prompt and the list. Arrows or j and k walk the list, Enter opens.
const rowLinks = () => [...view.querySelectorAll(".find[data-run] .link")];
function focusRow(run) {
  const all = rowLinks(), b = all.find(x => x.dataset.run === run) || all.find(x => x.closest(".on")) || all[0];
  if (b) { b.focus({ preventScroll: true }); b.closest(".find").scrollIntoView({ block: "nearest" }); }
  return !!b;
}
document.addEventListener("keydown", e => {
  if (e.altKey || e.ctrlKey || e.metaKey) return;
  const all = rowLinks(), i = all.indexOf(document.activeElement);
  if (e.key === "Escape") {
    const run = S.side && sideGroup() ? `show finding ${sideGroup().n}` : "";
    if (S.side) { S.side = null; redraw(); if (focusRow(run)) e.preventDefault(); }
    else if (i >= 0) { e.preventDefault(); input.focus({ preventScroll: true }); }
    else if (!input.value && focusRow()) e.preventDefault();
  } else if (i >= 0 && ["ArrowDown", "ArrowUp", "j", "k"].includes(e.key)) {
    e.preventDefault();
    const next = all[i + (e.key === "ArrowDown" || e.key === "j" ? 1 : -1)];
    if (next) focusRow(next.dataset.run);
  }
});
document.addEventListener("paste", e => {
  const t = e.clipboardData.getData("text");
  if (t.trim().split(/\r?\n/).length < 3) { if (document.activeElement !== input) input.focus(); return; }
  e.preventDefault();
  S.pastes++;
  ingestAndShow([{ name: `pasted-${S.pastes}.cfg`, bytes: toBytes(t) }], false);
});
$("file").addEventListener("change", e => readFiles([...e.target.files], pickBaseline));
let depth = 0;
const isFiles = e => e.dataTransfer && [...e.dataTransfer.types].includes("Files");
addEventListener("dragenter", e => { if (isFiles(e)) { depth++; $("drop").hidden = false; } });
addEventListener("dragleave", e => { if (isFiles(e) && --depth <= 0) { depth = 0; $("drop").hidden = true; } });
addEventListener("dragover", e => { if (isFiles(e)) e.preventDefault(); });
addEventListener("drop", e => { if (!isFiles(e)) return; e.preventDefault(); depth = 0; $("drop").hidden = true; readFiles([...e.dataTransfer.files], false); });
addEventListener("beforeunload", e => { if (S.acks.size) e.preventDefault(); });

const CHECKS = [["credentials", "defaults, cleartext, type 7, weak hashes, reuse across devices"], ["management", "telnet, HTTP, SNMP, open VTYs, Smart Install"],
  ["layer2", "DTP, native VLAN, DHCP snooping, and yes, VLAN 1"], ["loops", "spanning tree off, BPDU filter, static routes that chase each other"],
  ["logging", "syslog, command accounting, NTP"], ["topology", "duplicate IPs, overlapping subnets, trunks that disagree on VLANs"],
  ["hunt", "rogue accounts, tunnels, mirroring, Guest Shell, SSH on odd ports"]];
function welcome() {
  show(view, [line(bright("vlan1: where every port ends up when nobody is paying attention.")),
    line("Finds weak credentials, loop risks and signs of tampering in Cisco IOS and IOS-XE configs."),
    line("Configs stay in this tab. The page is blocked from sending anything over the network."),
    R("drophere", bright(S.cfgs.length ? `${plural(S.cfgs.length, "config")} loaded` : "Drop or paste a running-config or show tech here"), S.cfgs.length ? act("show findings", "show findings") : act("choose a file", "load"), ...(S.cfgs.length ? [] : [act("try a sample", "load sample")]),
      dim("Capture it with terminal length 0, then show running-config, down to the end line.")),
    line(bright("What it checks")),
    ...CHECKS.map(([c, t]) => R("check", link(c, `show rules ${c}`), dim(plural(DATA.rules.rules.filter(r => r.category === c).length, "rule")), t)),
    line(dim("Type ? for commands."))]);
}
redraw();
if (!touch) input.focus();
})();
