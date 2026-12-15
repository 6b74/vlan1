/* vlan1 terminal. Every piece of config text goes in as textContent, never as HTML. */
(function () {
"use strict";
const E = window.Vlan1, DATA = window.VLAN1_DATA, $ = id => document.getElementById(id);
const out = $("out"), screen = $("screen"), input = $("cmd"), promptEl = $("prompt");
const S = { cfgs: [], base: [], errors: [], report: null, groups: [], acks: new Map(), enabled: false, domainLookup: true,
  pending: null, history: [], hpos: 0, pastes: 0, started: Date.now(), current: 0 };
const SEV = E.SEVERITIES, MAX_FILE = 10 * 1024 * 1024;

// ---- output ----------------------------------------------------------------
// A row is {cls, parts}. A part is a string, or {t, c: class, run: command, href, title}.
const R = (cls, ...parts) => ({ cls, parts });
const line = (...parts) => R("", ...parts);
const dim = t => ({ t, c: "dim" }), bright = t => ({ t, c: "bright" }), link = (t, run, title) => ({ t, c: "link", run, title });
const err = t => R("err", t);
const rowText = r => r.parts.map(p => typeof p === "string" ? p : p.t).join(" ");

function draw(r) {
  const div = document.createElement("div");
  div.className = "row " + r.cls;
  for (const p of r.parts) {
    const o = typeof p === "string" ? { t: p } : p;
    const el = document.createElement(o.href ? "a" : o.run ? "button" : "span");
    el.textContent = o.t;
    if (o.c) el.className = o.c;
    if (o.title) el.title = o.title;
    if (o.run) { el.type = "button"; el.dataset.run = o.run; }
    if (o.href) { el.href = o.href; el.target = "_blank"; el.rel = "noopener noreferrer"; }
    div.append(el);
  }
  return div;
}
function print(rows) {
  const frag = document.createDocumentFragment();
  for (const r of rows) frag.append(draw(r));
  out.append(frag);
}
const prompt = () => `vlan1${S.enabled ? "#" : ">"}`;

// ---- state -----------------------------------------------------------------
async function sha256(bytes) {
  if (!(window.crypto && crypto.subtle)) return null;   // plain http
  return [...new Uint8Array(await crypto.subtle.digest("SHA-256", bytes))].map(b => b.toString(16).padStart(2, "0")).join("");
}
function rebuild() {
  if (!S.cfgs.length) { S.report = null; S.groups = []; refresh(); return; }
  S.report = E.buildReport(S.cfgs, DATA.rules, S.base.length ? S.base : null, S.errors, "ios_xe.json", S.enabled);
  const groups = new Map();
  for (const f of S.report.findings) {
    const k = JSON.stringify([f.device, f.rule_id]);
    if (!groups.has(k)) groups.set(k, { device: f.device, f, hits: [] });
    groups.get(k).hits.push(f);
  }
  S.groups = [...groups.values()].sort((a, b) => SEV.indexOf(a.f.severity) - SEV.indexOf(b.f.severity) || (a.f.kind < b.f.kind ? 1 : a.f.kind > b.f.kind ? -1 : 0));
  // The sign-off is tied to the exact hits. If any of them change, the finding reopens.
  S.groups.forEach((g, i) => { g.n = i + 1; g.key = JSON.stringify([g.device, g.f.rule_id, g.hits.map(h => [h.file, h.line, h.detail])]); g.isNew = g.hits.some(h => h.new); });
  refresh();
}
const acked = g => S.acks.has(g.key);
const short = id => id.replace(/^IOS-/, "");

function refresh() {
  promptEl.textContent = prompt();
  const open = S.groups.filter(g => !acked(g)).length, ports = $("ports");
  ports.replaceChildren();
  for (const g of S.groups) {
    const b = document.createElement("button");
    b.type = "button"; b.className = `port ${g.f.severity}${acked(g) ? " done" : ""}`; b.dataset.run = `show finding ${g.n}`;
    b.title = `${g.n}. ${g.device}: ${g.f.title}${acked(g) ? " (reviewed)" : ""}`;
    b.setAttribute("aria-label", `${g.f.severity.toLowerCase()}, ${b.title}`);
    ports.append(b);
  }
  if (!S.groups.length) for (let i = 0; i < 24; i++) { const s = document.createElement("span"); s.className = "port"; s.setAttribute("aria-hidden", "true"); ports.append(s); }
  $("status").textContent = !S.cfgs.length ? "no link" : open ? `${open} of ${S.groups.length} to review` : "all ports green";
  const keys = S.cfgs.length
    ? [["Findings", "show findings"], ["Running-config", "show running-config"], ...(S.report.drift ? [["Changes", "show drift"]] : []), ["Load more", "load"], ["Load baseline", "load baseline"], ["Export", "copy findings csv"], ["Help", "help"]]
    : [["Load config", "load"], ["Try a sample", "load sample"], ["Help", "help"]];
  $("keys").replaceChildren(...keys.map(([t, run], i) => {
    const b = document.createElement("button"); b.type = "button"; b.textContent = t; b.dataset.run = run;
    if (!i) b.className = "first";
    return b;
  }));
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
      rows.push(line(`*${t}: %SYS-5-CONFIG_I: ${asBaseline ? "Baseline" : "Config"} ${cfg.hostname} loaded from ${name}, ${cfg.lines.length} lines`));
    } catch (e) {
      if (!(e instanceof E.InputError)) throw e;
      S.errors.push({ file: label, error: e.message });
      rows.push(err(`%Error opening ${name} (not audited: ${e.message})`));
    }
  }
  rebuild();
  for (const d of good && S.report ? S.report.devices : []) for (const w of d.warnings) rows.push(R("MEDIUM", `%Warning: ${d.hostname}: ${w}`));
  return { rows, good };
}
async function ingestAndShow(items, asBaseline) {
  const { rows, good } = await ingest(items, asBaseline);
  print(rows);
  if (good && S.cfgs.length) await run(asBaseline ? "show drift" : "show findings");
  else if (good) print([line("Baseline ready. Now load the current config to compare against it.")]);
  bottom();
}
const toBytes = text => new TextEncoder().encode(text);
async function readFiles(list, asBaseline) {
  const items = [];
  for (const f of list) {
    if (f.size > MAX_FILE) { items.push({ name: f.name, error: "over 10 MB, which is not a running-config" }); continue; }
    try { items.push({ name: f.name, bytes: new Uint8Array(await f.arrayBuffer()) }); }
    catch (e) { items.push({ name: f.name, error: "could not be read; if it is a folder, drop the files inside it" }); }
  }
  if (items.length) await ingestAndShow(items, asBaseline);
}
let pickBaseline = false;
function pick(asBaseline) { pickBaseline = asBaseline; $("file").value = ""; $("file").click(); }

// ---- views -----------------------------------------------------------------
const NEED = [line("% No config loaded. Use ", link("load", "load"), ", paste one in, or try ", link("load sample", "load sample"), ".")];
const need = fn => (...a) => S.report ? fn(...a) : NEED;

const findRow = g => R(`find ${acked(g) ? "dim" : ""}`, dim(String(g.n)), { t: acked(g) ? "reviewed" : g.f.severity, c: acked(g) ? "ok" : g.f.severity },
  { t: g.device, title: g.device }, dim(short(g.f.rule_id)), link(g.f.title, `show finding ${g.n}`),
  { t: [g.isNew && "new", g.f.kind === "lead" && "lead", g.hits.length > 1 && `x${g.hits.length}`].filter(Boolean).join(" "), c: g.isNew ? "MEDIUM" : "dim" });

// One list in severity order. Leads are tagged, not parked at the bottom: the worst finding is often a lead.
function list(groups, title) {
  if (!groups.length) return [line(`${title}: none.`)];
  return [R("find head dim", "#", "severity", "device", "rule", "finding", ""), ...groups.map(findRow),
    ...(groups.some(g => g.f.kind === "lead") ? [line(dim("lead = normal on some networks, so check it against what you expect"))] : [])];
}
const showFindings = need(args => {
  const q = args.join(" ").toLowerCase();
  if (/^\d+$/.test(q)) return showFinding([q]);
  if (!q) return list(S.groups, "Findings");
  const sev = SEV.find(s => q.length > 1 && s.toLowerCase().startsWith(q));
  const g = S.groups.filter(g => sev ? g.f.severity === sev : q === "new" ? g.isNew : q === "open" ? !acked(g) : q === "reviewed" ? acked(g)
    : [g.f.rule_id, g.f.title, g.f.category, g.device].some(v => v.toLowerCase().includes(q)));
  return list(g, `Findings matching "${q}"`);
});
const pickGroup = arg => S.groups[+arg - 1];
const showFinding = need(([n]) => {
  const g = pickGroup(n);
  if (!g) return [err(`% No finding ${n || ""}. There are ${S.groups.length}.`)];
  S.current = g.n;
  const f = g.f, rows = [line({ t: f.severity, c: f.severity }, " ", bright(f.title)), line(dim(`${g.device}, rule ${f.rule_id}, ${f.kind === "lead" ? "lead: confirm before acting" : "misconfiguration"}`))];
  for (const h of g.hits.slice(0, 12)) {
    const where = h.line ? link(`line ${h.line}`, `show running-config ${h.device} line ${h.line}`, "Show in config") : dim("whole config");
    rows.push(line("  ", where, `  ${h.new ? "NEW  " : ""}${h.parent ? h.parent + " / " : ""}${h.evidence}`, dim(h.detail ? `  (${h.detail})` : "")));
  }
  if (g.hits.length > 12) rows.push(line(dim(`  and ${g.hits.length - 12} more, marked in `), link("show running-config", `show running-config ${g.device}`)));
  rows.push(line(bright(f.kind === "lead" ? "Check: " : "Fix: "), f.remediation));
  if (f.mitre.length) rows.push(line(bright("ATT&CK: "), ...f.mitre.flatMap((t, i) => [i ? ", " : "", { t, href: `https://attack.mitre.org/techniques/${t.replace(".", "/")}/` }])));
  if (acked(g)) rows.push(R("ok", `Reviewed${S.acks.get(g.key) ? ": " + S.acks.get(g.key) : "."}`));
  const next = S.groups.slice(g.n).concat(S.groups.slice(0, g.n - 1)).find(x => !acked(x));
  rows.push(line(acked(g) ? link("[reopen]", `finding ${g.n}`) : link("[mark reviewed]", `no finding ${g.n}`), "  ",
    next ? link("[next open]", `show finding ${next.n}`) : "", "  ", link("[all findings]", "show findings")));
  return rows;
});
function ack(args) {
  if (!S.report) return NEED;
  const g = pickGroup(args[0]);
  if (!g) return [err("% Usage: no finding <number> [reason]")];
  S.acks.set(g.key, args.slice(1).join(" "));
  refresh();
  const left = S.groups.filter(x => !acked(x)), next = left.find(x => x.n > g.n) || left[0];
  return [R("ok", `Finding ${g.n} reviewed. ${left.length ? left.length + " to go." : "All ports green. Go get lunch."}`),
    ...(next ? [line("Next: ", link(`${next.n}. ${next.f.title}`, `show finding ${next.n}`))] : [line(link("Export the review", "copy findings csv"))])];
}
function unack(args) {
  if (!S.report) return NEED;
  const g = pickGroup(args[0]);
  if (!g) return [err("% Usage: finding <number>")];
  S.acks.delete(g.key); refresh();
  return [line(`Finding ${g.n} is open again.`)];
}

const findDevice = name => S.cfgs.find(c => c.hostname.toLowerCase() === name.toLowerCase()) || S.cfgs.find(c => c.hostname.toLowerCase().startsWith(name.toLowerCase()));
const showRun = need(args => {
  let target = null;
  const at = args.findIndex(a => a.toLowerCase() === "line");
  if (at >= 0) { target = +args[at + 1]; args = args.slice(0, at); }
  if (!args.length && S.cfgs.length > 1) return [line("Which device?"), ...S.cfgs.map(c => line("  ", link(c.hostname, `show running-config ${c.hostname}`)))];
  const c = args.length ? findDevice(args[0]) : S.cfgs[0];
  if (!c) return [err(`% No device named ${args[0]}.`)];
  const mine = S.groups.filter(g => g.hits.some(h => h.file === c.file)), notes = new Map();
  for (const g of mine) for (const h of g.hits) if (h.file === c.file && h.line) { if (!notes.has(h.line)) notes.set(h.line, []); notes.get(h.line).push(g); }
  const rows = [], lo = target ? Math.max(1, target - 6) : 1, hi = target ? Math.min(c.src.length, target + 8) : c.src.length;
  rows.push(line(dim(`! ${c.hostname}, ${target ? `around line ${target}` : `${c.src.length} lines`}. Findings are marked under the line they came from.`)));
  const absent = mine.filter(g => g.hits.some(h => !h.line));
  if (!target && absent.length) rows.push(line(dim("! Expected but not in this config:")), ...absent.map(g => line("!   ", { t: g.f.severity, c: g.f.severity }, " ", link(g.f.title, `show finding ${g.n}`))));
  for (let n = lo; n <= hi; n++) {
    const raw = c.src[n - 1], body = raw.trim(), shown = !body ? "" : S.enabled ? raw : raw.slice(0, raw.length - raw.trimStart().length) + E.redact(body);
    const hits = notes.get(n) || [];
    rows.push(R(`code${hits.length ? " hit" : ""}${n === target ? " target" : ""}`, String(n), shown));
    for (const g of hits) rows.push(R("note", dim("^ "), { t: acked(g) ? "reviewed" : g.f.severity, c: acked(g) ? "ok" : g.f.severity }, " ", link(g.f.title, `show finding ${g.n}`)));
  }
  if (target) rows.push(line(link("[whole config]", `show running-config ${c.hostname}`), "  ", S.current ? link("[back to finding]", `show finding ${S.current}`) : ""));
  return rows;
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
    rows.push(R(`code ${c}`, String(r.line), `${s} ${r.parent ? r.parent + " / " : ""}${r.text}${r.change === "reordered" ? "  (same entries, new order)" : ""}`));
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
    line("0 bytes of non-volatile storage: close the tab and your configs are gone"), line("Configuration register is 0x2102, for luck"), line(dim("Part of TONK. Built by KT · 6b74. Not affiliated with Cisco."))];
}
function showVlan() {
  const rows = [line(dim("VLAN  Name          Status    Ports"))];
  let ports = 0;
  for (const g of S.groups.filter(g => g.f.rule_id === "IOS-L2-004")) { ports += g.hits.length; rows.push(line("1     default       active    ", link(`${g.hits.length} access port${g.hits.length > 1 ? "s" : ""} on ${g.device}`, `show finding ${g.n}`))); }
  return rows.concat(line(ports ? "It's a name, not a recommendation." : "1     default       active    Nobody. Proud of you."));
}
const NEIGHBORS = [["tonk", "https://tonk.6b74.dev/"], ["intel", "https://intel.6b74.dev/"], ["purple", "https://purple.6b74.dev/"], ["detect", "https://detect.6b74.dev/"]];
const showCdp = () => [line(dim("Device ID   Local Intrfce   Platform")), ...NEIGHBORS.map(([n, href]) => line({ t: n, href }, `${" ".repeat(12 - n.length)}Tab 0/1         TONK`)), line(dim("CDP is on. Yes, there should be a rule for that."))];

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
  ["load sample", "Load three example devices and a baseline", async () => {
    const as = l => l.map(s => ({ name: s.name, bytes: toBytes(s.text) }));
    const b = await ingest(as(DATA.baseline), true), c = await ingest(as(DATA.samples), false);
    return [...b.rows.filter(r => r.cls === ""), ...c.rows, ...showFindings([])];
  }],
  ["show findings", "All findings. Add critical, high, new, open, a device or a word", showFindings, { args: "[filter]" }],
  ["show finding", "One finding with evidence and fix", showFinding, { args: "<number>" }],
  ["no finding", "Mark a finding reviewed, with an optional reason", ack, { args: "<number> [reason]" }],
  ["finding", "Reopen a reviewed finding", unack, { args: "<number>" }],
  ["show running-config", "The config, with findings marked in place", showRun, { args: "[device]" }],
  ["show drift", "What changed since the baseline", showDrift],
  ["show ip interface brief", "One line per device", showSummary],
  ["show devices", "Files, hashes and last change times", showDevices],
  ["show users", "Credential and account findings", byCategory(["credentials"])],
  ["show spanning-tree", "Loop findings", byCategory(["loops"], "A config shows loop risk, not a live loop. Confirm on the device.")],
  ["show logging", "Logging findings", byCategory(["logging"])],
  ["show rules", "Every rule, or those matching a word", showRules, { args: "[word]" }],
  ["copy findings csv", "Download findings and review status as CSV", exporter("csv")],
  ["copy findings json", "Download findings and review status as JSON", exporter("json")],
  ["enable", "Show secrets in cleartext", () => {
    if (S.enabled) return [];
    S.enabled = true; rebuild();
    return [line("Password required, but none set. That's a finding."), R("HIGH", "% Secrets are now visible on screen and in exports. Use disable to mask them again.")];
  }],
  ["disable", "Mask secrets and clear the screen", () => { S.enabled = false; rebuild(); out.replaceChildren(); return [line("Secrets masked.")]; }],
  ["clear", "Clear the screen", () => { out.replaceChildren(); return []; }],
  ["reload", "Forget every config and start over", () => { S.pending = () => { Object.assign(S, { cfgs: [], base: [], errors: [], acks: new Map(), enabled: false, current: 0 }); rebuild(); out.replaceChildren(); motd(); return []; }; return [line("Proceed with reload? Configs and review notes will be lost. [confirm]")]; }],
  ["show vlan brief", "You know why", showVlan],
  ["show version", "About this tool", showVersion],
  ["show cdp neighbors", "The rest of TONK", showCdp],
  ["show history", "Commands you have typed", () => S.history.map(h => line("  " + h))],
  ["help", "This list", () => help("")],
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
  for (const c of list) rows.push(R("help", link(`  ${c.name}${c.args ? " " + c.args : ""}`, /^</.test(c.args || "") ? `${c.name} ?` : c.name), c.desc));
  if (!q) rows.push(line(dim("Shorten anything (sh run, sh fin). Tab completes, ? helps mid-command. Filter output with | include, exclude, section or count.")));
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

async function run(text) {
  const raw = text;
  print([R("echo", S.pending ? "" : `${prompt()}${raw}`)]);
  const mark = out.lastElementChild;
  let rows;
  if (S.pending) {
    const go = S.pending; S.pending = null;
    rows = /^\s*(y(es)?)?\s*$/i.test(raw) ? go() : [line("Reload cancelled.")];
  } else if (!raw.trim()) rows = [];
  else if (/\?\s*$/.test(raw)) rows = help(raw.replace(/\?\s*$/, ""));
  else {
    if (S.history[S.history.length - 1] !== raw) S.history.push(raw);
    S.hpos = S.history.length;
    const bar = raw.indexOf("|"), body = bar < 0 ? raw : raw.slice(0, bar), r = resolve(body);
    if (r.cmd) { rows = await r.cmd.fn(r.args); if (bar >= 0) rows = pipe(rows, raw.slice(bar + 1)); }
    else if (r.error === "ambiguous") rows = [err(`% Ambiguous command: "${body.trim()}"`), line(dim(`  could be ${r.words.join(", ")}`))];
    else if (r.error === "incomplete") rows = [err("% Incomplete command."), ...help(body.trimEnd() + " ")];
    else if (r.error === "invalid") rows = [R("err", " ".repeat(prompt().length + r.toks[r.i].at) + "^"), err("% Invalid input detected at '^' marker.")];
    else if (S.domainLookup) {
      rows = [line(`Translating "${r.toks[0].raw}"...domain server (255.255.255.255)`), err("% Unknown command or computer name, or unable to find computer address"), line(dim("  Type ? for commands. Or no ip domain-lookup, like a professional."))];
    } else rows = [err("% Unknown command. Type ? for a list.")];
  }
  print(rows);
  return mark;
}
function bottom() { screen.scrollTop = screen.scrollHeight; }
// Long output starts at its own top, so you read down rather than scroll up.
async function exec(text) {
  const mark = await run(text);
  bottom();
  if (mark.isConnected && out.lastElementChild.getBoundingClientRect().bottom - mark.getBoundingClientRect().top > screen.clientHeight - 60)
    screen.scrollTop += mark.getBoundingClientRect().top - screen.getBoundingClientRect().top - 8;
}

// ---- input -----------------------------------------------------------------
const touch = matchMedia("(pointer: coarse)").matches;
$("form").addEventListener("submit", e => { e.preventDefault(); const v = input.value; input.value = ""; exec(v); });
input.addEventListener("keydown", e => {
  if (e.key === "?" && !input.value.includes("|") && !/^\s*no finding \d+ /i.test(input.value)) {
    e.preventDefault();
    print([R("echo", `${prompt()}${input.value}?`), ...help(input.value)]); bottom();
  } else if (e.key === "Tab" && !e.shiftKey && input.value.trim()) {
    e.preventDefault(); complete();
  } else if (e.key === "ArrowUp" || e.key === "ArrowDown") {
    e.preventDefault();
    S.hpos = Math.max(0, Math.min(S.history.length, S.hpos + (e.key === "ArrowUp" ? -1 : 1)));
    input.value = S.history[S.hpos] || "";
  } else if (e.ctrlKey && e.key === "l") { e.preventDefault(); out.replaceChildren(); }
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
  const b = e.target.closest("[data-run]");
  if (b) { const v = b.dataset.run; exec(v).then(() => { if (!touch) input.focus({ preventScroll: true }); }); return; }
  if (e.target.closest("main") && !e.target.closest("a, button, input") && !String(getSelection()) && !touch) input.focus({ preventScroll: true });
});
document.addEventListener("paste", e => {
  const t = e.clipboardData.getData("text");
  if (t.trim().split(/\r?\n/).length < 3) { if (document.activeElement !== input) input.focus(); return; }
  e.preventDefault();
  S.pastes++;
  print([R("echo", `${prompt()}[pasted config]`)]);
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
  ["logging", "syslog, command accounting, NTP"], ["hunt", "rogue accounts, tunnels, mirroring, Guest Shell, SSH on odd ports"]];
function motd() {
  print([line(bright("vlan1: where every port ends up when nobody is paying attention.")), line(""),
    line("Drop a running-config here, paste one, or try ", link("load sample", "load sample"), "."),
    line("It stays in this tab. The page is blocked from sending anything over the network."), line(""),
    line(bright("What it checks")),
    ...CHECKS.map(([c, t]) => R("check", link(c, `show rules ${c}`), dim(`${DATA.rules.rules.filter(r => r.category === c).length} rules`), t)), line(""),
    line(bright("How to capture a config")), line("  terminal length 0"), line("  show running-config"),
    line(dim("Copy all the way to the end line. Add a known-good copy with load baseline to see what changed.")), line(""), line(dim("Type ? for commands."))]);
}
motd(); refresh();
if (!touch) input.focus();
})();
