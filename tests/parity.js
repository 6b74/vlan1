// stdin: [{files:[[name,base64]], base:null|[[name,base64]], show:bool}]   stdout: one report per case
const E = require("../engine.js"), fs = require("fs"), path = require("path"), crypto = require("crypto");
const doc = JSON.parse(fs.readFileSync(path.join(__dirname, "../rules/ios_xe.json"), "utf8"));
const out = JSON.parse(fs.readFileSync(0, "utf8")).map(({ files, base, show }) => {
  const errors = [];
  const load = list => list.flatMap(([n, b]) => {
    const raw = new Uint8Array(Buffer.from(b, "base64"));
    try { return [E.parse(n, raw, crypto.createHash("sha256").update(raw).digest("hex"))]; }
    catch (e) { if (!(e instanceof E.InputError)) throw e; errors.push({ file: n, error: e.message }); return []; }
  });
  const cfgs = load(files), b = base && load(base);
  const rep = E.buildReport(cfgs, doc, b, errors, "ios_xe.json", show);
  return { rep, fixes: E.renderFixes(rep, doc) };
});
process.stdout.write(JSON.stringify(out));
