// Writes the licenses of everything compiled into Gate's binaries: the Rust
// crates, and the npm packages and fonts in the window's front end. Their
// licenses ask for these texts to go with the binaries.
//
//   node packaging/third-party-licenses.mjs OUTFILE     # after `npm ci` and a cargo fetch or build
//
// Crates used only to build or test are listed too: harmless, and simpler
// than telling them apart.
import { execFileSync } from "node:child_process";
import { existsSync, readdirSync, readFileSync, statSync, writeFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";

const out = process.argv[2];
if (!out) throw new Error("usage: third-party-licenses.mjs OUTFILE");
const root = join(dirname(fileURLToPath(import.meta.url)), "..");
const TEXT = /^(licen[cs]e|copying|notice|unlicense|copyright)/i;

function texts(dir) {
  return readdirSync(dir).filter((f) => TEXT.test(f) && statSync(join(dir, f)).isFile()).sort()
    .map((f) => readFileSync(join(dir, f), "utf8").replace(/\r\n/g, "\n").trim());
}

const found = [];
const meta = JSON.parse(execFileSync("cargo",
  ["metadata", "--format-version", "1", "--locked", "--offline", "--filter-platform", "x86_64-unknown-linux-gnu"],
  { cwd: root, maxBuffer: 1 << 28, encoding: "utf8" }));
for (const p of meta.packages.filter((p) => p.source)) {
  found.push({ name: `${p.name} ${p.version}`, license: p.license, url: p.repository ?? `https://crates.io/crates/${p.name}`, by: p.authors, texts: texts(dirname(p.manifest_path)) });
}

// The front end: package.json's dependencies and theirs.
const queue = Object.keys(JSON.parse(readFileSync(join(root, "package.json"), "utf8")).dependencies);
for (const name of queue) {
  const dir = join(root, "node_modules", name);
  if (!existsSync(dir)) throw new Error(`${name} isn't installed: run npm ci`);
  const p = JSON.parse(readFileSync(join(dir, "package.json"), "utf8"));
  const url = typeof p.repository === "string" ? p.repository : p.repository?.url;
  found.push({ name: `${p.name} ${p.version}`, license: p.license, url: url ?? p.homepage, by: [], texts: texts(dir) });
  for (const d of Object.keys(p.dependencies ?? {})) if (!queue.includes(d)) queue.push(d);
}

// Each text once, after the list of who uses it.
found.sort((a, b) => (a.name < b.name ? -1 : 1));
const byText = new Map();
for (const f of found) for (const t of f.texts) byText.set(t, [...(byText.get(t) ?? []), f.name]);
const line = "=".repeat(78);
const s = [
  "Gate is GPL-3.0-or-later (see LICENSE). Its binaries contain the third-party",
  "software below, and Rust's standard library (MIT or Apache-2.0,",
  "https://github.com/rust-lang/rust). Source code: at each address.",
  "",
  ...found.map((f) => `${f.name}: ${f.license ?? "see its text"}, ${f.url}`
    + (f.texts.length ? "" : `\n    (ships no license text; by ${f.by.join(", ") || "its contributors"}; the standard text is below)`)),
];
for (const [t, names] of byText) s.push("", line, names.join(", "), line, "", t);
writeFileSync(out, s.join("\n") + "\n");
console.log(`${out}: ${found.length} packages, ${byText.size} license texts`);
