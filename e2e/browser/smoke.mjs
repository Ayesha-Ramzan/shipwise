// Browser smoke test for Shipwise's generated HTML (the scan report and the Guard registry).
// It loads each page in headless Chromium and fails on anything a user would notice: a console
// error, a request leaving the page, a broken link or anchor, a missing title, or too little text.
// No external request is allowed: the pages must be self-contained and work offline.
//
// Usage: node smoke.mjs page.html [page.html...]
// Requires: npm install && npx playwright install chromium --only-shell

import { chromium } from "playwright";
import { pathToFileURL } from "node:url";
import fs from "node:fs";
import path from "node:path";
import pixelmatch from "pixelmatch";
import { PNG } from "pngjs";

// --update rewrites the visual baselines instead of comparing against them.
const update = process.argv.includes("--update");
const files = process.argv.slice(2).filter((a) => !a.startsWith("--"));
if (files.length === 0) {
  console.error("usage: node smoke.mjs [--update] page.html...");
  process.exit(2);
}
const outDir = path.join(import.meta.dirname, "out");
const baseDir = path.join(import.meta.dirname, "baselines");
fs.mkdirSync(outDir, { recursive: true });
fs.mkdirSync(baseDir, { recursive: true });

const browser = await chromium.launch();

// comparePngs returns the number of differing pixels when a baseline changed beyond the
// tolerance (0.5% of the page, at least 100 pixels, for small font-rendering differences), and
// writes out/diff-<name> for a look. It returns 0 when the images match well enough.
function comparePngs(before, after, name) {
  const a = PNG.sync.read(before);
  const b = PNG.sync.read(after);
  if (a.width !== b.width || a.height !== b.height) {
    return Infinity;
  }
  const diff = new PNG({ width: a.width, height: a.height });
  const n = pixelmatch(a.data, b.data, diff.data, a.width, a.height, { threshold: 0.1 });
  if (n <= Math.max(100, a.width * a.height * 0.005)) {
    return 0;
  }
  fs.writeFileSync(path.join(outDir, "diff-" + name), PNG.sync.write(diff));
  return n;
}
let failed = 0;
for (const file of files) {
  const abs = path.resolve(file);
  if (!fs.existsSync(abs)) {
    console.error(`FAIL ${file}: does not exist`);
    failed++;
    continue;
  }
  const page = await browser.newPage();
  const problems = [];
  page.on("console", (m) => {
    if (m.type() === "error") problems.push(`console error: ${m.text()}`);
  });
  page.on("pageerror", (e) => problems.push(`page error: ${e.message}`));
  page.on("request", (r) => {
    const u = r.url();
    if (!u.startsWith("file:") && !u.startsWith("data:")) problems.push(`external request: ${u}`);
  });
  await page.goto(pathToFileURL(abs).href, { waitUntil: "load" });

  const title = await page.title();
  if (!title.trim()) problems.push("empty title");
  const text = (await page.locator("body").innerText()).trim();
  if (text.length < 80) problems.push(`too little text (${text.length} chars)`);

  const scripts = await page.$$eval("script", (s) => s.length);
  if (scripts > 0) problems.push(`${scripts} script element(s): these pages must work without JS`);

  const ids = await page.evaluate(() => [...document.querySelectorAll("[id]")].map((e) => e.id));
  const dupes = ids.filter((id, i) => ids.indexOf(id) !== i);
  if (dupes.length) problems.push(`duplicate id(s): ${[...new Set(dupes)].join(", ")}`);

  const links = await page.$$eval("a[href]", (as) => as.map((a) => a.getAttribute("href")));
  for (const href of links) {
    if (href.startsWith("#")) {
      const id = decodeURIComponent(href.slice(1));
      if (id && !(await page.evaluate((x) => !!document.getElementById(x), id))) problems.push(`broken anchor ${href}`);
    } else if (/^[a-z]+:/i.test(href) && !href.startsWith("file:")) {
      problems.push(`external link ${href}`);
    } else {
      const target = path.resolve(path.dirname(abs), href.split("#")[0].replace(/^file:\/\//, ""));
      if (!fs.existsSync(target)) problems.push(`broken link ${href}`);
    }
  }

  const name = path.basename(abs).replace(/\.html?$/, "") + ".png";
  const shot = path.join(outDir, name);
  const baseline = path.join(baseDir, name);
  const image = await page.screenshot({ fullPage: true });
  fs.writeFileSync(shot, image);
  await page.close();
  if (update) {
    fs.writeFileSync(baseline, image);
  } else if (!fs.existsSync(baseline)) {
    fs.writeFileSync(baseline, image);
    console.log(`     new visual baseline: ${path.relative(process.cwd(), baseline)}`);
  } else {
    const changed = comparePngs(fs.readFileSync(baseline), image, name);
    if (changed) problems.push(`visual change (${changed} pixels differ); run with --update if intended`);
  }
  if (problems.length) {
    failed++;
    console.error(`FAIL ${file}`);
    for (const p of problems) console.error("  - " + p);
  } else {
    console.log(`ok   ${file} (${title}) -> ${shot}`);
  }
}
await browser.close();
process.exit(failed ? 1 : 0);
