# Browser smoke test

Loads Shipwise's generated HTML (scan report, before/after report, Guard registry) in a real
headless Chromium with Playwright. It fails on a console error, any request leaving the page, a
broken link or anchor, duplicate ids, a `<script>` element, a missing title, or too little text.
No external request is allowed: the pages must be self-contained and work offline.

```sh
cd e2e/browser
npm install
npx playwright install chromium --only-shell
node smoke.mjs page.html [page.html...]
```

Screenshots go to `out/` (gitignored). `scripts/browser-smoke.sh` generates the pages and runs it.
