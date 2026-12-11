# Browser smoke test

Loads Shipwise's generated HTML (scan report, before/after report, Guard registry) in a real
headless Chromium with Playwright. It fails on a console error, any request leaving the page, a
broken link or anchor, duplicate ids, a `<script>` element, a missing title, too little text, or a
visual change against the committed baseline (`baselines/*.png`).

```sh
cd e2e/browser
npm install
npx playwright install chromium --only-shell
node smoke.mjs page.html [page.html...]   # add --update to rewrite the baselines
```

Screenshots go to `out/` (gitignored). The baselines depend on the fonts and Chromium build of
your machine: on a new environment run once with `--update` and review the images.
`scripts/browser-smoke.sh` (`make browser-smoke`, `BROWSER_SMOKE_UPDATE=1` to update) generates
the pages and runs it.
