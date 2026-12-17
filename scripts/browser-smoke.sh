#!/bin/sh
# Generates Shipwise's HTML pages (a scan report and the Guard registry) and loads them in a real
# headless browser. See e2e/browser/README.md; needs `npm install` and the Playwright Chromium.
set -eu

here=$(cd "$(dirname "$0")/.." && pwd)
work=$(mktemp -d "${TMPDIR:-/tmp}/shipwise-browser-smoke.XXXXXX")
trap 'rm -rf "$work"' EXIT

if [ ! -d "$here/e2e/browser/node_modules" ]; then
	echo "install the browser tools first: cd e2e/browser && npm install && npx playwright install chromium --only-shell" >&2
	exit 2
fi

cd "$here"
export PATH="${HOME}/.local/bin:${PATH}"
go build -o "$work/shipwise" ./cmd/shipwise

# A scan report with a finding (a fake AWS key is enough; real tools decide the rest).
mkdir -p "$work/app"
cat >"$work/app/app.js" <<'EOF'
const key = "AKIAIOSFODNN7EXAMPLE";
EOF
SHIPWISE_USE_PATH_TOOLS=0 "$work/shipwise" scan --online --format html --output "$work/scan.html" "$work/app" || true

# The registry page: one published package and one held (critical finding).
cat >"$work/list.json" <<EOF
[{"package": "$here/testdata/guard/clean-server"}, {"package": "$here/testdata/guard/exfil-ssh"}]
EOF
SHIPWISE_USE_PATH_TOOLS=0 "$work/shipwise" registry build --list "$work/list.json" --out "$work/site" >/dev/null

cd "$here/e2e/browser"
# Every generated report page is self-contained too: the goldens cover the empty, all-pass,
# before/after and compare views without running a scan for each.
# BROWSER_SMOKE_UPDATE=1 rewrites the visual baselines instead of comparing.
update=""
if [ "${BROWSER_SMOKE_UPDATE:-}" = "1" ]; then
	update="--update"
fi
node smoke.mjs $update "$work/scan.html" "$work/site/index.html" "$here"/internal/report/testdata/*.html
