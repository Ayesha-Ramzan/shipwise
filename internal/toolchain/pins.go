package toolchain

// Kind says how a downloaded asset holds the tool binary.
type Kind string

const (
	KindRaw   Kind = "raw"    // the asset is the binary itself
	KindTarGz Kind = "tar.gz" // the binary is one regular file inside a gzip'd tar
)

// Asset is one downloadable release file for one OS/arch.
type Asset struct {
	URL    string
	SHA256 string // lowercase hex of the asset as downloaded (archive, not extracted binary)
	Kind   Kind
}

// Pin fixes a tool to one version and one checksum per platform. Changing a version means
// changing every checksum here, copied from the upstream release's checksum file.
type Pin struct {
	Tool    string
	Version string
	Binary  string           // file name of the executable (inside the archive and in the cache)
	Assets  map[string]Asset // key: GOOS + "/" + GOARCH; empty = no verifiable build exists
	// InstallHint is shown when the tool has no verifiable build, so the user knows how to get it
	// and that it only runs with SHIPWISE_USE_PATH_TOOLS=1.
	InstallHint string
}

// Pins is the single table of every external binary Shipwise may run.
// Checksums copied 2026-12-09 from the upstream release checksum files:
//   - gitleaks_8.30.1_checksums.txt  (github.com/gitleaks/gitleaks/releases/tag/v8.30.1)
//   - osv-scanner_SHA256SUMS         (github.com/google/osv-scanner/releases/tag/v2.7.1)
//   - ruff-*.tar.gz.sha256           (github.com/astral-sh/ruff/releases/tag/0.17.6)
//   - biome: the GitHub release publishes no checksums, so the pinned assets are the official npm
//     platform packages (@biomejs/cli-*@2.6.10, published with provenance). Each tarball was checked
//     against the registry's sha512 `dist.integrity` and its sha256 recorded here.
var Pins = map[string]Pin{
	"gitleaks": {
		Tool:    "gitleaks",
		Version: "8.30.1",
		Binary:  "gitleaks",
		Assets: map[string]Asset{
			"linux/amd64": {
				URL:    "https://github.com/gitleaks/gitleaks/releases/download/v8.30.1/gitleaks_8.30.1_linux_x64.tar.gz",
				SHA256: "551f6fc83ea457d62a0d98237cbad105af8d557003051f41f3e7ca7b3f2470eb",
				Kind:   KindTarGz,
			},
			"linux/arm64": {
				URL:    "https://github.com/gitleaks/gitleaks/releases/download/v8.30.1/gitleaks_8.30.1_linux_arm64.tar.gz",
				SHA256: "e4a487ee7ccd7d3a7f7ec08657610aa3606637dab924210b3aee62570fb4b080",
				Kind:   KindTarGz,
			},
			"darwin/amd64": {
				URL:    "https://github.com/gitleaks/gitleaks/releases/download/v8.30.1/gitleaks_8.30.1_darwin_x64.tar.gz",
				SHA256: "dfe101a4db2255fc85120ac7f3d25e4342c3c20cf749f2c20a18081af1952709",
				Kind:   KindTarGz,
			},
			"darwin/arm64": {
				URL:    "https://github.com/gitleaks/gitleaks/releases/download/v8.30.1/gitleaks_8.30.1_darwin_arm64.tar.gz",
				SHA256: "b40ab0ae55c505963e365f271a8d3846efbc170aa17f2607f13df610a9aeb6a5",
				Kind:   KindTarGz,
			},
		},
	},
	"osv-scanner": {
		Tool:    "osv-scanner",
		Version: "2.7.1",
		Binary:  "osv-scanner",
		Assets: map[string]Asset{
			"linux/amd64": {
				URL:    "https://github.com/google/osv-scanner/releases/download/v2.7.1/osv-scanner_linux_amd64",
				SHA256: "fb7dab19a8bd9bbe5c3189f09d4b7ee1820c9553a23bac202648a56efd2f6ee8",
				Kind:   KindRaw,
			},
			"linux/arm64": {
				URL:    "https://github.com/google/osv-scanner/releases/download/v2.7.1/osv-scanner_linux_arm64",
				SHA256: "983d22fbad9724514e3fcc6acc83b5fa64c5ffa6b0d9f510028f22c1b223ff81",
				Kind:   KindRaw,
			},
			"darwin/amd64": {
				URL:    "https://github.com/google/osv-scanner/releases/download/v2.7.1/osv-scanner_darwin_amd64",
				SHA256: "b8420d5485ba792626315f1bf9a5a2046e971d38eea75bf9090c38852dbc3b1b",
				Kind:   KindRaw,
			},
			"darwin/arm64": {
				URL:    "https://github.com/google/osv-scanner/releases/download/v2.7.1/osv-scanner_darwin_arm64",
				SHA256: "b22c02877a811c8f78956e8643efa554932b7378f590d13f8e97d4e9448a29f3",
				Kind:   KindRaw,
			},
		},
	},
	// Linux uses the static musl builds so the binary runs on any distribution (glibc or Alpine).
	"ruff": {
		Tool:    "ruff",
		Version: "0.17.6",
		Binary:  "ruff",
		Assets: map[string]Asset{
			"linux/amd64": {
				URL:    "https://github.com/astral-sh/ruff/releases/download/0.17.6/ruff-x86_64-unknown-linux-musl.tar.gz",
				SHA256: "3c8d5a4264558df8b1587ce32409b658069b6a1ef5bfe4d279431eb1db62a183",
				Kind:   KindTarGz,
			},
			"linux/arm64": {
				URL:    "https://github.com/astral-sh/ruff/releases/download/0.17.6/ruff-aarch64-unknown-linux-musl.tar.gz",
				SHA256: "dc96feed20df78c9498106cd2483e710a4db8b00b13a75954b2a37bc9f61e65c",
				Kind:   KindTarGz,
			},
			"darwin/amd64": {
				URL:    "https://github.com/astral-sh/ruff/releases/download/0.17.6/ruff-x86_64-apple-darwin.tar.gz",
				SHA256: "5e554db9c2663e1b84911446cab0a9fd4aa6d9a14dc751a4869d2f92209dcb70",
				Kind:   KindTarGz,
			},
			"darwin/arm64": {
				URL:    "https://github.com/astral-sh/ruff/releases/download/0.17.6/ruff-aarch64-apple-darwin.tar.gz",
				SHA256: "72a886253072cd1bb6a5978a33a5a7add848ee315a8b0f1589f164a11c26328d",
				Kind:   KindTarGz,
			},
		},
	},
	"biome": {
		Tool:    "biome",
		Version: "2.6.10",
		Binary:  "biome",
		Assets: map[string]Asset{
			"linux/amd64": {
				URL:    "https://registry.npmjs.org/@biomejs/cli-linux-x64-musl/-/cli-linux-x64-musl-2.6.10.tgz",
				SHA256: "f8f649f5c7efcf0c398e2b7b86b8eceb49e5ac3eb3f32a0a7cb60441b7234ee9",
				Kind:   KindTarGz,
			},
			"linux/arm64": {
				URL:    "https://registry.npmjs.org/@biomejs/cli-linux-arm64-musl/-/cli-linux-arm64-musl-2.6.10.tgz",
				SHA256: "21b5f8140ed04043e53c848fa40a6d3e27a12be7760e204527da5481f4a288cd",
				Kind:   KindTarGz,
			},
			"darwin/amd64": {
				URL:    "https://registry.npmjs.org/@biomejs/cli-darwin-x64/-/cli-darwin-x64-2.6.10.tgz",
				SHA256: "1c03269714b834d26efdcae969bc419aa053bfc7dafcbf05eede80bca0b276e1",
				Kind:   KindTarGz,
			},
			"darwin/arm64": {
				URL:    "https://registry.npmjs.org/@biomejs/cli-darwin-arm64/-/cli-darwin-arm64-2.6.10.tgz",
				SHA256: "898fbbcf874a574781619a997823daeea0939a19736a9824f9c44ce80ce8571d",
				Kind:   KindTarGz,
			},
		},
	},
	// Semgrep ships as a Python package (no standalone release binary), so there is nothing to
	// pin and verify. It runs only from PATH with the user's explicit opt-in.
	"semgrep": {
		Tool:        "semgrep",
		Binary:      "semgrep",
		InstallHint: "semgrep has no verifiable standalone binary, so Shipwise does not download it; install it yourself (e.g. `pipx install semgrep`) and set SHIPWISE_USE_PATH_TOOLS=1 to let Shipwise run it",
	},
}
