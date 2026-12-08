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
	Assets  map[string]Asset // key: GOOS + "/" + GOARCH
}

// Pins is the single table of every external binary Shipwise may run.
// Checksums copied 2026-12-09 from the upstream release checksum files:
//   - gitleaks_8.30.1_checksums.txt  (github.com/gitleaks/gitleaks/releases/tag/v8.30.1)
//   - osv-scanner_SHA256SUMS         (github.com/google/osv-scanner/releases/tag/v2.7.1)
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
}
