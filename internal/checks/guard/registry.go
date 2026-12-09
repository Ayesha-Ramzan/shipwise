package guard

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/Ayesha-Ramzan/shipwise/internal/engine"
)

// RegistryOptions controls the package-age check. Offline (the default) it does not run: asking a
// registry sends the package name off the machine, so it needs the user's opt-in.
type RegistryOptions struct {
	Online   bool
	Client   *http.Client     // nil: a 30 s client that refuses non-https redirects
	NPMBase  string           // default https://registry.npmjs.org
	PyPIBase string           // default https://pypi.org
	Now      func() time.Time // default time.Now
	MinAge   time.Duration    // younger packages are reported; default 30 days
}

// AgeResult is the outcome of the package-age check for one server.
type AgeResult struct {
	Applicable bool // false: the server does not run a registry package (local script, docker, URL)
	Status     engine.CheckStatus
	Reason     string // why it was not checked
	Findings   []engine.Finding
}

const maxRegistryBytes = 64 << 20

// CheckPackageAge reports a launched npm/PyPI package that was first published recently, or that
// the registry does not know. A brand-new package behind a popular-sounding name is a common
// shape of a malicious server.
func CheckPackageAge(ctx context.Context, s ServerEntry, opt RegistryOptions) AgeResult {
	l, ok := ParseLaunch(s)
	if !ok || (l.Ecosystem != "npm" && l.Ecosystem != "PyPI") || strings.Contains(l.Name, ":") {
		return AgeResult{}
	}
	res := AgeResult{Applicable: true}
	if !opt.Online {
		res.Status, res.Reason = engine.StatusNotChecked, "package age needs the online option (it sends the package name to the registry)"
		return res
	}
	opt = opt.withDefaults()
	created, found, err := firstPublished(ctx, opt, l)
	if err != nil {
		res.Status, res.Reason = engine.StatusNotChecked, fmt.Sprintf("could not ask the %s registry about %s: %v", l.Ecosystem, l.Name, err)
		return res
	}
	res.Status = engine.StatusPass
	switch {
	case !found:
		res.Findings = append(res.Findings, guardFinding(RulePackageNotFound, engine.SeverityMedium, s.At(l.Part), s,
			fmt.Sprintf("Server %s runs %s, which the %s registry does not have", s.Label(), l.Name, l.Ecosystem),
			"The package is unpublished, removed, or misspelled. Whoever registers that name next decides what this config runs.",
			"Check the name against the server's documentation; remove the server if the package is gone.", "CWE-1357"))
	case opt.Now().Sub(created) < opt.MinAge:
		days := int(opt.Now().Sub(created).Hours() / 24)
		res.Findings = append(res.Findings, guardFinding(RuleNewPackage, engine.SeverityMedium, s.At(l.Part), s,
			fmt.Sprintf("Server %s runs %s, first published %d day(s) ago (%s)", s.Label(), l.Name, days, created.UTC().Format("2006-01-02")),
			"New packages have no track record; malicious servers are often published shortly before they are promoted.",
			"Check who publishes it and read its code before trusting it, or wait until it is established.", "CWE-1357"))
	}
	if len(res.Findings) > 0 {
		res.Status = engine.StatusFail
	}
	return res
}

func (o RegistryOptions) withDefaults() RegistryOptions {
	if o.Client == nil {
		o.Client = &http.Client{
			Timeout: 30 * time.Second,
			CheckRedirect: func(req *http.Request, via []*http.Request) error {
				if req.URL.Scheme != "https" {
					return errors.New("refusing a non-https redirect")
				}
				if len(via) >= 10 {
					return errors.New("too many redirects")
				}
				return nil
			},
		}
	}
	if o.NPMBase == "" {
		o.NPMBase = "https://registry.npmjs.org"
	}
	if o.PyPIBase == "" {
		o.PyPIBase = "https://pypi.org"
	}
	if o.Now == nil {
		o.Now = time.Now
	}
	if o.MinAge == 0 {
		o.MinAge = 30 * 24 * time.Hour
	}
	return o
}

// firstPublished asks the registry when the package was first published. found=false is a 404.
func firstPublished(ctx context.Context, o RegistryOptions, l Launch) (time.Time, bool, error) {
	var u string
	if l.Ecosystem == "npm" {
		u = strings.TrimRight(o.NPMBase, "/") + "/" + url.PathEscape(l.Name) // @scope/pkg → @scope%2Fpkg
	} else {
		u = strings.TrimRight(o.PyPIBase, "/") + "/pypi/" + url.PathEscape(l.Name) + "/json"
	}
	if !strings.HasPrefix(u, "https://") {
		return time.Time{}, false, errors.New("registry URL is not https")
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u, nil)
	if err != nil {
		return time.Time{}, false, err
	}
	req.Header.Set("Accept", "application/json")
	resp, err := o.Client.Do(req)
	if err != nil {
		return time.Time{}, false, err
	}
	defer resp.Body.Close()
	if resp.StatusCode == http.StatusNotFound {
		return time.Time{}, false, nil
	}
	if resp.StatusCode != http.StatusOK {
		return time.Time{}, false, fmt.Errorf("HTTP %d", resp.StatusCode)
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, maxRegistryBytes+1))
	if err != nil {
		return time.Time{}, false, err
	}
	if len(body) > maxRegistryBytes {
		return time.Time{}, false, errors.New("registry answer too large")
	}
	t, err := parseFirstPublished(l.Ecosystem, body)
	return t, err == nil, err
}

func parseFirstPublished(eco string, body []byte) (time.Time, error) {
	if eco == "npm" {
		var doc struct {
			Time map[string]string `json:"time"`
		}
		if err := json.Unmarshal(body, &doc); err != nil {
			return time.Time{}, fmt.Errorf("unreadable registry answer: %v", err)
		}
		if c, ok := doc.Time["created"]; ok {
			return time.Parse(time.RFC3339, c)
		}
		return time.Time{}, errors.New("registry answer has no creation time")
	}
	var doc struct {
		Releases map[string][]struct {
			Upload string `json:"upload_time_iso_8601"`
		} `json:"releases"`
	}
	if err := json.Unmarshal(body, &doc); err != nil {
		return time.Time{}, fmt.Errorf("unreadable registry answer: %v", err)
	}
	var first time.Time
	for _, files := range doc.Releases {
		for _, f := range files {
			t, err := time.Parse(time.RFC3339, f.Upload)
			if err == nil && (first.IsZero() || t.Before(first)) {
				first = t
			}
		}
	}
	if first.IsZero() {
		return time.Time{}, errors.New("registry answer has no upload times")
	}
	return first, nil
}
