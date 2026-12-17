package baseline

import (
	"fmt"
	"strings"
)

// maxPromptItems caps the route/page list in the agent prompt so a large project does not flood
// the agent's context; the counts always stay complete.
const maxPromptItems = 100

// Prompt builds the instruction for the user's coding agent to write baseline smoke tests in a
// temporary copy of a project that has no tests.
func Prompt(d Discovery) string {
	var b strings.Builder
	b.WriteString("You are writing baseline smoke tests in a temporary copy of a project that has no tests yet.\n\n")
	b.WriteString("Rules:\n")
	b.WriteString("- Write test files only. Do not modify application source code, configs, lockfiles or dependencies. " +
		"The only non-test file you may change is an existing package.json, and only its scripts.test value (add a test script if the project has none).\n")
	b.WriteString("- Do not install packages, do not use the network, and do not add secrets. " +
		"Use only test runners already available in the project or the language standard library.\n")
	b.WriteString("- Write fast, deterministic, offline smoke tests: every backend route and frontend page below needs at least one test " +
		"that loads, imports or calls it enough to catch a missing or broken route or page. " +
		"Mock external services and databases; do not skip tests or weaken assertions.\n")
	b.WriteString("- Where a route already documents an input validation rule, add an in-process test for one ordinary invalid input, " +
		"such as an omitted required field. Assert the documented response using the project's handler or test client with local fixtures. " +
		"Summarize routes whose validation contract was unclear.\n")
	b.WriteString("- Do not delete existing files. Do not create runner config files unless they are test files.\n")
	b.WriteString("- Shipwise will run the project's own test suite in this same copy and keep the generated files only if every test runs and passes.\n\n")

	b.WriteString("Discovered backend routes:\n")
	if len(d.Routes) == 0 {
		b.WriteString("- none found\n")
	} else {
		fmt.Fprintf(&b, "(%d total)\n", len(d.Routes))
		for i, r := range d.Routes {
			if i >= maxPromptItems {
				fmt.Fprintf(&b, "- ... and %d more not listed\n", len(d.Routes)-maxPromptItems)
				break
			}
			fmt.Fprintf(&b, "- %s %s", r.Method, r.Path)
			if r.File != "" {
				fmt.Fprintf(&b, " (%s", r.File)
				if r.Line > 0 {
					fmt.Fprintf(&b, ":%d", r.Line)
				}
				b.WriteString(")")
			}
			b.WriteByte('\n')
		}
	}

	b.WriteString("\nDiscovered frontend pages:\n")
	if len(d.Pages) == 0 {
		b.WriteString("- none found\n")
	} else {
		fmt.Fprintf(&b, "(%d total)\n", len(d.Pages))
		for i, p := range d.Pages {
			if i >= maxPromptItems {
				fmt.Fprintf(&b, "- ... and %d more not listed\n", len(d.Pages)-maxPromptItems)
				break
			}
			fmt.Fprintf(&b, "- %s (%s)\n", p.Path, p.File)
		}
	}
	b.WriteString("\nRoute/page placeholders such as :, :+ and :* stand for URL segments: use sample values in tests " +
		"(for example id = 1). Prefer test files that the project's own test runner discovers without extra config. " +
		"Finish with a short summary of the test files you created.\n")
	return b.String()
}
