package baseline

// Agent is a coding-agent CLI Shipwise can run non-interactively to write baseline tests.
type Agent struct {
	Name   string   // claude, codex, cursor, gemini
	Binary string   // executable looked up on PATH
	Args   []string // flags before the prompt; the prompt is appended as the last argument
}

// Argv returns the full argv for one non-interactive run with prompt.
func (a Agent) Argv(prompt string) []string {
	argv := make([]string, 0, len(a.Args)+2)
	argv = append(argv, a.Binary)
	argv = append(argv, a.Args...)
	return append(argv, prompt)
}

// supportedAgents lists the agent CLIs with a known non-interactive prompt mode, in auto-detect
// order. cursor uses cursor-agent (the non-interactive CLI), not the IDE launcher.
var supportedAgents = []Agent{
	{Name: "claude", Binary: "claude", Args: []string{"-p", "--permission-mode", "acceptEdits"}},
	{Name: "codex", Binary: "codex", Args: []string{"exec", "--full-auto"}},
	{Name: "cursor", Binary: "cursor-agent", Args: []string{"-p", "--force"}},
	{Name: "gemini", Binary: "gemini", Args: []string{"-p", "--approval-mode", "auto_edit"}},
}

// AgentNames returns the supported agent names in auto-detect order.
func AgentNames() []string {
	names := make([]string, len(supportedAgents))
	for i, a := range supportedAgents {
		names[i] = a.Name
	}
	return names
}

// LookupAgent returns the agent with the given name.
func LookupAgent(name string) (Agent, bool) {
	for _, a := range supportedAgents {
		if a.Name == name {
			return a, true
		}
	}
	return Agent{}, false
}

// DetectAgent returns the first supported agent whose binary lookPath finds.
func DetectAgent(lookPath func(string) (string, error)) (Agent, bool) {
	if lookPath == nil {
		return Agent{}, false
	}
	for _, a := range supportedAgents {
		if _, err := lookPath(a.Binary); err == nil {
			return a, true
		}
	}
	return Agent{}, false
}
