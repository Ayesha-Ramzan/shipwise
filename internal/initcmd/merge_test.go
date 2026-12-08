package initcmd

import (
	"encoding/json"
	"errors"
	"strings"
	"testing"
)

func TestMergeJSONServer(t *testing.T) {
	cases := []struct {
		name, old, want string
		err             string // substring; "kept" means errKept
	}{
		{name: "new file", old: "", want: "{\n  \"mcpServers\": {\n    \"shipwise\": {\n      \"command\": \"shipwise\",\n      \"args\": [\n        \"mcp\"\n      ]\n    }\n  }\n}\n"},
		{name: "other server kept byte-identical",
			old: "{\n  \"mcpServers\": {\n    \"db\": {\"command\": \"db-mcp\"}\n  },\n  \"zzz\": 1\n}\n",
			want: "{\n  \"mcpServers\": {\n    \"shipwise\": {\n      \"command\": \"shipwise\",\n      \"args\": [\n        \"mcp\"\n      ]\n    }," +
				"\n    \"db\": {\"command\": \"db-mcp\"}\n  },\n  \"zzz\": 1\n}\n"},
		{name: "empty servers", old: "{\n  \"mcpServers\": {}\n}\n",
			want: "{\n  \"mcpServers\": {\n    \"shipwise\": {\n      \"command\": \"shipwise\",\n      \"args\": [\n        \"mcp\"\n      ]\n    }\n  }\n}\n"},
		{name: "no servers key, other settings", old: "{\n    \"theme\": \"dark\"\n}",
			want: "{\n    \"mcpServers\": {\n        \"shipwise\": {\n            \"command\": \"shipwise\",\n            \"args\": [\n                \"mcp\"\n            ]\n        }\n    }," +
				"\n    \"theme\": \"dark\"\n}"},
		{name: "empty object", old: "{}",
			want: "{\n  \"mcpServers\": {\n    \"shipwise\": {\n      \"command\": \"shipwise\",\n      \"args\": [\n        \"mcp\"\n      ]\n    }\n  }\n}"},
		{name: "existing shipwise kept", old: `{"mcpServers": {"shipwise": {"command": "/opt/shipwise"}}}`, err: "kept"},
		{name: "invalid", old: `{"mcpServers": `, err: "not a plain JSON object"},
		{name: "comments", old: "// mine\n{}", err: "not a plain JSON object"},
		{name: "trailing comma", old: `{"a": 1,}`, err: "not a plain JSON object"},
		{name: "array", old: `[]`, err: "not a plain JSON object"},
		{name: "servers not object", old: `{"mcpServers": "x"}`, err: "not an object"},
		{name: "servers null", old: `{"mcpServers": null}`, err: "not an object"},
		{name: "duplicate servers key", old: `{"mcpServers": {}, "mcpServers": {"a": {}}}`, err: "more than once"},
	}
	for _, c := range cases {
		got, err := mergeJSONServer([]byte(c.old))
		switch {
		case c.err == "kept":
			if !errors.Is(err, errKept) || string(got) != c.old {
				t.Errorf("%s: err %v, got %q", c.name, err, got)
			}
		case c.err != "":
			if err == nil || !strings.Contains(err.Error(), c.err) {
				t.Errorf("%s: err %v, want %q", c.name, err, c.err)
			}
		case err != nil:
			t.Errorf("%s: %v", c.name, err)
		case string(got) != c.want:
			t.Errorf("%s:\n got %q\nwant %q", c.name, got, c.want)
		default:
			if !json.Valid(got) {
				t.Errorf("%s: invalid JSON", c.name)
			}
			// Merging again is a no-op: init is idempotent.
			if again, err := mergeJSONServer(got); !errors.Is(err, errKept) || string(again) != string(got) {
				t.Errorf("%s: second merge changed the file", c.name)
			}
		}
	}
}

func TestMergeTOMLServer(t *testing.T) {
	const entry = "[mcp_servers.shipwise]\ncommand = \"shipwise\"\nargs = [\"mcp\"]\n"
	cases := []struct {
		name, old, want, err string
	}{
		{name: "new file", old: "", want: entry},
		{name: "appended after other tables", old: "model = \"o4\"\n\n[mcp_servers.db]\ncommand = \"db\"\n",
			want: "model = \"o4\"\n\n[mcp_servers.db]\ncommand = \"db\"\n\n" + entry},
		{name: "no trailing newline", old: "model = \"o4\"", want: "model = \"o4\"\n\n" + entry},
		{name: "table kept", old: "[mcp_servers.shipwise]\ncommand = \"/opt/shipwise\"\n", err: "kept"},
		{name: "quoted table kept", old: "[ mcp_servers.\"shipwise\" ]\ncommand = \"x\"\n", err: "kept"},
		{name: "quoted servers segment kept", old: "[\"mcp_servers\".shipwise]\ncommand = \"x\"\n", err: "kept"},
		{name: "quoted servers table key kept", old: "['mcp_servers']\nshipwise = { command = \"x\" }\n", err: "kept"},
		{name: "quoted inline servers refused", old: "\"mcp_servers\" = {}\n", err: "inline"},
		{name: "key in servers table kept", old: "[mcp_servers]\nshipwise = { command = \"x\" }\n", err: "kept"},
		{name: "dotted key kept", old: "mcp_servers.shipwise.command = \"x\"\n", err: "kept"},
		{name: "shipwise key in another table is not ours", old: "[profiles]\nshipwise = 1\n", want: "[profiles]\nshipwise = 1\n\n" + entry},
		{name: "inline servers refused", old: "mcp_servers = { db = { command = \"db\" } }\n", err: "inline"},
		{name: "open multi-line string refused", old: "x = \"\"\"\nstill open\n", err: "unterminated"},
		{name: "open literal string refused", old: "x = '''\n", err: "unterminated"},
	}
	for _, c := range cases {
		got, err := mergeTOMLServer([]byte(c.old))
		switch {
		case c.err == "kept":
			if !errors.Is(err, errKept) || string(got) != c.old {
				t.Errorf("%s: err %v", c.name, err)
			}
		case c.err != "":
			if err == nil || !strings.Contains(err.Error(), c.err) {
				t.Errorf("%s: err %v, want %q", c.name, err, c.err)
			}
		case err != nil || string(got) != c.want:
			t.Errorf("%s: err %v\n got %q\nwant %q", c.name, err, got, c.want)
		default:
			if _, err := mergeTOMLServer(got); !errors.Is(err, errKept) {
				t.Errorf("%s: second merge not a no-op", c.name)
			}
		}
	}
}

func TestMergeBlock(t *testing.T) {
	const block = "rule one\n"
	wrapped := markerStart + "\n" + block + markerEnd + "\n"
	cases := []struct {
		name, old, header, want, err string
	}{
		{name: "new file with header", old: "", header: "---\nx: 1\n---\n\n", want: "---\nx: 1\n---\n\n" + wrapped},
		{name: "appended to user text", old: "# Mine\n\nkeep me\n", want: "# Mine\n\nkeep me\n\n" + wrapped},
		{name: "appended without trailing newline", old: "keep me", want: "keep me\n\n" + wrapped},
		{name: "old block replaced, rest kept", old: "top\n\n" + markerStart + "\nold rule\n" + markerEnd + "\n\nbottom\n",
			want: "top\n\n" + wrapped + "\nbottom\n"},
		{name: "header ignored for existing file", old: "mine\n", header: "---\n", want: "mine\n\n" + wrapped},
		{name: "end before start", old: markerEnd + "\n" + markerStart + "\n", err: "unbalanced"},
		{name: "start only", old: "a\n" + markerStart + "\nb\n", err: "unbalanced"},
		{name: "two blocks", old: wrapped + wrapped, err: "unbalanced"},
	}
	for _, c := range cases {
		got, err := mergeBlock([]byte(c.old), block, c.header)
		if c.err != "" {
			if err == nil || !strings.Contains(err.Error(), c.err) {
				t.Errorf("%s: err %v", c.name, err)
			}
			continue
		}
		if err != nil || string(got) != c.want {
			t.Errorf("%s: err %v\n got %q\nwant %q", c.name, err, got, c.want)
			continue
		}
		if again, _ := mergeBlock(got, block, c.header); string(again) != string(got) {
			t.Errorf("%s: second merge changed the file:\n%q", c.name, again)
		}
	}
}

func TestUnifiedDiff(t *testing.T) {
	if got := unifiedDiff("a.md", nil, []byte("x\ny\n")); got != "--- /dev/null\n+++ a.md (new file)\n@@ -0,0 +1,2 @@\n+x\n+y\n" {
		t.Errorf("new file:\n%s", got)
	}
	old := "1\n2\n3\n4\n5\n6\n7\n8\n9\n10\n"
	new := "1\n2\n3\n4\nfive\n6\n7\n8\n9\n10\n11\n"
	want := "--- a\n+++ a\n@@ -2,9 +2,10 @@\n 2\n 3\n 4\n-5\n+five\n 6\n 7\n 8\n 9\n 10\n+11\n"
	if got := unifiedDiff("a", []byte(old), []byte(new)); got != want {
		t.Errorf("modified:\n%s\nwant:\n%s", got, want)
	}
	far := "1\n2\n3\n4\n5\n6\n7\n8\n9\n10\n11\n12\n"
	farNew := "one\n2\n3\n4\n5\n6\n7\n8\n9\n10\n11\ntwelve\n"
	if got := unifiedDiff("a", []byte(far), []byte(farNew)); strings.Count(got, "@@ -") != 2 {
		t.Errorf("distant changes should be two hunks:\n%s", got)
	}
	if got := unifiedDiff("a", []byte(old), []byte(old)); strings.Contains(got, "@@") {
		t.Errorf("identical files produced a hunk:\n%s", got)
	}
}
