package crosslayer

import (
	"fmt"
	"path/filepath"
	"slices"
	"strings"

	"github.com/Ayesha-Ramzan/shipwise/internal/checks/lex"
	"github.com/Ayesha-Ramzan/shipwise/internal/checks/srcwalk"
	"github.com/Ayesha-Ramzan/shipwise/internal/engine"
)

// handlerInfo is what the cross-layer check knows about one backend handler.
type handlerInfo struct {
	line      int
	validated bool
}

// serverValidationIndex maps a backend route (and its file) to whether the handler validates
// the request body. The route key is "METHOD /path" exactly as apiSurface produces it; the file
// key is the fallback for routes whose mount prefix or handler shape the key cannot reproduce.
func serverValidationIndex(js []srcwalk.File) (map[string]handlerInfo, map[string]handlerInfo) {
	byKey := map[string]handlerInfo{}
	byFile := map[string]handlerInfo{}
	for _, f := range js {
		toks := lex.JS(string(f.Data))
		routes := nextRoutes(f.Rel, toks)
		if len(routes) > 0 {
			regions := nextMethodRegions(toks)
			for _, r := range routes {
				region := regions[r.method]
				if len(region) == 0 {
					region = toks
				}
				info := handlerInfo{line: firstLine(region), validated: hasServerValidation(region)}
				byKey[r.method+" "+r.path] = info
			}
			byFile[f.Rel] = handlerInfo{line: 1, validated: hasServerValidation(toks)}
			continue
		}
		regions := expressRouteRegions(toks)
		if len(regions) > 0 {
			for _, reg := range regions {
				key := reg.method + " " + normalizePath(reg.path)
				byKey[key] = handlerInfo{line: reg.line, validated: hasServerValidation(reg.toks)}
			}
			byFile[f.Rel] = handlerInfo{line: 1, validated: hasServerValidation(toks)}
		}
	}
	return byKey, byFile
}

// nextMethodRegions splits a Next.js route file into the token region of each exported HTTP
// method handler. A method whose region cannot be read is absent, and the caller falls back to
// the whole file (a false negative is safer than a false alarm).
func nextMethodRegions(toks []lex.Tok) map[string][]lex.Tok {
	type start struct {
		index  int
		method string
	}
	var starts []start
	for i := 0; i < len(toks); i++ {
		if !toks[i].IsIdent("export") {
			continue
		}
		j := i + 1
		if j < len(toks) && toks[j].IsIdent("async") {
			j++
		}
		if j >= len(toks) {
			break
		}
		switch {
		case toks[j].IsIdent("function") || toks[j].IsIdent("const") || toks[j].IsIdent("let") || toks[j].IsIdent("var"):
			j++
			if j < len(toks) && toks[j].IsPunct("*") {
				j++
			}
			if j < len(toks) && toks[j].Kind == lex.Ident && nextMethods[strings.ToUpper(toks[j].Text)] {
				starts = append(starts, start{index: i, method: strings.ToUpper(toks[j].Text)})
			}
		}
	}
	out := map[string][]lex.Tok{}
	for k, s := range starts {
		end := len(toks)
		if k+1 < len(starts) {
			end = starts[k+1].index
		}
		out[s.method] = toks[s.index:end]
	}
	return out
}

type expressRegion struct {
	method string
	path   string
	line   int
	toks   []lex.Tok
}

// expressRouteRegions finds `app.post("/x", handler)` and `router.delete("/x/:id", ...)` calls and
// keeps the tokens of each registration (so a limiter or validator on one route is visible).
func expressRouteRegions(toks []lex.Tok) []expressRegion {
	var out []expressRegion
	for i := 0; i+4 < len(toks); i++ {
		if toks[i].Kind != lex.Ident || !isRouterReceiver(toks[i].Text) ||
			!toks[i+1].IsPunct(".") || toks[i+2].Kind != lex.Ident || !toks[i+3].IsPunct("(") {
			continue
		}
		method := strings.ToUpper(toks[i+2].Text)
		if !httpMethods[strings.ToLower(method)] {
			continue
		}
		arg, ok := strAt(toks, i+4)
		if !ok {
			continue
		}
		end := matchParen(toks, i+3)
		out = append(out, expressRegion{method: method, path: arg, line: toks[i].Line, toks: toks[i : end+1]})
		i = end
	}
	return out
}

func isRouterReceiver(name string) bool {
	switch strings.ToLower(name) {
	case "app", "router", "server", "api":
		return true
	}
	return false
}

func firstLine(toks []lex.Tok) int {
	for _, t := range toks {
		if t.Line > 0 {
			return t.Line
		}
	}
	return 1
}

// clientOnlyValidation reports browser-validated write calls whose matching backend handler has
// no server-side validation. Only JS/TS route handlers are compared: a Python backend has no
// tokens here, so it is left alone rather than guessed at.
func clientOnlyValidation(js []srcwalk.File, routes []route) []engine.Finding {
	byKey, byFile := serverValidationIndex(js)
	var out []engine.Finding
	seen := map[string]bool{}
	for _, f := range js {
		if isBackendFile(f.Rel) {
			continue
		}
		toks := lex.JS(string(f.Data))
		if !hasClientValidation(toks) {
			continue
		}
		for _, c := range jsCalls(toks, f.Rel) {
			if c.method != "POST" && c.method != "PUT" && c.method != "PATCH" {
				continue
			}
			if externalCall(c.path) || staticExt[strings.ToLower(filepath.Ext(c.path))] {
				continue
			}
			key := c.method + " " + normalizePath(c.path)
			if seen[key] {
				continue
			}
			for _, r := range routes {
				if !match(c, r) {
					continue
				}
				info, ok := byKey[r.method+" "+r.path]
				if !ok {
					info, ok = byKey["ALL "+r.path]
				}
				if !ok {
					info, ok = byFile[r.file]
				}
				if !ok || info.validated {
					continue
				}
				seen[key] = true
				out = append(out, engine.Finding{
					ID:     fmt.Sprintf("%s|%s|%s %s|%s:%d", Tool, RuleClientOnlyValidation, c.method, r.path, r.file, info.line),
					Tool:   Tool,
					RuleID: RuleClientOnlyValidation,
					Title:  fmt.Sprintf("%s %s is validated only in the browser; the API accepts the body as is", c.method, r.path),
					Risk: "The form checks the input before sending it, but the API route does not. Anyone can call the " +
						"endpoint directly with any body: wrong types, missing fields, extra fields (mass assignment) or an " +
						"oversized payload. Browser validation is a convenience, not a security boundary.",
					Solution: "Parse and validate the request body on the server with the same schema (for example " +
						"`const parsed = Note.safeParse(await request.json()); if (!parsed.success) return Response.json({ error: parsed.error.flatten() }, { status: 400 })`) " +
						"and write only the fields you expect.",
					Severity: engine.SeverityHigh,
					Category: engine.CategorySecurity,
					Location: engine.Location{File: r.file, Line: info.line},
					Subject:  c.method + " " + r.path,
					CWE:      []string{"CWE-602"},
					OWASP:    []string{"A04:2021"},
				})
				break
			}
		}
	}
	slices.SortStableFunc(out, func(a, b engine.Finding) int {
		if a.Location.File != b.Location.File {
			return strings.Compare(a.Location.File, b.Location.File)
		}
		if a.Location.Line != b.Location.Line {
			return a.Location.Line - b.Location.Line
		}
		return strings.Compare(a.Title, b.Title)
	})
	return out
}

// isBackendFile reports whether a JS file is a Next.js route file or declares Express routes.
func isBackendFile(rel string) bool {
	p := filepath.ToSlash(rel)
	if strings.Contains(p, "/pages/api/") || strings.HasPrefix(p, "pages/api/") {
		return true
	}
	if strings.Contains(p, "/app/") || strings.HasPrefix(p, "app/") {
		base := filepath.Base(p)
		name := strings.TrimSuffix(base, filepath.Ext(base))
		if name == "route" {
			return true
		}
	}
	return false
}

var schemaLibs = map[string]bool{
	"z": true, "zod": true, "yup": true, "joi": true, "j": true, "v": true,
	"superstruct": true, "valibot": true,
}

var schemaMethods = map[string]bool{
	"object": true, "string": true, "number": true, "boolean": true, "array": true,
	"enum": true, "union": true, "tuple": true, "record": true, "map": true,
	"date": true, "coerce": true, "any": true, "unknown": true, "literal": true,
	"optional": true, "nullable": true, "default": true, "refine": true, "transform": true,
}

// hasSchemaDeclaration spots `z.object(...)`, `Joi.object(...)`, `yup.object(...)`, and the
// valibot/superstruct equivalents.
func hasSchemaDeclaration(toks []lex.Tok) bool {
	for i := 0; i+3 < len(toks); i++ {
		if toks[i].Kind != lex.Ident || !toks[i+1].IsPunct(".") || toks[i+2].Kind != lex.Ident || !toks[i+3].IsPunct("(") {
			continue
		}
		if schemaLibs[strings.ToLower(toks[i].Text)] && schemaMethods[strings.ToLower(toks[i+2].Text)] {
			return true
		}
	}
	return false
}

// nonSchemaReceivers are objects whose `.parse(` is data parsing, not schema validation.
var nonSchemaReceivers = map[string]bool{
	"json": true, "number": true, "date": true, "string": true, "url": true,
	"object": true, "qs": true, "querystring": true, "int": true, "float": true,
	"buffer": true, "path": true, "math": true, "xml": true, "yaml": true,
}

// validatorHelpers are function names that themselves mean "validate this input" (express-validator,
// class-validator, validation helpers).
var validatorHelpers = map[string]bool{
	"isemail": true, "islength": true, "isint": true, "isstring": true, "isnumber": true,
	"isboolean": true, "isarray": true, "notempty": true, "validationresult": true,
	"checkschema": true, "checkbody": true, "validatenested": true, "isoptional": true,
}

// hasSchemaParse spots `.parse(...)`, `.safeParse(...)`, `.validate(...)` on a schema-like
// receiver (not JSON.parse and friends).
func hasSchemaParse(toks []lex.Tok) bool {
	for i := 0; i+2 < len(toks); i++ {
		if !toks[i].IsPunct(".") || toks[i+1].Kind != lex.Ident || !toks[i+2].IsPunct("(") {
			continue
		}
		switch strings.ToLower(toks[i+1].Text) {
		case "parse", "safeparse", "validate", "validatesync", "parseasync", "safeparseasync":
			recv := ""
			if i > 0 && toks[i-1].Kind == lex.Ident {
				recv = strings.ToLower(toks[i-1].Text)
			}
			if recv != "" && nonSchemaReceivers[recv] {
				continue
			}
			return true
		}
	}
	return false
}

// hasValidationCall spots schema parse calls plus common server validator helpers.
func hasValidationCall(toks []lex.Tok) bool {
	if hasSchemaParse(toks) {
		return true
	}
	for i := 0; i+2 < len(toks); i++ {
		if toks[i].Kind == lex.Ident && validatorHelpers[strings.ToLower(toks[i].Text)] {
			return true
		}
		if !toks[i].IsPunct(".") || toks[i+1].Kind != lex.Ident || !toks[i+2].IsPunct("(") {
			continue
		}
		if validatorHelpers[strings.ToLower(toks[i+1].Text)] {
			return true
		}
	}
	return false
}

// hasServerValidation is deliberately generous: a schema declaration, a validator call, or a
// typeof/instanceof guard in the handler suppresses the finding. A missed gap is better than a
// false alarm on a route that does check its input.
func hasServerValidation(toks []lex.Tok) bool {
	if hasSchemaDeclaration(toks) || hasValidationCall(toks) {
		return true
	}
	for _, t := range toks {
		if t.Kind != lex.Ident {
			continue
		}
		switch strings.ToLower(t.Text) {
		case "typeof", "instanceof", "isinstance":
			return true
		}
	}
	return false
}

// hasClientValidation reports browser-side validation: a schema declaration with a parse call or
// form resolver, a parse call on a schema-like receiver, or HTML form constraints.
func hasClientValidation(toks []lex.Tok) bool {
	if hasSchemaParse(toks) || hasFormValidation(toks) {
		return true
	}
	if !hasSchemaDeclaration(toks) {
		return false
	}
	for _, t := range toks {
		if t.Kind != lex.Ident && t.Kind != lex.Str {
			continue
		}
		if strings.Contains(strings.ToLower(t.Text), "resolver") {
			return true
		}
	}
	return false
}

// hasFormValidation spots the HTML constraints that browsers enforce: required, pattern,
// minLength/maxLength and input types such as email/number/url.
func hasFormValidation(toks []lex.Tok) bool {
	for i, t := range toks {
		if t.Kind != lex.Ident {
			continue
		}
		switch strings.ToLower(t.Text) {
		case "required", "minlength", "maxlength", "pattern":
			return true
		case "type":
			if i+2 < len(toks) && toks[i+1].IsPunct("=") && toks[i+2].Kind == lex.Str {
				switch strings.ToLower(toks[i+2].Text) {
				case "email", "number", "url", "tel", "password":
					return true
				}
			}
		}
	}
	return false
}
