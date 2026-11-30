package agent

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/url"
	"regexp"
	"slices"
	"sort"
	"strings"

	"gopkg.in/yaml.v3"
)

// API description ingestion: an OpenAPI 3 / Swagger 2 document and a GraphQL
// introspection response become endpoint assets (URL, method, parameters) the
// hunt skills and the fresh-surface detection consume like any other asset.
//
// The rules are the scanner parsers': the document is shaped by the target, so
// only typed, validated fields (methods, paths, parameter names and locations,
// GraphQL names) feed an asset, a summary or a notable item. Free text
// (titles, descriptions, examples) is never read. Only servers on the host of
// base_url become assets: a spec listing a third-party host (a payment API, a
// SaaS backend) describes someone else's surface, so that server is counted
// and kept in the fact detail, like a PTR name in the nmap parser.

// specMaxBytes caps an API description, which is decoded whole.
const specMaxBytes = 32 << 20

// specMaxParams caps the parameters kept per operation.
const specMaxParams = 200

// specMaxRefHops caps the $ref chain followed for one value (cycles included).
const specMaxRefHops = 8

// specMaxPath caps the length of an operation path.
const specMaxPath = 2048

var (
	specMethods   = []string{"get", "put", "post", "delete", "options", "head", "patch", "trace"}
	specPathRe    = regexp.MustCompile(`^/[A-Za-z0-9\-._~!$&'()*+,;=:@%{}/]*$`) // and at most specMaxPath bytes
	specParamRe   = regexp.MustCompile(`^[A-Za-z0-9_.\-\[\]$:@]{1,128}$`)
	specVersionRe = regexp.MustCompile(`^[0-9]{1,3}(\.[0-9]{1,3}){0,2}$`)
	specTypes     = map[string]bool{"string": true, "integer": true, "number": true, "boolean": true, "array": true, "object": true, "file": true}
	gqlNameRe     = regexp.MustCompile(`^[_A-Za-z][_0-9A-Za-z]{0,127}$`)
)

// readSpecBytes reads a whole API description, refusing one over specMaxBytes.
func readSpecBytes(r io.Reader) ([]byte, error) {
	b, err := io.ReadAll(io.LimitReader(r, specMaxBytes+1))
	if err != nil {
		return nil, err
	}
	if len(b) > specMaxBytes {
		return nil, fmt.Errorf("API description over the %d byte cap", specMaxBytes)
	}
	return b, nil
}

// originOf returns scheme://host[:port] of u.
func originOf(u *url.URL) string {
	return u.Scheme + "://" + u.Host
}

// addOrigin records the service asset of the API's origin, once per ingestion.
func (s *scanIngest) addOrigin(u *url.URL) {
	o := originOf(u)
	if s.origins == nil {
		s.origins = map[string]bool{}
	}
	if s.origins[o] {
		return
	}
	s.origins[o] = true
	s.Assets = append(s.Assets, assetInputItem{Type: "service", URL: o})
}

// ---- OpenAPI 3 / Swagger 2 (JSON or YAML) ----

// specDoc is a decoded OpenAPI document; root is kept to resolve local $refs.
type specDoc struct {
	root    map[string]any
	swagger bool // Swagger 2.0, else OpenAPI 3.x
}

func specMap(v any) map[string]any {
	switch t := v.(type) {
	case map[string]any:
		return t
	case map[any]any: // YAML with a non-string key somewhere in the map
		out := make(map[string]any, len(t))
		for k, v := range t {
			if ks, ok := k.(string); ok {
				out[ks] = v
			}
		}
		return out
	}
	return nil
}

func specStr(v any) string {
	s, _ := v.(string)
	return s
}

func specList(v any) []any {
	l, _ := v.([]any)
	return l
}

func sortedKeys(m map[string]any) []string {
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	return keys
}

// deref follows local JSON-pointer $refs ("#/components/..."), at most
// specMaxRefHops of them. A remote ref, a broken one or a cycle yields nil.
func (d *specDoc) deref(v any) map[string]any {
	m := specMap(v)
	for hop := 0; m != nil; hop++ {
		ref, ok := m["$ref"].(string)
		if !ok {
			return m
		}
		if hop == specMaxRefHops || !strings.HasPrefix(ref, "#/") {
			return nil
		}
		var cur any = d.root
		for _, tok := range strings.Split(ref[2:], "/") {
			tok = strings.ReplaceAll(strings.ReplaceAll(tok, "~1", "/"), "~0", "~")
			cur = specMap(cur)[tok]
		}
		m = specMap(cur)
	}
	return nil
}

// schemaProps returns the top-level property names of a body schema, following
// $refs and one level of allOf/oneOf/anyOf.
func (d *specDoc) schemaProps(v any) []string {
	sc := d.deref(v)
	if sc == nil {
		return nil
	}
	var names []string
	names = append(names, sortedKeys(specMap(sc["properties"]))...)
	for _, k := range []string{"allOf", "oneOf", "anyOf"} {
		for _, sub := range specList(sc[k]) {
			names = append(names, sortedKeys(specMap(d.deref(sub)["properties"]))...)
		}
	}
	return names
}

func specParamType(t string) string {
	if specTypes[t] {
		return t
	}
	return ""
}

// params merges the path-level and operation-level parameters (the operation
// wins on the same location and name) and the request body's top-level fields.
// It returns the kept parameters and the number refused as invalid.
func (d *specDoc) params(pathLevel, opLevel any, op map[string]any) ([]map[string]any, int) {
	type key struct{ loc, name string }
	byKey := map[key]map[string]any{}
	var order []key
	bad := 0
	put := func(loc, name, typ string, required bool) {
		if !specParamRe.MatchString(name) {
			bad++
			return
		}
		k := key{loc, name}
		p := map[string]any{"location": loc, "name": name}
		if typ != "" {
			p["type"] = typ
		}
		if required {
			p["required"] = true
		}
		if _, seen := byKey[k]; !seen {
			order = append(order, k)
		}
		byKey[k] = p
	}
	body := func(schema any) {
		for _, n := range d.schemaProps(schema) {
			put("body", n, "", false)
		}
	}
	for _, list := range []any{pathLevel, opLevel} {
		for _, raw := range specList(list) {
			p := d.deref(raw)
			if p == nil {
				bad++
				continue
			}
			name, _ := p["name"].(string)
			required, _ := p["required"].(bool)
			typ, _ := p["type"].(string) // Swagger 2
			if sc := d.deref(p["schema"]); typ == "" && sc != nil {
				typ, _ = sc["type"].(string) // OpenAPI 3
			}
			switch in, _ := p["in"].(string); in {
			case "query", "path", "header", "cookie":
				put(in, name, specParamType(typ), required)
			case "formData":
				put("body", name, specParamType(typ), required)
			case "body": // Swagger 2: the body's fields come from its schema
				body(p["schema"])
			default:
				bad++
			}
		}
	}
	if rb := d.deref(op["requestBody"]); rb != nil { // OpenAPI 3
		content := specMap(rb["content"])
		for _, mt := range sortedKeys(content) {
			body(specMap(content[mt])["schema"])
		}
	}
	out := make([]map[string]any, 0, len(order))
	for _, k := range order {
		if len(out) == specMaxParams {
			bad += len(order) - specMaxParams
			break
		}
		out = append(out, byKey[k])
	}
	return out, bad
}

// bases resolves the servers the operations are reached through, against
// s.Base: OpenAPI 3 servers[] (relative to the document location, variables
// replaced by their default), or Swagger 2 schemes/host/basePath. Only the
// servers on the host of base_url are returned; the others are third-party.
func (d *specDoc) bases(s *scanIngest) (bases []string, thirdParty []string) {
	baseHost := scanHost(s.Base.Hostname())
	var raws []string
	var scheme string
	if d.swagger {
		bp := specStr(d.root["basePath"])
		if !strings.HasPrefix(bp, "/") {
			bp = "/" + bp
		}
		scheme = s.Base.Scheme
		var schemes []string
		for _, sc := range specList(d.root["schemes"]) {
			if v := specStr(sc); v == "http" || v == "https" {
				schemes = append(schemes, v)
			}
		}
		if len(schemes) > 0 && !slices.Contains(schemes, scheme) {
			scheme = schemes[0]
		}
		if host := specStr(d.root["host"]); host != "" {
			raws = append(raws, scheme+"://"+host+bp)
		} else {
			raws = append(raws, bp)
		}
	} else {
		servers := specList(d.root["servers"])
		if len(servers) == 0 {
			raws = append(raws, "/")
		}
		for _, srv := range servers {
			m := specMap(srv)
			raw := specStr(m["url"])
			vars := specMap(m["variables"])
			for _, k := range sortedKeys(vars) {
				raw = strings.ReplaceAll(raw, "{"+k+"}", specStr(specMap(vars[k])["default"]))
			}
			raws = append(raws, raw)
		}
	}
	seen := map[string]bool{}
	for _, raw := range raws {
		ref, err := url.Parse(strings.TrimSpace(raw))
		if err != nil || strings.ContainsAny(raw, "{}") {
			thirdParty = append(thirdParty, stripUserinfo(raw))
			continue
		}
		u := s.Base.ResolveReference(ref)
		if d.swagger && ref.Host == "" {
			u.Scheme = scheme
		}
		u.User, u.RawQuery, u.Fragment, u.RawFragment = nil, "", "", ""
		if (u.Scheme != "http" && u.Scheme != "https") || scanHost(u.Hostname()) != baseHost {
			thirdParty = append(thirdParty, stripUserinfo(raw))
			continue
		}
		b := strings.TrimRight(u.String(), "/")
		if !seen[b] {
			seen[b] = true
			bases = append(bases, b)
			s.addOrigin(u)
		}
	}
	return bases, thirdParty
}

// readOpenAPI ingests an OpenAPI 3.x or Swagger 2.0 document, JSON or YAML:
// one endpoint asset per operation and server on the base_url host, with its
// parameters; a service asset for that origin; one fact for the document; and
// one fact per operation that opts out of a security requirement the spec
// defines (security: []), a lead for an unauthenticated route.
func readOpenAPI(r io.Reader, s *scanIngest) error {
	if s.Base == nil {
		return errors.New("base_url is required")
	}
	b, err := readSpecBytes(r)
	if err != nil {
		return err
	}
	var root map[string]any
	if t := bytes.TrimSpace(b); len(t) > 0 && t[0] == '{' {
		err = json.Unmarshal(t, &root)
	} else {
		var v any
		if err = yaml.Unmarshal(b, &v); err == nil {
			root = specMap(v)
		}
	}
	if err != nil || root == nil {
		return errors.New("not a JSON or YAML object")
	}
	d := &specDoc{root: root}
	version := ""
	switch oas, sw := specStr(root["openapi"]), specStr(root["swagger"]); {
	case strings.HasPrefix(oas, "3.") && specVersionRe.MatchString(oas):
		version = "OpenAPI " + oas
	case sw == "2.0":
		version, d.swagger = "Swagger 2.0", true
	default:
		return errors.New("not an OpenAPI 3 or Swagger 2.0 document")
	}
	if s.full() {
		return nil
	}

	bases, thirdParty := d.bases(s)
	schemes := specMap(root["securityDefinitions"]) // Swagger 2
	if comp := specMap(root["components"]); comp != nil {
		schemes = specMap(comp["securitySchemes"])
	}
	secured := len(schemes) > 0
	paths := specMap(root["paths"])
	var ops []map[string]any
	operations, noAuth, badParams := 0, 0, 0
	for _, p := range sortedKeys(paths) {
		if len(p) > specMaxPath || !specPathRe.MatchString(p) {
			s.Skipped++
			continue
		}
		item := d.deref(paths[p])
		for _, m := range specMethods {
			op := specMap(item[m])
			if op == nil {
				continue
			}
			if s.full() {
				continue
			}
			method := strings.ToUpper(m)
			params, bad := d.params(item["parameters"], op["parameters"], op)
			badParams += bad
			sec, declared := op["security"]
			optOut := secured && declared && len(specList(sec)) == 0
			operations++
			s.Events++
			names := make([]string, 0, len(params))
			for _, pp := range params {
				names = append(names, pp["location"].(string)+":"+pp["name"].(string))
			}
			for _, base := range bases {
				u := base + p
				s.urls[u] = true
				s.Assets = append(s.Assets, assetInputItem{Type: "endpoint", URL: u, Method: method, Params: params})
				s.note("endpoints", method+" "+u)
			}
			deprecated, _ := op["deprecated"].(bool)
			ops = append(ops, map[string]any{"method": method, "path": p, "operation_id": op["operationId"],
				"deprecated": deprecated, "params": names, "security_opt_out": optOut})
			if optOut && len(bases) > 0 {
				noAuth++
				u := bases[0] + p
				s.note("no_auth", method+" "+u)
				s.fact(fmt.Sprintf("openapi: %s %s opts out of the security requirement the spec defines (security: []); check whether it answers without authentication", method, u),
					map[string]any{"method": method, "path": p, "bases": bases, "operation_id": op["operationId"]})
			}
		}
	}
	for _, b := range bases {
		s.hosts[scanHostOf(b)] = true
	}
	summary := fmt.Sprintf("openapi: %s document for %s lists %d operations on %d paths; %d ingested as endpoint assets on %d servers",
		version, originOf(s.Base), operations, len(paths), operations*len(bases), len(bases))
	if len(thirdParty) > 0 {
		summary += fmt.Sprintf("; %d servers off the base_url host not ingested", len(thirdParty))
	}
	if noAuth > 0 {
		summary += fmt.Sprintf("; %d operations opt out of authentication", noAuth)
	}
	if badParams > 0 {
		summary += fmt.Sprintf("; %d parameters refused as invalid", badParams)
	}
	info := specMap(root["info"])
	s.fact(summary, map[string]any{"title": info["title"], "version": info["version"], "servers": bases,
		"third_party_servers": thirdParty, "security_schemes": sortedKeys(schemes), "operations": ops})
	return nil
}

// ---- GraphQL introspection (JSON) ----

type gqlTypeRef struct {
	Kind   string      `json:"kind"`
	Name   *string     `json:"name"`
	OfType *gqlTypeRef `json:"ofType"`
}

// String renders the type as GraphQL writes it ([ID!]!), "?" past 8 levels or
// for a name that is not a GraphQL name.
func (t *gqlTypeRef) String() string {
	var render func(*gqlTypeRef, int) string
	render = func(t *gqlTypeRef, depth int) string {
		if t == nil || depth > 8 {
			return "?"
		}
		switch t.Kind {
		case "NON_NULL":
			return render(t.OfType, depth+1) + "!"
		case "LIST":
			return "[" + render(t.OfType, depth+1) + "]"
		}
		if t.Name != nil && gqlNameRe.MatchString(*t.Name) {
			return *t.Name
		}
		return "?"
	}
	return render(t, 0)
}

type gqlField struct {
	Name string `json:"name"`
	Args []struct {
		Name string     `json:"name"`
		Type gqlTypeRef `json:"type"`
	} `json:"args"`
	Type gqlTypeRef `json:"type"`
}

type gqlSchema struct {
	QueryType        *struct{ Name string } `json:"queryType"`
	MutationType     *struct{ Name string } `json:"mutationType"`
	SubscriptionType *struct{ Name string } `json:"subscriptionType"`
	Types            []struct {
		Kind   string     `json:"kind"`
		Name   string     `json:"name"`
		Fields []gqlField `json:"fields"`
	} `json:"types"`
}

// readGraphQLIntrospection ingests the JSON response of an introspection query
// ({"data":{"__schema":...}} or a bare {"__schema":...}) sent to base_url: one
// POST endpoint asset for base_url whose parameters are the root operations
// (location graphql, name query.<field>, mutation.<field>,
// subscription.<field>), a service asset for its origin, and one fact.
func readGraphQLIntrospection(r io.Reader, s *scanIngest) error {
	if s.Base == nil {
		return errors.New("base_url is required")
	}
	b, err := readSpecBytes(r)
	if err != nil {
		return err
	}
	var doc struct {
		Data *struct {
			Schema *gqlSchema `json:"__schema"`
		} `json:"data"`
		Schema *gqlSchema `json:"__schema"`
	}
	if err := json.Unmarshal(b, &doc); err != nil {
		return err
	}
	sc := doc.Schema
	if sc == nil && doc.Data != nil {
		sc = doc.Data.Schema
	}
	if sc == nil {
		return errors.New("no __schema in the document")
	}
	if s.full() {
		return nil
	}
	types := map[string][]gqlField{}
	userTypes := 0
	for _, t := range sc.Types {
		types[t.Name] = t.Fields
		if !strings.HasPrefix(t.Name, "__") {
			userTypes++
		}
	}
	u := *s.Base
	u.RawQuery, u.Fragment, u.RawFragment = "", "", ""
	endpoint := u.String()

	var params []map[string]any
	var ops []map[string]any
	counts := map[string]int{}
	bad := 0
	for _, root := range []struct {
		kind string
		ref  *struct{ Name string }
	}{{"query", sc.QueryType}, {"mutation", sc.MutationType}, {"subscription", sc.SubscriptionType}} {
		if root.ref == nil {
			continue
		}
		for _, f := range types[root.ref.Name] {
			if !gqlNameRe.MatchString(f.Name) {
				bad++
				continue
			}
			var args []map[string]string
			var sig []string
			for _, a := range f.Args {
				if !gqlNameRe.MatchString(a.Name) {
					bad++
					continue
				}
				args = append(args, map[string]string{"name": a.Name, "type": a.Type.String()})
				sig = append(sig, a.Name+": "+a.Type.String())
			}
			counts[root.kind]++
			name := root.kind + "." + f.Name
			params = append(params, map[string]any{"location": "graphql", "name": name})
			ops = append(ops, map[string]any{"operation": root.kind, "name": f.Name, "args": args, "returns": f.Type.String()})
			s.note(root.kind+"s", f.Name+"("+strings.Join(sig, ", ")+")")
		}
	}
	s.Events++
	s.hosts[scanHost(u.Hostname())] = true
	s.urls[endpoint] = true
	s.addOrigin(&u)
	s.Assets = append(s.Assets, assetInputItem{Type: "endpoint", URL: endpoint, Method: "POST", Params: params})
	summary := fmt.Sprintf("graphql: introspection is enabled at %s and exposes %d queries, %d mutations and %d subscriptions over %d types",
		endpoint, counts["query"], counts["mutation"], counts["subscription"], userTypes)
	if bad > 0 {
		summary += fmt.Sprintf("; %d names refused as invalid", bad)
	}
	s.fact(summary, map[string]any{"operations": ops})
	return nil
}
