package agent

import (
	"context"
	"encoding/json"
	"net/http"
	"net/url"
	"sort"
	"strconv"
	"strings"

	"github.com/Autumn-27/artex/db"
	actool "github.com/Autumn-27/norma/tool"
)

// AuthzReplayer replays one HTTP request through the recording proxy under a
// caller-supplied auth header and returns the response plus the id of the captured
// exchange (reusable as a traffic ref). Satisfied by *traffic.Traffic.ReplayAuthz;
// the signature stays stdlib-only so the agent package does not import traffic.
type AuthzReplayer interface {
	ReplayAuthz(ctx context.Context, method, rawURL string, headers http.Header, body []byte) (status int, respBody, trafficID string, recorded bool, err error)
}

// SetAuthzReplayer wires the replay backend diff_authz_response uses. nil (the
// default, and tests) leaves the tool reporting that it is not enabled.
func (t *ToolSet) SetAuthzReplayer(r AuthzReplayer) { t.authzReplayer = r }

const diffAuthzDescription = "Test a broken-authorization control (IDOR/BOLA) by replaying the SAME request under two identities and diffing the responses to detect cross-tenant access. For each pair it replays the request once as identity_a and once as identity_b (their stored auth headers substituted, nothing else changed) and judges whether identity_a saw a resource it should not.\n" +
	"Identities come from list_task_credentials and must each carry a recorded session (save_task_credential's auth_header); identity_a and identity_b MUST be different accounts — same account is not a valid IDOR test (error: same_tenant). Read replays are safe to re-run; a write replay is never auto-dispatched — it comes back as pending and must be approved via ask_operator.\n" +
	"★Batch preferred: put several request pairs in `requests` in one call (same convention as record_fact), e.g. one endpoint tested with several object-id pairs, rather than one call per pair.\n" +
	"Returns {results:[{index, verdict: cross_tenant_access|properly_scoped|inconclusive, status_a, status_b, body_len_a, body_len_b, fields_only_in_b, traffic_ref_a, traffic_ref_b}], errors:[{index,error}], pending:[{index,reason}]}. A cross_tenant_access verdict feeds record_fact (evidence = the two traffic_ref, confidence observed) then report_finding, reusing the traffic_ref directly."

func diffAuthzRequestSchema() map[string]any {
	return obj(map[string]any{
		"url":              str("the exact endpoint to test"),
		"method":           str("HTTP method (GET/POST/PUT/DELETE/...)"),
		"body":             str("request body, if the method carries one"),
		"object_id_param":  str("the parameter holding the tested object id (e.g. 'user_id', '/orders/{id}'), so the report names what was crossed"),
		"identity_a":       str("username/alias declared via list_task_credentials — the identity whose access is under test"),
		"identity_b":       str("a DIFFERENT account from identity_a (a different tenant/owner); same account = not a valid IDOR test"),
		"expected_a":       map[string]any{"type": "string", "enum": []string{"owns", "not_owns"}, "description": "whether identity_a is supposed to be able to see this resource (judges the verdict)"},
		"side_effect_risk": map[string]any{"type": "string", "enum": []string{"read", "write"}, "description": "read replays immediately; write is held as pending for ask_operator approval and never auto-dispatched"},
	}, "url", "method", "identity_a", "identity_b", "expected_a")
}

func (t *ToolSet) diffAuthzResponse() actool.CoreTool {
	return writeTool(
		"diff_authz_response",
		diffAuthzDescription,
		obj(map[string]any{
			"requests": map[string]any{
				"type":        "array",
				"description": "one or more request pairs to test; batch several in one call",
				"items":       diffAuthzRequestSchema(),
			},
			"intent_id": str("the intent this test belongs to (like record_fact); omit to link it to the intent this worker is running"),
		}, "requests"),
		func(ctx context.Context, in json.RawMessage) (actool.Result, error) {
			var a struct {
				Requests []diffAuthzReq `json:"requests"`
				IntentID string         `json:"intent_id"`
			}
			if err := json.Unmarshal(in, &a); err != nil {
				return actool.Errorf("invalid input: " + err.Error()), nil
			}
			if len(a.Requests) == 0 {
				return actool.Errorf("requests is required: give at least one {url, method, identity_a, identity_b, expected_a} pair"), nil
			}
			if t.authzReplayer == nil {
				return actool.Errorf("diff_authz_response is not enabled: the recording proxy is off, so requests cannot be replayed"), nil
			}
			if t.ts == nil {
				return actool.Errorf("diff_authz_response is not enabled: task store is not initialized"), nil
			}
			taskID := t.taskID
			if taskID <= 0 {
				var err error
				if taskID, err = t.ts.TaskID(); err != nil || taskID <= 0 {
					return actool.Errorf("diff_authz_response is only available inside a task"), nil
				}
				t.taskID = taskID
			}
			creds, err := t.ts.TaskCredentials(taskID)
			if err != nil {
				return actool.Errorf("diff_authz_response: reading task credentials failed: " + err.Error()), nil
			}

			out := diffAuthzOut{Results: []map[string]any{}, Errors: []map[string]any{}}
			if iid := strings.TrimSpace(a.IntentID); iid != "" {
				out.IntentID = iid
			} else if t.ownerNode > 0 {
				out.IntentID = strconv.FormatInt(t.ownerNode, 10)
			}
			for i, r := range a.Requests {
				t.runDiffAuthzItem(ctx, i, r, creds, &out)
			}
			return jsonResult(out)
		})
}

type diffAuthzReq struct {
	URL            string `json:"url"`
	Method         string `json:"method"`
	Body           string `json:"body"`
	ObjectIDParam  string `json:"object_id_param"`
	IdentityA      string `json:"identity_a"`
	IdentityB      string `json:"identity_b"`
	ExpectedA      string `json:"expected_a"`
	SideEffectRisk string `json:"side_effect_risk"`
}

type diffAuthzOut struct {
	IntentID string           `json:"intent_id,omitempty"`
	Results  []map[string]any `json:"results"`
	Errors   []map[string]any `json:"errors"`
	Pending  []map[string]any `json:"pending,omitempty"`
}

func (o *diffAuthzOut) fail(index int, msg string) {
	o.Errors = append(o.Errors, map[string]any{"index": index, "error": msg})
}

func (t *ToolSet) runDiffAuthzItem(ctx context.Context, index int, r diffAuthzReq, creds []db.TaskCredential, out *diffAuthzOut) {
	url := strings.TrimSpace(r.URL)
	method := strings.ToUpper(strings.TrimSpace(r.Method))
	if url == "" || method == "" {
		out.fail(index, "url and method are required")
		return
	}
	switch r.ExpectedA {
	case "owns", "not_owns":
	case "":
		out.fail(index, "expected_a is required (owns|not_owns): without it the verdict cannot be judged")
		return
	default:
		out.fail(index, "expected_a must be 'owns' or 'not_owns'")
		return
	}

	credA, okA := resolveIdentity(creds, r.IdentityA, url)
	if !okA {
		out.fail(index, "unknown_identity: "+r.IdentityA+" is not a declared task credential")
		return
	}
	credB, okB := resolveIdentity(creds, r.IdentityB, url)
	if !okB {
		out.fail(index, "unknown_identity: "+r.IdentityB+" is not a declared task credential")
		return
	}
	// Distinct-account guard: same account is a trivial false positive, not an IDOR
	// test. Compare the resolved rows, not the raw aliases.
	if credA.ID == credB.ID || (strings.EqualFold(credA.Domain, credB.Domain) && strings.EqualFold(credA.Username, credB.Username)) {
		out.fail(index, "same_tenant: identity_a and identity_b resolve to the same account; pick two different owners")
		return
	}
	if strings.TrimSpace(credA.AuthHeader) == "" {
		out.fail(index, "missing_auth: "+credA.Username+" has no recorded session (save_task_credential auth_header)")
		return
	}
	if strings.TrimSpace(credB.AuthHeader) == "" {
		out.fail(index, "missing_auth: "+credB.Username+" has no recorded session (save_task_credential auth_header)")
		return
	}

	// A write replay mutates the target: it is never auto-dispatched. It is held as
	// pending for ask_operator approval, mirroring the stateful-host lease guard —
	// the tool inserts itself into the approval path rather than bypassing it.
	if strings.EqualFold(r.SideEffectRisk, "write") {
		out.Pending = append(out.Pending, map[string]any{
			"index":  index,
			"reason": "write replay requires approval and is not auto-dispatched; request it via ask_operator, then re-run with side_effect_risk omitted once approved",
		})
		return
	}

	body := []byte(r.Body)
	statusA, bodyA, refA, _, errA := t.authzReplayer.ReplayAuthz(ctx, method, url, authHeaderFor(credA), body)
	if errA != nil {
		out.fail(index, "replay as "+credA.Username+" failed: "+errA.Error())
		return
	}
	statusB, bodyB, refB, _, errB := t.authzReplayer.ReplayAuthz(ctx, method, url, authHeaderFor(credB), body)
	if errB != nil {
		out.fail(index, "replay as "+credB.Username+" failed: "+errB.Error())
		return
	}

	onlyInB := jsonKeysOnlyInSecond(bodyA, bodyB)
	verdict := judgeAuthz(statusA, statusB, len(bodyA), len(bodyB), onlyInB, r.ExpectedA)
	res := map[string]any{
		"index":            index,
		"verdict":          verdict,
		"status_a":         statusA,
		"status_b":         statusB,
		"body_len_a":       len(bodyA),
		"body_len_b":       len(bodyB),
		"fields_only_in_b": onlyInB,
		"traffic_ref_a":    refA,
		"traffic_ref_b":    refB,
	}
	if p := strings.TrimSpace(r.ObjectIDParam); p != "" {
		res["object_id_param"] = p
	}
	out.Results = append(out.Results, res)
}

// resolveIdentity matches an alias to a task credential by username (case-
// insensitive). When several domains share the username, the one whose domain the
// request URL points at wins, so cross-domain aliases stay unambiguous.
func resolveIdentity(creds []db.TaskCredential, alias, rawURL string) (db.TaskCredential, bool) {
	alias = strings.TrimSpace(alias)
	if alias == "" {
		return db.TaskCredential{}, false
	}
	host := ""
	if u, err := url.Parse(rawURL); err == nil {
		host = strings.ToLower(u.Hostname())
	}
	var match db.TaskCredential
	found := false
	for _, c := range creds {
		if !strings.EqualFold(strings.TrimSpace(c.Username), alias) {
			continue
		}
		if !found {
			match, found = c, true
			continue
		}
		// Prefer the credential whose domain the request targets.
		if host != "" && hostMatchesDomain(host, c.Domain) && !hostMatchesDomain(host, match.Domain) {
			match = c
		}
	}
	return match, found
}

func hostMatchesDomain(host, domain string) bool {
	domain = strings.ToLower(strings.TrimSpace(domain))
	if domain == "" || host == "" {
		return false
	}
	return host == domain || strings.HasSuffix(host, "."+domain) || strings.Contains(host, domain)
}

// authHeaderFor turns a stored "Name: value" auth header line into an http.Header.
// A value without a colon is treated as a Cookie (the commonest stored session).
func authHeaderFor(c db.TaskCredential) http.Header {
	h := http.Header{}
	line := strings.TrimSpace(c.AuthHeader)
	if line == "" {
		return h
	}
	name, value, ok := strings.Cut(line, ":")
	if !ok {
		h.Set("Cookie", line)
		return h
	}
	h.Set(strings.TrimSpace(name), strings.TrimSpace(value))
	return h
}

// jsonKeysOnlyInSecond returns the top-level JSON object keys present in b but not
// in a, sorted. When a response is not a JSON object it contributes no keys, so the
// verdict falls back to status + body length for that pair.
func jsonKeysOnlyInSecond(a, b string) []string {
	ka, kb := topLevelKeys(a), topLevelKeys(b)
	only := make([]string, 0)
	for k := range kb {
		if _, ok := ka[k]; !ok {
			only = append(only, k)
		}
	}
	sort.Strings(only)
	return only
}

func topLevelKeys(body string) map[string]struct{} {
	keys := map[string]struct{}{}
	var m map[string]json.RawMessage
	if json.Unmarshal([]byte(body), &m) != nil {
		return keys
	}
	for k := range m {
		keys[k] = struct{}{}
	}
	return keys
}

// judgeAuthz turns the two responses into an advisory verdict. It is deliberately
// conservative: it only calls cross_tenant_access when identity_a (which should
// NOT own the resource) got a success response whose shape matches the owner's, and
// stays inconclusive for differences that authorization does not explain (a 404
// because the object is absent, mismatched statuses, etc.) so a false IDOR is not
// pushed into the findings graph.
func judgeAuthz(statusA, statusB, lenA, lenB int, fieldsOnlyInB []string, expectedA string) string {
	switch statusA {
	case 401, 403:
		// identity_a was correctly denied.
		return "properly_scoped"
	case 404:
		// Can't tell "forbidden" from "object does not exist".
		return "inconclusive"
	}
	if statusB == 404 {
		return "inconclusive"
	}
	success := statusA >= 200 && statusA < 300
	if !success || statusA != statusB {
		return "inconclusive"
	}
	// Same success status on both sides. identity_a saw the owner's shape when it
	// lacks no key the owner returned and the bodies are comparably sized.
	sameShape := len(fieldsOnlyInB) == 0 && bodyLenClose(lenA, lenB)
	if !sameShape {
		// identity_a got a reduced/different view — consistent with proper scoping.
		return "properly_scoped"
	}
	if expectedA == "not_owns" {
		return "cross_tenant_access"
	}
	// identity_a is supposed to own it; seeing it is correct.
	return "properly_scoped"
}

// bodyLenClose reports whether two bodies are close enough in size to be the same
// resource (within 20%, or a few dozen bytes for tiny bodies).
func bodyLenClose(a, b int) bool {
	if a == 0 && b == 0 {
		return true
	}
	diff := a - b
	if diff < 0 {
		diff = -diff
	}
	max := a
	if b > max {
		max = b
	}
	tol := max / 5
	if tol < 64 {
		tol = 64
	}
	return diff <= tol
}
