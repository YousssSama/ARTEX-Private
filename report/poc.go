package report

import (
	"fmt"
	"strings"

	"github.com/Autumn-27/artex/db"
)

// curl PoC generation. A finding already binds the exact request/response that
// proves it (TrafficEvidenceSnapshot); turning the bound request into a
// copy-paste `curl` command makes a report reproducible at a glance — the single
// biggest quality lift for a triager, and a strong signal the finding is real
// rather than a scanner guess. Pure and deterministic: it renders only the
// method, URL and request headers the snapshot already holds.

// curlHeadersToSkip are headers curl sets itself or that would break a replay if
// copied verbatim; everything else (Cookie, Authorization, Content-Type, custom
// X-* headers, User-Agent) is preserved because it often carries the exploit.
var curlHeadersToSkip = map[string]bool{
	"host":              true, // curl derives it from the URL
	"content-length":    true, // curl recomputes it
	"connection":        true,
	"transfer-encoding": true,
	"accept-encoding":   true, // let curl negotiate; avoids pasting gzip bodies
}

// CurlFromSnapshot renders a runnable curl command for one captured request, or
// "" when there is not enough to build one. The body is not stored in the
// snapshot, so when the request had one the command carries a placeholder and a
// pointer to the attached request message rather than a silent GET.
func CurlFromSnapshot(s db.TrafficEvidenceSnapshot) string {
	method := strings.ToUpper(strings.TrimSpace(s.Method))
	url := strings.TrimSpace(s.URL)
	if method == "" || url == "" {
		return ""
	}
	var b strings.Builder
	b.WriteString("curl -sk")
	if method != "GET" {
		fmt.Fprintf(&b, " -X %s", method)
	}
	fmt.Fprintf(&b, " %s", shellSingleQuote(url))
	for _, h := range parseHeaderLines(s.ReqHead) {
		fmt.Fprintf(&b, " \\\n  -H %s", shellSingleQuote(h))
	}
	if s.ReqLen > 0 {
		// The raw body is not in the snapshot; point at the attached message so
		// the PoC is honest instead of dropping the body.
		b.WriteString(" \\\n  --data-binary @request-body   # body omitted here — see the attached request message")
	}
	return b.String()
}

// parseHeaderLines extracts "Key: Value" header lines from a raw request head,
// dropping the request line, the blank separator, and headers curl manages.
func parseHeaderLines(reqHead string) []string {
	reqHead = strings.TrimSpace(reqHead)
	if reqHead == "" {
		return nil
	}
	lines := strings.Split(strings.ReplaceAll(reqHead, "\r\n", "\n"), "\n")
	var out []string
	for i, ln := range lines {
		if i == 0 && !strings.Contains(ln, ":") {
			continue // request line (e.g. "POST /x HTTP/1.1")
		}
		ln = strings.TrimRight(ln, "\r")
		if strings.TrimSpace(ln) == "" {
			break // end of headers
		}
		name, _, ok := strings.Cut(ln, ":")
		if !ok {
			continue
		}
		if curlHeadersToSkip[strings.ToLower(strings.TrimSpace(name))] {
			continue
		}
		out = append(out, strings.TrimSpace(ln))
	}
	return out
}

// shellSingleQuote wraps s in single quotes for a POSIX shell. An embedded
// single quote is closed, followed by an escaped quote, then reopened (the
// standard POSIX idiom) so the command is safe to paste.
func shellSingleQuote(s string) string {
	return "'" + strings.ReplaceAll(s, "'", `'\''`) + "'"
}

// pocMarkdownForFinding renders a "Reproduction (curl)" section for a finding's
// request-bearing bindings, or "" when none can be built. One command per
// distinct request keeps a multi-step chain reproducible without repeating
// identical requests.
func pocMarkdownForFinding(f *db.DBFinding) string {
	if f == nil || len(f.TrafficBindings) == 0 {
		return ""
	}
	var b strings.Builder
	seen := map[string]bool{}
	n := 0
	for _, bind := range f.TrafficBindings {
		cmd := CurlFromSnapshot(bind.Snapshot)
		if cmd == "" || seen[cmd] {
			continue
		}
		seen[cmd] = true
		if n == 0 {
			b.WriteString("\n## Reproduction (curl)\n\n")
			b.WriteString("Generated from the bound request evidence; replace placeholder bodies and session tokens as needed.\n\n")
		}
		n++
		fmt.Fprintf(&b, "```bash\n%s\n```\n\n", cmd)
	}
	return b.String()
}
