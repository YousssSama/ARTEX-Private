package traffic

import (
	"context"
	"net/http"
	"net/url"
	"sort"
	"time"
)

// ReplayAuthz replays one request through the recording proxy and returns the
// response together with the id of the captured exchange, so the caller can reuse
// that id as a traffic reference (bind_finding_traffic). It is the primitive
// behind the agent's diff_authz_response tool, which sends the same request under
// two identities' auth headers and diffs the two responses.
//
// headers are sent as-is (the caller injects the identity's auth header); rewrite
// rules are bypassed (ApplyRules=false) so the two replays differ only by identity.
// trafficID is the best-effort id of the recorded exchange, empty when the host is
// tunneled without interception (recorded=false) or when correlation times out.
//
// The signature is deliberately stdlib-only (no traffic-package structs) so the
// agent package can depend on it through a small interface without importing
// traffic (which would cycle).
func (t *Traffic) ReplayAuthz(ctx context.Context, method, rawURL string, headers http.Header, body []byte) (status int, respBody, trafficID string, recorded bool, err error) {
	req := ReplayRequest{Method: method, URL: rawURL, Body: body}
	// Preserve header order deterministically; duplicates (multiple Set-Cookie-style
	// request headers) are kept.
	names := make([]string, 0, len(headers))
	for name := range headers {
		names = append(names, name)
	}
	sort.Strings(names)
	for _, name := range names {
		for _, v := range headers[name] {
			req.Headers = append(req.Headers, ReplayHeader{Name: name, Value: v})
		}
	}

	// A second's granularity on the capture ts means a correlation window must not
	// start mid-second; floor it one second back so a capture recorded in the same
	// wall-clock second is still ts>=since.
	since := time.Now().Unix() - 1
	res, rerr := t.Replay(ctx, req)
	if rerr != nil {
		return 0, "", "", false, rerr
	}
	status = res.Status
	respBody = res.Body
	recorded = res.Recorded
	if !recorded {
		return status, respBody, "", false, nil
	}
	host := ""
	if u, perr := url.Parse(rawURL); perr == nil {
		host = u.Hostname()
	}
	trafficID = t.locateReplayCapture(ctx, host, method, since)
	return status, respBody, trafficID, true, nil
}

// locateReplayCapture finds the id of the exchange just recorded for the replay.
// The capture sink writes the exchanges row synchronously inside the proxy's flow
// handler, which may land shortly after Replay's client call returns, so it polls
// briefly. host/method plus "newest since" pin the row; ids within one second sort
// by a rolling counter (newExchangeID), so ORDER BY ts,id DESC returns the most
// recent matching capture. Best-effort: "" when nothing matches in time (the
// caller then returns no traffic ref rather than a wrong one).
func (t *Traffic) locateReplayCapture(ctx context.Context, host, method string, since int64) string {
	if t == nil || t.db == nil || host == "" {
		return ""
	}
	deadline := time.Now().Add(2 * time.Second)
	for {
		var id string
		err := t.db.QueryRow(
			`SELECT id FROM exchanges WHERE host=? AND method=? AND ts>=? ORDER BY ts DESC, id DESC LIMIT 1`,
			host, method, since).Scan(&id)
		if err == nil && id != "" {
			return id
		}
		if time.Now().After(deadline) {
			return ""
		}
		select {
		case <-ctx.Done():
			return ""
		case <-time.After(50 * time.Millisecond):
		}
	}
}
