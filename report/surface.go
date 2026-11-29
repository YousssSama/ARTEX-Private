package report

import (
	"fmt"
	"sort"
	"strings"
	"time"

	"github.com/Autumn-27/artex/db"
)

// Fresh attack-surface detection: diff two passes over a target's asset surface
// and report what newly appeared — new subdomains, services/hosts, endpoints,
// request parameters and open ports. In continuous bug bounty the freshest
// surface (a just-deployed host, a newly exposed endpoint, a parameter added to
// an existing route) is where the least-contested, least-duplicated bugs live,
// so surfacing that delta the moment it shows up is a direct edge. The engine is
// pure and operates on []*db.Asset, so it is identical whether the two sets come
// from two stored snapshots or from "everything first-seen since T" (previous
// empty). Identity keys mirror the DB unique indexes (db/schema.sql) so the diff
// agrees with how the store itself deduplicates assets.

// SurfaceCategory is the bucket a surface item is reported under.
type SurfaceCategory string

const (
	SurfaceRootDomain SurfaceCategory = "root_domain"
	SurfaceSubdomain  SurfaceCategory = "subdomain"
	SurfaceIP         SurfaceCategory = "ip"
	SurfaceService    SurfaceCategory = "service"
	SurfaceEndpoint   SurfaceCategory = "endpoint"
	SurfaceApp        SurfaceCategory = "app"
	SurfaceOther      SurfaceCategory = "other"
)

// surfaceCategoryOrder fixes the report ordering (broadest reach first).
var surfaceCategoryOrder = []SurfaceCategory{
	SurfaceRootDomain, SurfaceSubdomain, SurfaceIP, SurfaceService, SurfaceEndpoint, SurfaceApp, SurfaceOther,
}

var surfaceCategoryLabel = map[SurfaceCategory]string{
	SurfaceRootDomain: "New root domains",
	SurfaceSubdomain:  "New subdomains",
	SurfaceIP:         "New hosts (IP)",
	SurfaceService:    "New services",
	SurfaceEndpoint:   "New endpoints",
	SurfaceApp:        "New apps",
	SurfaceOther:      "New assets",
}

// SurfaceItem is a single asset that appeared (or disappeared) between passes.
type SurfaceItem struct {
	Category SurfaceCategory `json:"category"`
	Key      string          `json:"key"`   // stable identity, matching the DB unique index
	Label    string          `json:"label"` // human-readable (url, domain, "GET /path")
	AssetID  int64           `json:"asset_id,omitempty"`
}

// SurfaceParamAddition records parameters newly observed on an endpoint that
// already existed in the previous pass (the endpoint row is not new, but its
// params[] grew). New parameters are prime testing surface on a known route.
type SurfaceParamAddition struct {
	Endpoint string   `json:"endpoint"` // "GET https://…/path"
	AssetID  int64    `json:"asset_id,omitempty"`
	Params   []string `json:"params"` // "query:id", "body:token" (sorted, deduped)
}

// SurfacePortAddition records ports newly observed open on an IP that already
// existed in the previous pass.
type SurfacePortAddition struct {
	Host    string   `json:"host"`
	AssetID int64    `json:"asset_id,omitempty"`
	Ports   []string `json:"ports"` // "443/https" (sorted, deduped)
}

// SurfaceDelta is the full diff between a previous and current surface.
type SurfaceDelta struct {
	New       []SurfaceItem          `json:"new"`
	NewParams []SurfaceParamAddition `json:"new_params"`
	NewPorts  []SurfacePortAddition  `json:"new_ports"`
	Removed   []SurfaceItem          `json:"removed"`
	PrevCount int                    `json:"prev_count"`
	CurrCount int                    `json:"curr_count"`
}

// Empty reports whether nothing changed worth alerting on.
func (d *SurfaceDelta) Empty() bool {
	return len(d.New) == 0 && len(d.NewParams) == 0 && len(d.NewPorts) == 0 && len(d.Removed) == 0
}

// TotalNew counts everything newly appeared (new assets + param/port growth).
func (d *SurfaceDelta) TotalNew() int {
	return len(d.New) + len(d.NewParams) + len(d.NewPorts)
}

// NewByCategory groups the new assets by category, preserving per-category order.
func (d *SurfaceDelta) NewByCategory() map[SurfaceCategory][]SurfaceItem {
	out := make(map[SurfaceCategory][]SurfaceItem)
	for _, it := range d.New {
		out[it.Category] = append(out[it.Category], it)
	}
	return out
}

// surfaceCategoryOf classifies an asset by its type.
func surfaceCategoryOf(a *db.Asset) SurfaceCategory {
	switch a.Type {
	case "root_domain":
		return SurfaceRootDomain
	case "subdomain":
		return SurfaceSubdomain
	case "ip":
		return SurfaceIP
	case "service":
		return SurfaceService
	case "endpoint":
		return SurfaceEndpoint
	case "app":
		return SurfaceApp
	default:
		return SurfaceOther
	}
}

// AssetSurfaceKey returns a stable identity for an asset, matching the semantics
// of the store's unique indexes so the diff lines up with how assets dedupe.
// Returns "" for an asset with no usable identity (skipped by the diff).
func AssetSurfaceKey(a *db.Asset) string {
	switch a.Type {
	case "root_domain":
		if a.Domain == "" {
			return ""
		}
		return "root:" + strings.ToLower(a.Domain)
	case "subdomain":
		if a.Domain == "" {
			return ""
		}
		return "sub:" + strings.ToLower(a.Domain) + "|" + strings.ToLower(a.RecordType)
	case "ip":
		if a.IP == "" {
			return ""
		}
		return "ip:" + a.IP
	case "app":
		if a.BundleID != "" {
			return "app:bundle:" + a.BundleID
		}
		if a.AppName != "" {
			return "app:name:" + strings.ToLower(a.AppName)
		}
		return ""
	case "service":
		if a.ServiceType == "http" || a.URL != "" {
			if a.URL == "" {
				return ""
			}
			return "svc:" + normalizeSurfaceURL(a.URL)
		}
		port := ""
		if a.Port != nil {
			port = fmt.Sprintf("%d", *a.Port)
		}
		return "svc:" + strings.ToLower(a.Domain) + "|" + a.IP + "|" + port + "|" + strings.ToLower(a.ServiceName)
	case "endpoint":
		if a.URL == "" {
			return ""
		}
		return "ep:" + strings.ToUpper(nz(a.Method, "GET")) + " " + normalizeSurfaceURL(a.URL)
	default:
		// Fall back to a best-effort identity so unknown types still diff.
		switch {
		case a.URL != "":
			return "other:" + normalizeSurfaceURL(a.URL)
		case a.Domain != "":
			return "other:" + strings.ToLower(a.Domain)
		case a.IP != "":
			return "other:" + a.IP
		default:
			return ""
		}
	}
}

// normalizeSurfaceURL lowercases scheme+host and strips a trailing "/" so two
// spellings of the same URL collapse to one identity, while preserving path case
// (paths can be case-sensitive) and the query string.
func normalizeSurfaceURL(raw string) string {
	raw = strings.TrimSpace(raw)
	scheme := ""
	rest := raw
	if i := strings.Index(raw, "://"); i >= 0 {
		scheme = strings.ToLower(raw[:i+3])
		rest = raw[i+3:]
	}
	hostEnd := strings.IndexAny(rest, "/?#")
	if hostEnd < 0 {
		return scheme + strings.ToLower(rest)
	}
	host := strings.ToLower(rest[:hostEnd])
	tail := rest[hostEnd:]
	out := scheme + host + tail
	if strings.HasSuffix(out, "/") && !strings.HasSuffix(out, "://") {
		out = strings.TrimRight(out, "/")
	}
	return out
}

// surfaceLabel renders a human-readable label for an asset.
func surfaceLabel(a *db.Asset) string {
	switch a.Type {
	case "root_domain", "subdomain":
		return a.Domain
	case "ip":
		return a.IP
	case "app":
		return nz(a.AppName, a.BundleID)
	case "service":
		if a.URL != "" {
			return a.URL
		}
		host := nz(a.Domain, a.IP)
		if a.Port != nil {
			host = fmt.Sprintf("%s:%d", host, *a.Port)
		}
		if a.ServiceName != "" {
			return host + " (" + a.ServiceName + ")"
		}
		return host
	case "endpoint":
		return strings.ToUpper(nz(a.Method, "GET")) + " " + a.URL
	default:
		return nz(a.URL, nz(a.Domain, a.IP))
	}
}

// paramNames extracts "location:name" tokens from an endpoint's params[].
func paramNames(a *db.Asset) []string {
	var names []string
	seen := map[string]struct{}{}
	for _, p := range a.Params {
		name, _ := p["name"].(string)
		if name == "" {
			continue
		}
		loc, _ := p["location"].(string)
		tok := name
		if loc != "" {
			tok = loc + ":" + name
		}
		if _, ok := seen[tok]; ok {
			continue
		}
		seen[tok] = struct{}{}
		names = append(names, tok)
	}
	sort.Strings(names)
	return names
}

// portTokens extracts "port/service" tokens from an IP's open_ports[].
func portTokens(a *db.Asset) []string {
	var toks []string
	seen := map[string]struct{}{}
	for _, p := range a.OpenPorts {
		var portStr string
		switch v := p["port"].(type) {
		case float64:
			portStr = fmt.Sprintf("%d", int(v))
		case int:
			portStr = fmt.Sprintf("%d", v)
		case int64:
			portStr = fmt.Sprintf("%d", v)
		case string:
			portStr = v
		}
		if portStr == "" {
			continue
		}
		svc, _ := p["service"].(string)
		tok := portStr
		if svc != "" {
			tok = portStr + "/" + svc
		}
		if _, ok := seen[tok]; ok {
			continue
		}
		seen[tok] = struct{}{}
		toks = append(toks, tok)
	}
	sort.Strings(toks)
	return toks
}

// subtractSorted returns the sorted tokens in cur that are not in prev.
func subtractSorted(prev, cur []string) []string {
	if len(cur) == 0 {
		return nil
	}
	prevSet := make(map[string]struct{}, len(prev))
	for _, p := range prev {
		prevSet[p] = struct{}{}
	}
	var added []string
	for _, c := range cur {
		if _, ok := prevSet[c]; !ok {
			added = append(added, c)
		}
	}
	return added
}

// SurfaceDiff computes what appeared (and disappeared) between a previous and a
// current pass over the surface. Passing a nil/empty previous makes every asset
// "new", which is exactly the continuous "everything first-seen since T" case.
func SurfaceDiff(previous, current []*db.Asset) *SurfaceDelta {
	prevByKey := make(map[string]*db.Asset, len(previous))
	for _, a := range previous {
		if a == nil {
			continue
		}
		if k := AssetSurfaceKey(a); k != "" {
			prevByKey[k] = a
		}
	}
	curByKey := make(map[string]*db.Asset, len(current))
	// Initialize the slices so an empty diff marshals as [] rather than null:
	// JSON consumers (the web panel) index these directly and a null would crash
	// them on the common "nothing new" result.
	delta := &SurfaceDelta{
		New:       []SurfaceItem{},
		NewParams: []SurfaceParamAddition{},
		NewPorts:  []SurfacePortAddition{},
		Removed:   []SurfaceItem{},
		PrevCount: len(prevByKey),
	}

	for _, a := range current {
		if a == nil {
			continue
		}
		k := AssetSurfaceKey(a)
		if k == "" {
			continue
		}
		if _, dup := curByKey[k]; dup {
			continue
		}
		curByKey[k] = a

		prev, existed := prevByKey[k]
		if !existed {
			delta.New = append(delta.New, SurfaceItem{
				Category: surfaceCategoryOf(a),
				Key:      k,
				Label:    surfaceLabel(a),
				AssetID:  a.ID,
			})
			continue
		}
		// Asset already known: look for grown params (endpoints) / ports (IPs).
		if a.Type == "endpoint" {
			if added := subtractSorted(paramNames(prev), paramNames(a)); len(added) > 0 {
				delta.NewParams = append(delta.NewParams, SurfaceParamAddition{
					Endpoint: surfaceLabel(a),
					AssetID:  a.ID,
					Params:   added,
				})
			}
		}
		if a.Type == "ip" {
			if added := subtractSorted(portTokens(prev), portTokens(a)); len(added) > 0 {
				delta.NewPorts = append(delta.NewPorts, SurfacePortAddition{
					Host:    surfaceLabel(a),
					AssetID: a.ID,
					Ports:   added,
				})
			}
		}
	}
	delta.CurrCount = len(curByKey)

	// Removed: in previous, absent from current. Only meaningful with a real
	// previous set; skipped entirely when previous is empty.
	if len(prevByKey) > 0 {
		for k, a := range prevByKey {
			if _, ok := curByKey[k]; !ok {
				delta.Removed = append(delta.Removed, SurfaceItem{
					Category: surfaceCategoryOf(a),
					Key:      k,
					Label:    surfaceLabel(a),
					AssetID:  a.ID,
				})
			}
		}
	}

	sortSurfaceItems(delta.New)
	sortSurfaceItems(delta.Removed)
	sort.SliceStable(delta.NewParams, func(i, j int) bool { return delta.NewParams[i].Endpoint < delta.NewParams[j].Endpoint })
	sort.SliceStable(delta.NewPorts, func(i, j int) bool { return delta.NewPorts[i].Host < delta.NewPorts[j].Host })
	return delta
}

func sortSurfaceItems(items []SurfaceItem) {
	sort.SliceStable(items, func(i, j int) bool {
		ri, rj := surfaceCategoryRank(items[i].Category), surfaceCategoryRank(items[j].Category)
		if ri != rj {
			return ri < rj
		}
		return items[i].Label < items[j].Label
	})
}

func surfaceCategoryRank(c SurfaceCategory) int {
	for i, cat := range surfaceCategoryOrder {
		if cat == c {
			return i
		}
	}
	return len(surfaceCategoryOrder)
}

// FreshSurfaceSince builds a delta from only the assets first-seen since a
// baseline time (previous empty): every one is a new asset. This is the
// lightweight, storage-free continuous path driven by the assets.created_at
// column. Param/port growth on pre-existing rows is not visible this way (that
// needs a stored snapshot and the two-argument SurfaceDiff).
func FreshSurfaceSince(newAssets []*db.Asset) *SurfaceDelta {
	return SurfaceDiff(nil, newAssets)
}

// SurfaceDiffMarkdown renders a shareable "fresh attack surface" alert report.
// since, when non-zero, is shown as the baseline the delta is measured from.
func SurfaceDiffMarkdown(d *SurfaceDelta, since, generatedAt time.Time) string {
	var b strings.Builder
	b.WriteString("# Fresh Attack Surface\n\n")
	fmt.Fprintf(&b, "- **Generated at**: %s\n", generatedAt.Format("2006-01-02 15:04:05"))
	if !since.IsZero() {
		fmt.Fprintf(&b, "- **Since**: %s\n", since.Format("2006-01-02 15:04:05"))
	}
	fmt.Fprintf(&b, "- **New assets**: %d · **endpoints with new params**: %d · **hosts with new ports**: %d\n",
		len(d.New), len(d.NewParams), len(d.NewPorts))
	if len(d.Removed) > 0 {
		fmt.Fprintf(&b, "- **Disappeared**: %d\n", len(d.Removed))
	}
	b.WriteString("\n")

	if d.Empty() {
		b.WriteString("_No surface change detected._\n")
		return b.String()
	}

	byCat := d.NewByCategory()
	for _, cat := range surfaceCategoryOrder {
		items := byCat[cat]
		if len(items) == 0 {
			continue
		}
		fmt.Fprintf(&b, "## %s (%d)\n\n", surfaceCategoryLabel[cat], len(items))
		for _, it := range items {
			if it.AssetID > 0 {
				fmt.Fprintf(&b, "- `%s` _(asset #%d)_\n", surfaceInlineCode(it.Label), it.AssetID)
			} else {
				fmt.Fprintf(&b, "- `%s`\n", surfaceInlineCode(it.Label))
			}
		}
		b.WriteString("\n")
	}

	if len(d.NewParams) > 0 {
		fmt.Fprintf(&b, "## New parameters on known endpoints (%d)\n\n", len(d.NewParams))
		for _, p := range d.NewParams {
			fmt.Fprintf(&b, "- `%s` — %s\n", surfaceInlineCode(p.Endpoint), strings.Join(p.Params, ", "))
		}
		b.WriteString("\n")
	}

	if len(d.NewPorts) > 0 {
		fmt.Fprintf(&b, "## New open ports on known hosts (%d)\n\n", len(d.NewPorts))
		for _, p := range d.NewPorts {
			fmt.Fprintf(&b, "- `%s` — %s\n", surfaceInlineCode(p.Host), strings.Join(p.Ports, ", "))
		}
		b.WriteString("\n")
	}

	if len(d.Removed) > 0 {
		fmt.Fprintf(&b, "## Disappeared since baseline (%d)\n\n", len(d.Removed))
		for _, it := range d.Removed {
			fmt.Fprintf(&b, "- `%s`\n", surfaceInlineCode(it.Label))
		}
		b.WriteString("\n")
	}
	return b.String()
}

// surfaceInlineCode neutralizes backticks so a label can sit inside `…` without
// breaking out of the inline-code span in the rendered Markdown.
func surfaceInlineCode(s string) string {
	return strings.ReplaceAll(s, "`", "'")
}
