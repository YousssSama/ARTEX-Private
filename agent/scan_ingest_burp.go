package agent

import (
	"encoding/xml"
	"errors"
	"fmt"
	"io"
	"net"
	"strings"
)

// ---- Burp Suite issues XML ----
//
// Burp Suite exports scanner/proxy issues as an XML document:
//
//	<issues burpVersion="...">
//	  <issue>
//	    <name>Cross-site scripting (reflected)</name>
//	    <host ip="1.2.3.4">https://example.com</host>
//	    <path>/search</path>
//	    <location>/search?q=...</location>
//	    <severity>High</severity>
//	    <confidence>Certain</confidence>
//	    <type>2097408</type>
//	  </issue>
//	</issues>
//
// Bug-bounty researchers live in Burp, so letting ARTEX seed its asset/finding
// graph from a saved Burp session closes the one scanner-import gap next to
// nmap/nuclei/httpx/ffuf. Like nuclei, each issue is recorded as an *unverified*
// tool_output fact (never a finding): a Burp issue is a lead until the planner
// checks it. The scanned host (not the matched path) becomes the asset.

type burpHostRef struct {
	IP  string `xml:"ip,attr"`
	URL string `xml:",chardata"`
}

type burpIssue struct {
	Name       string      `xml:"name"`
	Host       burpHostRef `xml:"host"`
	Path       string      `xml:"path"`
	Location   string      `xml:"location"`
	Severity   string      `xml:"severity"`
	Confidence string      `xml:"confidence"`
	Type       string      `xml:"type"`
}

// readBurpXML streams a Burp issues export, decoding one <issue> at a time so a
// large file never loads whole. Mirrors readNmapXML's token loop and partial
// tolerance: once any issue was read, a later decode error truncates rather than
// discarding what parsed.
func readBurpXML(r io.Reader, s *scanIngest) error {
	dec := xml.NewDecoder(r)
	// encoding/xml does not resolve external entities; refuse any custom entity
	// map so a crafted DTD cannot expand, matching the inert-ingestion contract.
	dec.Entity = map[string]string{}
	root := false
	for {
		tok, err := dec.Token()
		if errors.Is(err, io.EOF) {
			if !root {
				return errors.New("no issues element")
			}
			return nil
		}
		if err == nil {
			se, ok := tok.(xml.StartElement)
			root = root || (ok && se.Name.Local == "issues")
			if !ok || se.Name.Local != "issue" {
				continue
			}
			var is burpIssue
			if err = dec.DecodeElement(&is, &se); err == nil {
				s.addBurpIssue(is)
				continue
			}
		}
		if s.Events == 0 {
			return err
		}
		s.Truncated = true
		return nil
	}
}

func normalizeBurpSeverity(sev string) string {
	switch strings.ToLower(strings.TrimSpace(sev)) {
	case "information", "info", "informational":
		return "info"
	case "low":
		return "low"
	case "medium":
		return "medium"
	case "high":
		return "high"
	case "critical":
		return "critical"
	default:
		return "unknown"
	}
}

// addBurpIssue records one Burp issue as an unverified tool_output fact and the
// scanned host as an asset, mirroring addNuclei.
func (s *scanIngest) addBurpIssue(is burpIssue) {
	if s.full() {
		return
	}
	hostURL := strings.TrimSpace(is.Host.URL)
	host := scanHostOf(hostURL)
	if host == "" {
		host = scanHost(strings.TrimSpace(is.Host.IP))
	}
	name := strings.TrimSpace(is.Name)
	if host == "" || name == "" {
		s.Skipped++
		return
	}
	sev := normalizeBurpSeverity(is.Severity)
	conf := strings.ToLower(strings.TrimSpace(is.Confidence))
	if conf == "" {
		conf = "unknown"
	}
	path := strings.TrimSpace(is.Path)

	s.Events++
	s.hosts[host] = true
	// The matched URL (host + path or the fuller location) feeds url coverage.
	for _, cand := range []string{hostURL + path, hostURL + strings.TrimSpace(is.Location), hostURL} {
		if u, _ := scanURL(cand); u != "" {
			s.urls[u] = true
			break
		}
	}
	switch u, _ := scanURL(hostURL); {
	case u != "":
		s.Assets = append(s.Assets, assetInputItem{Type: "service", URL: u})
	case net.ParseIP(host) != nil:
		s.Assets = append(s.Assets, assetInputItem{Type: "ip", IP: host})
	default:
		s.Assets = append(s.Assets, assetInputItem{Type: "subdomain", Domain: host})
	}

	s.note("issues", name+" ("+sev+") on "+host)
	s.fact(
		fmt.Sprintf("burp: issue %q (severity %s, confidence %s) on %s%s; unverified scanner result", name, sev, conf, host, path),
		map[string]any{
			"name":       name,
			"host":       stripUserinfo(hostURL),
			"path":       path,
			"location":   stripUserinfo(strings.TrimSpace(is.Location)),
			"severity":   sev,
			"confidence": conf,
			"type":       strings.TrimSpace(is.Type),
		})
}
