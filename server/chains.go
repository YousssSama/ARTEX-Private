package server

import (
	"net/http"
	"strconv"

	"github.com/Autumn-27/artex/report"
)

// ChainDTO is one detected exploitation chain, in the frontend's string-id shape.
// It mirrors report.Chain but renders finding ids as strings for consistency with
// FindingDTO.FindingID (the handle the Findings page uses).
type ChainDTO struct {
	Rule       string         `json:"rule"`
	Title      string         `json:"title"`
	Severity   string         `json:"severity"`
	Impact     string         `json:"impact"`
	Score      int            `json:"score"`
	Rationale  string         `json:"rationale"`
	FindingIDs []string       `json:"finding_ids"`
	Steps      []ChainStepDTO `json:"steps"`
}

// ChainStepDTO is one link of a chain: the finding that plays a given role.
type ChainStepDTO struct {
	FindingID string `json:"finding_id"`
	Role      string `json:"role"`
	Class     string `json:"class"`
	Title     string `json:"title"`
	Severity  string `json:"severity"`
}

func chainFromReport(c report.Chain) ChainDTO {
	ids := make([]string, len(c.FindingIDs))
	for i, id := range c.FindingIDs {
		ids[i] = strconv.FormatInt(id, 10)
	}
	steps := make([]ChainStepDTO, len(c.Steps))
	for i, s := range c.Steps {
		steps[i] = ChainStepDTO{
			FindingID: strconv.FormatInt(s.FindingID, 10),
			Role:      s.Role,
			Class:     s.Class,
			Title:     s.Title,
			Severity:  s.Severity,
		}
	}
	return ChainDTO{
		Rule:       c.Rule,
		Title:      c.Title,
		Severity:   c.Severity,
		Impact:     c.Impact,
		Score:      c.Score,
		Rationale:  c.Rationale,
		FindingIDs: ids,
		Steps:      steps,
	}
}

// findingChains serves the exploitation chains detected over the current findings
// — isolated findings that combine into a higher-impact result. It honours the
// same company/filter query params as the Findings list (findingFilterFromQuery),
// so the dashboard can scope chains to the active company. Read-only, deterministic.
func (s *Server) findingChains(w http.ResponseWriter, r *http.Request) {
	fs, err := s.m.pg.ListFindingsFiltered(findingFilterFromQuery(r.URL.Query()), 1000)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	chains := report.DetectChains(fs)
	out := make([]ChainDTO, 0, len(chains))
	for _, c := range chains {
		out = append(out, chainFromReport(c))
	}
	writeJSON(w, 200, out)
}
