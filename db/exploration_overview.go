package db

import (
	"context"
	"fmt"
	"unicode"
)

// Bounded reads behind graph_overview. The overview runs every planner round
// and at every worker intent start, so each query here returns at most the rows
// the overview shows (or a light projection without payload), keeping its cost
// independent of the size of the exploration graph.

// NodeState is the payload-free projection of an exploration node: enough to
// compute the cold-digest hot set without decoding any JSON.
type NodeState struct {
	ID    int64
	Kind  string
	State string
}

// NodeStates lists every node of this exploration as (id, kind, state), in no
// particular order (sorting the whole graph would cost more than reading it).
// It reads no payload.
func (s *ExplorationStore) NodeStates() ([]NodeState, error) {
	rows, err := s.db.Query(`SELECT id, kind, state FROM exploration_nodes WHERE exploration_id=$1`, s.expID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []NodeState
	for rows.Next() {
		var n NodeState
		if err := rows.Scan(&n.ID, &n.Kind, &n.State); err != nil {
			return nil, err
		}
		out = append(out, n)
	}
	return out, rows.Err()
}

// AllEdges lists every edge of this exploration, unordered and unlimited —
// the cold-digest hot set walks the whole graph and needs no order.
func (s *ExplorationStore) AllEdges() ([]Edge, error) {
	rows, err := s.db.Query(`SELECT src_id, rel, dst_id FROM exploration_edges WHERE exploration_id=$1`, s.expID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []Edge
	for rows.Next() {
		var e Edge
		if err := rows.Scan(&e.From, &e.Rel, &e.To); err != nil {
			return nil, err
		}
		out = append(out, e)
	}
	return out, rows.Err()
}

// CountByKind counts this exploration's nodes of one kind.
func (s *ExplorationStore) CountByKind(kind string) (int, error) {
	return s.countByKindFiltered(kind, "")
}

// goSpaceChars is every rune strings.TrimSpace trims (unicode.IsSpace), so the
// SQL BTRIM below strips exactly what the Go status normalization strips.
var goSpaceChars = func() string {
	var b []rune
	for _, rg := range unicode.White_Space.R16 {
		for r := rune(rg.Lo); r <= rune(rg.Hi); r += rune(rg.Stride) {
			if unicode.IsSpace(r) {
				b = append(b, r)
			}
		}
	}
	for _, rg := range unicode.White_Space.R32 {
		for r := rune(rg.Lo); r <= rune(rg.Hi); r += rune(rg.Stride) {
			if unicode.IsSpace(r) {
				b = append(b, r)
			}
		}
	}
	return string(b)
}()

// findingStatusExpr normalizes a finding node's mirrored triage label the way
// agent.findingPayloadStatus does in Go: a missing or non-string status is "",
// surrounding whitespace (the unicode.IsSpace set, passed as $4) is trimmed and
// the result is lower-cased.
const findingStatusExpr = `LOWER(BTRIM(CASE WHEN jsonb_typeof(payload->'status')='string' THEN payload->>'status' ELSE '' END, $4))`

// CountActionableFindings counts this exploration's finding nodes whose
// mirrored triage status does not invalidate a goal — graph_overview's
// findings_total. The status list is GoalInvalidatingFindingStatuses, the same
// one FindingStatusInvalidatesGoal reads, so SQL and Go cannot drift.
func (s *ExplorationStore) CountActionableFindings() (int, error) {
	var n int
	err := s.db.QueryRow(`SELECT COUNT(*) FROM exploration_nodes
WHERE exploration_id=$1 AND kind=$2 AND NOT (`+findingStatusExpr+` = ANY($3::text[]))`,
		s.expID, KindFinding, GoalInvalidatingFindingStatuses, goSpaceChars).Scan(&n)
	return n, err
}

// ListByKindStates lists up to limit nodes of one kind in any of the given
// states, newest first. The filter is applied in SQL, so an old node in the
// requested state is not hidden by newer nodes in other states.
func (s *ExplorationStore) ListByKindStates(kind string, states []string, limit int) ([]*Node, error) {
	if limit <= 0 {
		limit = 300
	}
	rows, err := s.db.Query(`SELECT `+nodeCols+` FROM exploration_nodes
WHERE exploration_id=$1 AND kind=$2 AND state = ANY($3::text[])
ORDER BY id DESC LIMIT $4`, s.expID, kind, states, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	return scanNodes(rows)
}

// ListByKindPageExcluding is ListByKindPage that also skips the given node ids
// in SQL (e.g. members folded into a cold digest), so a caller looking for the
// newest N visible nodes does not page through rows it would discard anyway.
func (s *ExplorationStore) ListByKindPageExcluding(kind string, before int64, limit int, exclude []int64) ([]*Node, bool, error) {
	if limit <= 0 {
		limit = 300
	}
	if exclude == nil {
		exclude = []int64{}
	}
	rows, err := s.db.Query(`SELECT `+nodeCols+` FROM exploration_nodes
WHERE exploration_id=$1 AND kind=$2 AND ($3 <= 0 OR id < $3) AND NOT (id = ANY($4::bigint[]))
ORDER BY id DESC LIMIT $5`, s.expID, kind, before, exclude, limit+1)
	if err != nil {
		return nil, false, fmt.Errorf("list %s page: %w", kind, err)
	}
	defer rows.Close()
	nodes, err := scanNodes(rows)
	if err != nil {
		return nil, false, err
	}
	hasMore := len(nodes) > limit
	if hasMore {
		nodes = nodes[:limit]
	}
	return nodes, hasMore, nil
}

// Database returns the handle this store reads through. Process-local caches
// key on it so two handles (two databases) never share an entry.
func (s *ExplorationStore) Database() *DB { return s.db }

// GraphVersion returns this exploration's graph change counter (migration
// 0025): it moves in the same transaction as any committed change to the
// exploration's nodes (heartbeat-only updates excepted), edges or anchors, so
// two reads returning the same value saw the same graph. An exploration whose
// graph was never written reads 0.
func (s *ExplorationStore) GraphVersion(ctx context.Context) (int64, error) {
	var v int64
	err := s.db.QueryRowContext(ctx, `SELECT COALESCE((SELECT version FROM exploration_graph_versions WHERE exploration_id=$1), 0)`, s.expID).Scan(&v)
	return v, err
}
