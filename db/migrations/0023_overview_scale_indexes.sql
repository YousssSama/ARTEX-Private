-- graph_overview reads intents by state every planner round and at every
-- worker intent start (running_intents, the finished-intent window,
-- paused_intents, done/open counts). With only idx_expnodes_part
-- (exploration_id, kind) each of those reads every intent of the exploration
-- and filters the state on the heap; this index serves them directly, and the
-- trailing id keeps a single-state read in newest-first order.
--
-- Plain CREATE INDEX: migrations run inside a transaction, where CONCURRENTLY
-- is not allowed. schema.sql mirrors it with IF NOT EXISTS, so on a fresh
-- database this file is a no-op.
CREATE INDEX IF NOT EXISTS idx_expnodes_kind_state
    ON exploration_nodes(exploration_id, kind, state, id);
