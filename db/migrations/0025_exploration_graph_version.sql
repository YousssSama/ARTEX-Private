-- graph_version: a per-exploration change counter that keys the process-local
-- graph_overview cache (agent/overview_cache.go). It moves whenever a row the
-- overview can read changes: exploration_nodes, exploration_edges (including
-- the covers edges of cold digests) and exploration_anchors.
--
-- The counter lives in its own table instead of a column on explorations:
-- explorations rows are also updated by BumpRound, retarget and archive
-- restore, and an UPDATE there would both move explorations.updated_at and
-- lock the row those transactions need.
--
-- The triggers are DEFERRABLE INITIALLY DEFERRED constraint triggers, so the
-- counter row is locked only while the writing transaction commits, after it
-- has taken every other lock it needs. Concurrent writers of one exploration
-- (parallel workers adding facts) therefore queue only for that final step and
-- cannot deadlock on it, and the bump is visible atomically with the data. A
-- transaction-local setting makes the bump happen once per transaction and
-- exploration, so a bulk insert of N rows costs one UPDATE, not N.
--
-- Updates that only touch the claim heartbeat (updated_at, last_heartbeat_at,
-- unclaim_token) do not move the version: running workers heartbeat every few
-- seconds and the overview reads none of these columns.
--
-- Deferred events have one consequence for later DDL: PostgreSQL refuses
-- ALTER TABLE on exploration_nodes/edges/anchors while the same transaction
-- holds pending trigger events, so a migration that writes to these tables and
-- then alters them must run SET CONSTRAINTS ALL IMMEDIATE in between.
--
-- schema.sql mirrors this file idempotently, so on a fresh database it is a
-- no-op.
CREATE TABLE IF NOT EXISTS exploration_graph_versions (
    exploration_id BIGINT PRIMARY KEY REFERENCES explorations(id) ON DELETE CASCADE,
    version        BIGINT NOT NULL DEFAULT 0
);

CREATE OR REPLACE FUNCTION bump_exploration_graph_version(exp BIGINT) RETURNS void AS $$
DECLARE
    flag TEXT;
BEGIN
    IF exp IS NULL THEN
        RETURN;
    END IF;
    flag := 'artex.graph_version_bumped_' || exp;
    IF current_setting(flag, true) = '1' THEN
        RETURN;
    END IF;
    PERFORM set_config(flag, '1', true);
    -- The EXISTS guard skips an exploration deleted in this same transaction
    -- (the cascade fires these triggers too); inserting its row would violate
    -- the foreign key at commit.
    INSERT INTO exploration_graph_versions (exploration_id, version)
    SELECT exp, 1 WHERE EXISTS (SELECT 1 FROM explorations WHERE id = exp)
    ON CONFLICT (exploration_id)
    DO UPDATE SET version = exploration_graph_versions.version + 1;
END
$$ LANGUAGE plpgsql;

CREATE OR REPLACE FUNCTION exploration_graph_version_trg() RETURNS trigger AS $$
DECLARE
    exp BIGINT;
BEGIN
    IF TG_TABLE_NAME = 'exploration_anchors' THEN
        SELECT n.exploration_id INTO exp FROM exploration_nodes n
         WHERE n.id = CASE WHEN TG_OP = 'DELETE' THEN OLD.node_id ELSE NEW.node_id END;
        PERFORM bump_exploration_graph_version(exp);
        RETURN NULL;
    END IF;
    IF TG_OP <> 'INSERT' THEN
        PERFORM bump_exploration_graph_version(OLD.exploration_id);
    END IF;
    IF TG_OP <> 'DELETE' THEN
        PERFORM bump_exploration_graph_version(NEW.exploration_id);
    END IF;
    RETURN NULL;
END
$$ LANGUAGE plpgsql;

DROP TRIGGER IF EXISTS trg_expnodes_graph_version ON exploration_nodes;
CREATE CONSTRAINT TRIGGER trg_expnodes_graph_version
    AFTER INSERT OR DELETE ON exploration_nodes
    DEFERRABLE INITIALLY DEFERRED
    FOR EACH ROW EXECUTE FUNCTION exploration_graph_version_trg();
DROP TRIGGER IF EXISTS trg_expnodes_graph_version_upd ON exploration_nodes;
CREATE CONSTRAINT TRIGGER trg_expnodes_graph_version_upd
    AFTER UPDATE ON exploration_nodes
    DEFERRABLE INITIALLY DEFERRED
    FOR EACH ROW
    WHEN ((to_jsonb(OLD) - ARRAY['updated_at','last_heartbeat_at','unclaim_token'])
          IS DISTINCT FROM
          (to_jsonb(NEW) - ARRAY['updated_at','last_heartbeat_at','unclaim_token']))
    EXECUTE FUNCTION exploration_graph_version_trg();
DROP TRIGGER IF EXISTS trg_expedges_graph_version ON exploration_edges;
CREATE CONSTRAINT TRIGGER trg_expedges_graph_version
    AFTER INSERT OR UPDATE OR DELETE ON exploration_edges
    DEFERRABLE INITIALLY DEFERRED
    FOR EACH ROW EXECUTE FUNCTION exploration_graph_version_trg();
DROP TRIGGER IF EXISTS trg_expanchors_graph_version ON exploration_anchors;
CREATE CONSTRAINT TRIGGER trg_expanchors_graph_version
    AFTER INSERT OR UPDATE OR DELETE ON exploration_anchors
    DEFERRABLE INITIALLY DEFERRED
    FOR EACH ROW EXECUTE FUNCTION exploration_graph_version_trg();
