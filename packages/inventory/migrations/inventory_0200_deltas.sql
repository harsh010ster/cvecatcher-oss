-- WP-74 incremental inventory: what each inventory run changed per target (contracts v0.6 InventoryDelta).
-- Tenant data: RLS (FORCE) on tenant_id, grants to vc_app. Kept as history (audit, VEX, SLA: "when did this
-- version arrive, in which commit"); retention follows the SBOM retention (PgInventoryDeltaRepository.prune).

CREATE TABLE inventory_deltas (
  tenant_id      TEXT        NOT NULL,
  id             TEXT        NOT NULL,
  target_id      TEXT        NOT NULL,
  from_sbom_id   TEXT,
  to_sbom_id     TEXT        NOT NULL,
  from_revision  TEXT,
  to_revision    TEXT        NOT NULL,
  created_at     TIMESTAMPTZ NOT NULL,
  added          JSONB       NOT NULL,
  removed        JSONB       NOT NULL,
  changed        JSONB       NOT NULL,
  PRIMARY KEY (tenant_id, id),
  FOREIGN KEY (tenant_id, target_id) REFERENCES targets (tenant_id, id) ON DELETE CASCADE
);
CREATE INDEX inventory_deltas_target_created_idx ON inventory_deltas (tenant_id, target_id, created_at DESC);

ALTER TABLE inventory_deltas ENABLE ROW LEVEL SECURITY;
ALTER TABLE inventory_deltas FORCE ROW LEVEL SECURITY;
CREATE POLICY tenant_isolation ON inventory_deltas
  USING (tenant_id = current_setting('app.tenant_id', true))
  WITH CHECK (tenant_id = current_setting('app.tenant_id', true));
GRANT SELECT, INSERT, UPDATE, DELETE ON inventory_deltas TO vc_app;
