-- The console no longer renders or stores edge.env profiles: edge nodes are
-- installed from the deb/rpm packages with NODE_ID / NODE_REGION / CONTROL_URL /
-- AGENT_TOKEN. Drop the column that held the wizard's JSON blob; it only ever
-- carried derived configuration, and keeping it would leave stale secrets
-- behind for no reader.
ALTER TABLE edge_nodes DROP COLUMN IF EXISTS edge_profile;
