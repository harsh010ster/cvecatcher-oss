#!/bin/bash
# Runs once, on the first start of an empty data volume (docker-entrypoint-initdb.d), as the superuser.
# - vc_app: the NOLOGIN role every app switches to (SET LOCAL ROLE) so row-level security applies. migrate() would
#   create it too; creating it here lets the grants below name it from the first start.
# - temporal: owns the temporal and temporal_visibility databases (created here; auto-setup only adds the schema).
# - vc_api, vc_worker, vc_bridge: the apps' logins to the product database (least privilege). Not superusers,
#   no BYPASSRLS: they reach tenant data only as vc_app, under row-level security. Their table grants are applied by
#   the migrate service after the migrations (migrate/roles.mjs), which also re-asserts these attributes and the
#   passwords on every start (so this file's part matters only until the first migrate run).
# - replication lines in pg_hba.conf for pg_basebackup (local base backups for point-in-time recovery).
set -euo pipefail
: "${TEMPORAL_DB_PASSWORD:?}" "${VC_DB_API_PASSWORD:?}" "${VC_DB_WORKER_PASSWORD:?}" "${VC_DB_BRIDGE_PASSWORD:?}"

psql -v ON_ERROR_STOP=1 --username "$POSTGRES_USER" --dbname "$POSTGRES_DB" \
  -v temporal_pw="$TEMPORAL_DB_PASSWORD" \
  -v api_pw="$VC_DB_API_PASSWORD" -v worker_pw="$VC_DB_WORKER_PASSWORD" -v bridge_pw="$VC_DB_BRIDGE_PASSWORD" <<'SQL'
CREATE ROLE vc_app NOLOGIN;
CREATE ROLE temporal LOGIN PASSWORD :'temporal_pw';
CREATE DATABASE temporal OWNER temporal;
CREATE DATABASE temporal_visibility OWNER temporal;
REVOKE CONNECT ON DATABASE temporal FROM PUBLIC;
REVOKE CONNECT ON DATABASE temporal_visibility FROM PUBLIC;
GRANT CONNECT ON DATABASE temporal, temporal_visibility TO temporal;
REVOKE CONNECT ON DATABASE cvecatcher FROM PUBLIC;
CREATE ROLE vc_api LOGIN NOSUPERUSER NOBYPASSRLS NOCREATEDB NOCREATEROLE PASSWORD :'api_pw';
CREATE ROLE vc_worker LOGIN NOSUPERUSER NOBYPASSRLS NOCREATEDB NOCREATEROLE PASSWORD :'worker_pw';
CREATE ROLE vc_bridge LOGIN NOSUPERUSER NOBYPASSRLS NOCREATEDB NOCREATEROLE PASSWORD :'bridge_pw';
GRANT vc_app TO vc_api, vc_worker, vc_bridge;
GRANT CONNECT ON DATABASE cvecatcher TO vc_api, vc_worker, vc_bridge;
SQL

# Same address rules as the image's default "host all all all scram-sha-256" line, for the replication pseudo-database.
echo "host replication ${POSTGRES_USER} all scram-sha-256" >> "$PGDATA/pg_hba.conf"
