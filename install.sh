#!/usr/bin/env bash
#
# Lagran CDN component installer.
#
# Usage:
#   install.sh control
#   install.sh edge
#   install.sh dns
#   install.sh frontend
#
# Remote one-line:
#   curl -fsSL https://raw.githubusercontent.com/Lagran93/Lagran/main/install.sh \
#     | sudo env LAGRAN_REPO=Lagran93/Lagran bash -s -- control
#
# Each component is installed independently. A release bundle is downloaded
# once, but only the selected binary/config/service is installed.
set -Eeuo pipefail

REPO="${LAGRAN_REPO:-${GITHUB_REPOSITORY:-Lagran93/Lagran}}"
VERSION="${LAGRAN_VERSION:-latest}"
PREFIX="${LAGRAN_PREFIX:-/opt/lagran}"
# Binaries default to /usr/bin so systemd units and the privileged updater can
# find them without needing a custom prefix. Override with LAGRAN_BIN_DIR.
BIN_DIR="${LAGRAN_BIN_DIR:-/usr/bin}"
WEB_DIR="${LAGRAN_WEB_DIR:-$PREFIX/web}"
CONF_DIR="${LAGRAN_CONF_DIR:-/etc/lagran}"
DATA_DIR="${LAGRAN_DATA_DIR:-/var/lib/lagran}"
LOG_DIR="${LAGRAN_LOG_DIR:-/var/log/lagran}"
START_SERVICE=1
WITH_CADDY=0
COMPONENT=""
STAGE=""
TMP=""

usage() {
  cat <<'EOF'
Usage: install.sh <control|edge|dns|frontend> [options]

Components:
  control    install lagran-control, database bootstrap, systemd service
  edge       install lagran-edge and edge.env, systemd service
  dns        install lagran-dns and dns.env, systemd service
  frontend   install static Nuxt output into /opt/lagran/web

Options:
  --repo <owner/repo>   GitHub repository (or LAGRAN_REPO)
  --version <tag>       Release tag, e.g. v1.2.3; default: latest
  --prefix <dir>        Web asset prefix; default: /opt/lagran
                        (binaries go to /usr/bin, override with LAGRAN_BIN_DIR)
  --with-caddy          frontend only: write a Caddyfile example
  --no-start            install files/units but do not start systemd
  -h, --help

Environment:
  LAGRAN_REPO=<owner/repo>       GitHub repository
  LAGRAN_VERSION=v1.2.3          Release tag
  LAGRAN_PREFIX=/opt/lagran      Web asset prefix (does not affect binaries)
  LAGRAN_BIN_DIR=/usr/bin        Where binaries and updater scripts are installed
  LAGRAN_DATABASE_URL=...        control: existing PostgreSQL URL
  LAGRAN_DB_PASSWORD=...         control: password for new lagran role
  LAGRAN_DB_NAME=lagran          control: database name
  LAGRAN_DB_USER=lagran          control: role name
  LAGRAN_JWT_SECRET=...          control: override generated JWT secret
  LAGRAN_AGENT_TOKEN=...         control: global DNS/agent token
  LAGRAN_WAF_RULEPACK_SECRET=... control+edge: sign WAF rulepacks (auto-generated)
  CHALLENGE_SECRET=...           edge: shared challenge/clearance HMAC key (auto-generated)
  LAGRAN_REDIS_URL=...           control: optional Redis URL
  LAGRAN_SEED_DEMO=true|false    control: seed demo account (default false)
  LAGRAN_CONTROL_BIND=...        control: default 0.0.0.0:8080
  LAGRAN_CONTROL_PUBLIC_URL=...  control: public HTTPS URL (alias: CONTROL_PUBLIC_URL)

  AGENT_TOKEN=...                edge/dns: required node/global token
  NODE_ID=...                    edge: node id, default hostname
  CONTROL_URL=...                edge/dns: default http://127.0.0.1:8080
  AGENT_URL=...                  edge: control callback URL
  EDGE_LISTEN=...                edge: default 0.0.0.0:80
  EDGE_ADMIN_LISTEN=...          edge: default 127.0.0.1:8081
  REDIS_URL=...                  edge: optional shared CC sliding-window Redis
  CC_REDIS_PREFIX=...            edge: default lagran:cc
  CC_REDIS_TIMEOUT_MS=...        edge: cross-node CC Redis budget (default 50)
  RATE_LIMIT_REDIS_PREFIX=...    edge: default lagran:rate
  LARGE_CACHE_ENABLED=true|false edge: large-object disk cache (default false)
  LARGE_CACHE_DIR=...            edge: default /var/lib/lagran/edge/large-cache
  LARGE_CACHE_MAX_OBJECT_BYTES=  edge: default 1 GiB
  LARGE_CACHE_FILL_MAX_BYTES=    edge: default 0 (object max); per-object fill cap
  LARGE_CACHE_CHUNK_BYTES=       edge: fixed Range chunk size (default 1 MiB)
  LARGE_CACHE_FILL_QUEUE_BYTES=  edge: per-fill write queue bytes (default 128 MiB)
  LARGE_CACHE_FILL_QUEUE_TOTAL_BYTES= edge: process fill queue budget (default 256 MiB)
  LARGE_CACHE_MIN_FREE_BYTES=   edge: filesystem free-space floor (default 1 GiB)
  PUBLIC_IP=...                  edge: public IP for GeoDNS
  NODE_REGION=...                edge: region label
  DNS_ZONE=...                   dns: default edge.lagranedge.com
  DNS_NS_NAME=...                dns: NS names
  DNS_NS_IP=...                  dns: glue IPs
  DNS_LISTEN=...                 dns: default 0.0.0.0:53
EOF
}

# Extract a release tarball, rejecting entries that would escape the target.
#
# `tar -xzf` honours absolute paths and `../` components, so a tampered archive
# can overwrite arbitrary files as root even when its checksum matches (a bundle
# built by a compromised CI runner sums correctly too). Only plain relative paths
# are accepted, and any link member is refused: a release bundle needs neither.
safe_extract() {
  local archive="$1" dest="$2" names verbose line found_link=0
  names="$(tar -tzf "${archive}" 2>/dev/null)" || { die "cannot list archive ${archive}"; return 1; }
  case "${names}" in
    /*) die "archive contains an absolute path; refusing to extract ${archive}"; return 1 ;;
  esac
  if grep -qE '(^|/)[.][.](/|$)' <<< "${names}"; then
    die "archive contains an entry that escapes its destination"
    return 1
  fi
  verbose="$(tar -tvzf "${archive}" 2>/dev/null)" || { die "cannot inspect archive ${archive}"; return 1; }
  while IFS= read -r line; do
    case "${line}" in
      l*|h*) found_link=1; break ;;
    esac
  done <<< "${verbose}"
  if [[ "${found_link}" -eq 1 ]]; then
    die "archive contains link entries; refusing to extract ${archive}"
    return 1
  fi
  tar --no-same-owner --no-same-permissions -xzf "${archive}" -C "${dest}"
}

die() { printf 'error: %s\n' "$*" >&2; exit 1; }
log() { printf '\n==> %s\n' "$*"; }
warn() { printf 'warning: %s\n' "$*" >&2; }

parse_args() {
  [[ $# -ge 1 ]] || { usage; exit 1; }
  case "${1:-}" in
    -h|--help) usage; exit 0 ;;
    control|edge|dns|frontend) COMPONENT="$1"; shift ;;
    *) die "expected one of: control, edge, dns, frontend" ;;
  esac
  while [[ $# -gt 0 ]]; do
    case "$1" in
      --repo) REPO="${2:-}"; shift 2 ;;
      --repo=*) REPO="${1#*=}"; shift ;;
      --version) VERSION="${2:-}"; shift 2 ;;
      --version=*) VERSION="${1#*=}"; shift ;;
      --prefix) PREFIX="${2:-}"; shift 2 ;;
      --prefix=*) PREFIX="${1#*=}"; shift ;;
      --with-caddy) WITH_CADDY=1; shift ;;
      --no-start) START_SERVICE=0; shift ;;
      -h|--help) usage; exit 0 ;;
      *) die "unknown option: $1" ;;
    esac
  done
  BIN_DIR="${LAGRAN_BIN_DIR:-/usr/bin}"
  WEB_DIR="${LAGRAN_WEB_DIR:-$PREFIX/web}"
}

rand_hex() {
  if command -v openssl >/dev/null 2>&1; then
    openssl rand -hex "$1"
  else
    od -An -N "$1" -tx1 /dev/urandom | tr -d ' \n'
  fi
}

psql_admin() {
  if command -v runuser >/dev/null 2>&1; then
    runuser -u postgres -- "$@"
  elif command -v sudo >/dev/null 2>&1; then
    sudo -u postgres "$@"
  else
    return 1
  fi
}

setup_database() {
  if [[ -n "${LAGRAN_DATABASE_URL:-}" ]]; then
    printf '%s' "$LAGRAN_DATABASE_URL"
    return
  fi
  command -v psql >/dev/null 2>&1 || die "psql not found; install PostgreSQL or set LAGRAN_DATABASE_URL"
  command -v runuser >/dev/null 2>&1 || command -v sudo >/dev/null 2>&1 || \
    die "cannot access postgres user; set LAGRAN_DATABASE_URL"

  local db_user="${LAGRAN_DB_USER:-lagran}"
  local db_name="${LAGRAN_DB_NAME:-lagran}"
  [[ "$db_user" =~ ^[a-zA-Z0-9_]+$ ]] || die "invalid LAGRAN_DB_USER"
  [[ "$db_name" =~ ^[a-zA-Z0-9_]+$ ]] || die "invalid LAGRAN_DB_NAME"
  local db_pass="${LAGRAN_DB_PASSWORD:-$(rand_hex 24)}"

  printf '\n==> Configuring PostgreSQL role/database\n' >&2
  psql_admin psql -v ON_ERROR_STOP=1 -q <<SQL
DO \$\$
BEGIN
  IF NOT EXISTS (SELECT FROM pg_roles WHERE rolname = '${db_user}') THEN
    CREATE ROLE ${db_user} LOGIN PASSWORD '${db_pass}';
  ELSE
    ALTER ROLE ${db_user} WITH LOGIN PASSWORD '${db_pass}';
  END IF;
END
\$\$;
SQL
  if ! psql_admin psql -tAc "SELECT 1 FROM pg_database WHERE datname='${db_name}'" | grep -q 1; then
    psql_admin createdb -O "$db_user" "$db_name"
  fi
  printf 'postgres://%s:%s@127.0.0.1:5432/%s' "$db_user" "$db_pass" "$db_name"
}

# ---------------------------------------------------------------------------
# Directory layout
#   /usr/bin/lagran-{control,edge,dns,update}    root:root  0755
#   /var/lib/lagran                  root:lagran  2770  (shared container)
#   /var/lib/lagran/control          lagran-control:lagran-control  0750
#   /var/lib/lagran/edge             lagran-edge:lagran-edge        0750
#   /var/lib/lagran/dns              lagran-dns:lagran-dns          0750
#   /var/lib/lagran/certs            lagran-edge:lagran  0750  (edge writes, control reads)
#   /var/lib/lagran/cache            lagran-edge:lagran  0750  (edge writes, control reads)
#   /var/log/lagran                  root:lagran  2770  (shared log container)
#   /etc/lagran/<svc>.env            root:<svc-group>  0640
# ---------------------------------------------------------------------------
ensure_dirs() {
  getent group lagran >/dev/null 2>&1 || groupadd --system lagran
  install -d -m 0755 "$PREFIX" "$BIN_DIR" "$CONF_DIR" "$LOG_DIR"
  install -d -o root -g lagran -m 2770 "$DATA_DIR"
  # install -d does not repair permissions on existing dirs; enforce explicitly
  # so upgraded installs converge to the new layout.
  chown root:lagran "$DATA_DIR" 2>/dev/null || true
  chmod 2770 "$DATA_DIR" 2>/dev/null || true
  chown root:lagran "$LOG_DIR" 2>/dev/null || true
  chmod 2770 "$LOG_DIR" 2>/dev/null || true
}

# Migrate the legacy layout where control / edge kept their request files
# directly under $DATA_DIR. Moving them into per-service private subdirectories
# prevents one compromised service from triggering the privileged updater of
# another (update.request is a root-execution trigger).
migrate_legacy_layout() {
  local pair
  for pair in "update.request:control" "update.status:control" \
              "edge-update.request:edge" "edge-update.status:edge"; do
    local name="${pair%%:*}" sub="${pair##*:}"
    if [[ -f "${DATA_DIR}/${name}" ]]; then
      mv -f "${DATA_DIR}/${name}" "${DATA_DIR}/${sub}/${name}" 2>/dev/null || true
    fi
  done
  if [[ -d "${DATA_DIR}/large-cache" && ! -d "${DATA_DIR}/edge/large-cache" ]]; then
    mv "${DATA_DIR}/large-cache" "${DATA_DIR}/edge/large-cache" 2>/dev/null || true
  fi
  rm -f "${DATA_DIR}"/update.request.tmp "${DATA_DIR}"/update.request.tmp.* 2>/dev/null || true
  rm -f "${DATA_DIR}"/edge-update.request.tmp "${DATA_DIR}"/edge-update.request.tmp.* 2>/dev/null || true
}

ensure_users() {
  # One private group per service. Each service account's primary group is its
  # own private group, and membership in the shared `lagran` group is added
  # explicitly so the account can traverse $DATA_DIR and the shared subdirs
  # (certs/cache). The env files remain owned by the private service group, so
  # no other service account can read them.
  local user primary_gid
  for user in lagran-control lagran-edge lagran-dns; do
    getent group "$user" >/dev/null 2>&1 || groupadd --system "$user"
    if ! id -u "$user" >/dev/null 2>&1; then
      useradd --system --gid "$user" --home-dir "$DATA_DIR" --shell /usr/sbin/nologin "$user"
    else
      # Upgrade: old installs used the shared `lagran` group as primary group.
      primary_gid="$(id -g "$user")"
      if [[ "$(getent group "$primary_gid" 2>/dev/null | cut -d: -f1)" == "lagran" ]]; then
        usermod -g "$user" "$user"
      fi
    fi
    if ! id -nG "$user" | tr ' ' '\n' | grep -qx lagran; then
      usermod -aG lagran "$user"
    fi
  done
  # Keep the legacy account for existing installs; it no longer runs a service.
  id -u lagran >/dev/null 2>&1 || \
    useradd --system --gid lagran --home-dir "$DATA_DIR" --shell /usr/sbin/nologin lagran

  # Private data subdirectories, owned by their service account.
  install -d -o lagran-control -g lagran-control -m 0750 "${DATA_DIR}/control"
  install -d -o lagran-edge    -g lagran-edge    -m 0750 "${DATA_DIR}/edge"
  install -d -o lagran-dns     -g lagran-dns     -m 0750 "${DATA_DIR}/dns"

  migrate_legacy_layout

  # Shared subdirs: edge writes, lagran group reads.
  local sub
  for sub in certs cache; do
    install -d -o lagran-edge -g lagran -m 0750 "${DATA_DIR}/${sub}"
    chown -R lagran-edge:lagran "${DATA_DIR}/${sub}" 2>/dev/null || true
    chmod -R g+rX "${DATA_DIR}/${sub}" 2>/dev/null || true
  done

  # Final pass: lock down the private dirs even if a previous run as a
  # different uid left them looser.
  for user in lagran-control lagran-edge lagran-dns; do
    local sub2="${user#lagran-}"
    chown -R "${user}:${user}" "${DATA_DIR}/${sub2}" 2>/dev/null || true
    chmod 0750 "${DATA_DIR}/${sub2}" 2>/dev/null || true
  done
}

install_env_example() {
  local name=$1
  if [[ -f "$STAGE/$name" ]]; then
    install -m 0644 "$STAGE/$name" "$CONF_DIR/$name"
  fi
}

install_binary() {
  local name=$1
  local src
  src="$(find "$STAGE" -maxdepth 3 -type f -name "$name" -print -quit 2>/dev/null || true)"
  if [[ -z "$src" ]]; then
    local entries
    entries="$(find "$STAGE" -maxdepth 2 -type f -printf '%P ' 2>/dev/null | cut -c1-400)"
    die "release does not contain $name${entries:+ (found: $entries)}"
  fi
  install -m 0755 "$src" "$BIN_DIR/$name"
}

resolve_release() {
  log "Resolving release"
  # Release tags are published as v1.2.3. Accept `1.2.3` too, so the download URL
  # (which needs the real tag) and the asset name (which drops the leading v)
  # can never disagree. A tag resolved from the GitHub API is used verbatim.
  if [[ "$VERSION" != v* && "$VERSION" =~ ^[0-9] ]]; then
    VERSION="v${VERSION}"
  fi
  if [[ "$VERSION" == "latest" ]]; then
    VERSION="$(curl -fsSL "https://api.github.com/repos/${REPO}/releases/latest" \
      | sed -n 's/.*"tag_name"[[:space:]]*:[[:space:]]*"\([^"]*\)".*/\1/p' | head -1)"
    [[ -n "$VERSION" ]] || die "could not resolve latest release for $REPO"
  fi
  case "$(uname -m)" in
    x86_64|amd64) ARCH=amd64 ;;
    aarch64|arm64) die "prebuilt arm64 bundle is not published; build locally" ;;
    *) die "unsupported architecture: $(uname -m)" ;;
  esac
  local asset="lagran-cdn-${VERSION#v}-linux-${ARCH}.tar.gz"
  local base="https://github.com/${REPO}/releases/download/${VERSION}"
  log "Downloading ${asset}"
  TMP="$(mktemp -d)"
  trap 'rm -rf "${TMP:-}"' EXIT
  curl -fL --retry 3 --retry-delay 2 "$base/$asset" -o "$TMP/$asset"
  if ! curl -fsSL "$base/SHA256SUMS" -o "$TMP/SHA256SUMS"; then
    die "SHA256SUMS unavailable for ${VERSION}; refusing to install an unverified release"
  fi
  if ! (cd "$TMP" && grep -F "  ${asset}" SHA256SUMS | sha256sum -c - >/dev/null 2>&1); then
    die "checksum verification failed for ${asset}"
  fi
  STAGE="$TMP/stage"
  mkdir -p "$STAGE"
  safe_extract "$TMP/$asset" "$STAGE"
  if [[ ! -d "$STAGE/bin" && ! -f "$STAGE/lagran-control" ]]; then
    local nested
    nested="$(find "$STAGE" -mindepth 1 -maxdepth 1 -type d -print -quit 2>/dev/null || true)"
    if [[ -n "$nested" && ( -d "$nested/bin" || -f "$nested/lagran-control" ) ]]; then
      STAGE="$nested"
    fi
  fi
}

write_control_env() {
  local env_file="$CONF_DIR/control.env"
  if [[ -f "$env_file" ]]; then
    log "Keeping existing $env_file"
    # Upgrade: move request/status paths out of the shared $DATA_DIR top level
    # into the control-private subdirectory.
    sed -i "s|^LAGRAN_UPDATE_REQUEST_PATH=${DATA_DIR}/update\.request\$|LAGRAN_UPDATE_REQUEST_PATH=${DATA_DIR}/control/update.request|" "$env_file" 2>/dev/null || true
    sed -i "s|^LAGRAN_UPDATE_STATUS_PATH=${DATA_DIR}/update\.status\$|LAGRAN_UPDATE_STATUS_PATH=${DATA_DIR}/control/update.status|" "$env_file" 2>/dev/null || true
    chown root:lagran-control "$env_file" 2>/dev/null || true
    chmod 0640 "$env_file"
    return
  fi
  local database_url
  database_url="$(setup_database)"
  local jwt_secret="${LAGRAN_JWT_SECRET:-$(rand_hex 32)}"
  local agent_token="${LAGRAN_AGENT_TOKEN:-$(rand_hex 24)}"
  local default_bind="0.0.0.0:8080"
  if [[ "$WITH_CADDY" == "1" ]]; then default_bind="127.0.0.1:8080"; fi
  local bind="${LAGRAN_CONTROL_BIND:-$default_bind}"
  local seed_demo="${LAGRAN_SEED_DEMO:-false}"
  local waf_rulepack_secret="${LAGRAN_WAF_RULEPACK_SECRET:-$(rand_hex 32)}"
  local public_url="${LAGRAN_CONTROL_PUBLIC_URL:-${CONTROL_PUBLIC_URL:-}}"
  umask 077
  cat > "$env_file" <<EOF
CONTROL_BIND=${bind}
CONTROL_PUBLIC_URL=${public_url}
TRUSTED_PROXIES=${LAGRAN_TRUSTED_PROXIES:-127.0.0.1,::1}
DATABASE_URL=${database_url}
DATABASE_MAX_CONNECTIONS=32
DATABASE_MIN_CONNECTIONS=2
DATABASE_ACQUIRE_TIMEOUT_SECS=5
JWT_SECRET=${jwt_secret}
REQUIRE_SECURE_SECRETS=true
WAF_RULEPACK_SECRET=${waf_rulepack_secret}
AGENT_TOKEN=${agent_token}
SEED_DEMO=${seed_demo}
ALLOW_REGISTER=false
CAPTCHA_ENABLED=true
REDIS_URL=${LAGRAN_REDIS_URL:-}
REDIS_SESSION_TTL_SECS=30
CONFIG_CACHE_TTL_SECS=3
LOG_RETENTION_DAYS=30
ALERT_EVAL_SECS=30
LAGRAN_UPDATE_REPO=${REPO}
LAGRAN_UPDATE_HELPER=${BIN_DIR}/lagran-update
LAGRAN_UPDATE_REQUEST_PATH=${DATA_DIR}/control/update.request
LAGRAN_UPDATE_STATUS_PATH=${DATA_DIR}/control/update.status
EOF
  chown root:lagran-control "$env_file"
  chmod 0640 "$env_file"
  if [[ "$seed_demo" == "true" ]]; then
    warn "SEED_DEMO=true creates demo@lagran.dev / demo123; change it immediately"
  fi
}

write_control_unit() {
  cat > /etc/systemd/system/lagran-control.service <<EOF
[Unit]
Description=Lagran CDN Control Plane
After=network-online.target postgresql.service
Wants=network-online.target

[Service]
Type=simple
User=lagran-control
Group=lagran-control
SupplementaryGroups=lagran
EnvironmentFile=${CONF_DIR}/control.env
# Repair the control-private data directory before dropping privileges. The
# + prefix runs these helpers as root even though User= is set below.
ExecStartPre=+/bin/mkdir -p ${DATA_DIR}/control
ExecStartPre=+/bin/chown lagran-control:lagran-control ${DATA_DIR}/control
ExecStartPre=+/bin/chmod 0750 ${DATA_DIR}/control
ExecStart=${BIN_DIR}/lagran-control
WorkingDirectory=${DATA_DIR}
Restart=always
RestartSec=3
LimitNOFILE=65535
NoNewPrivileges=true
PrivateTmp=true
ProtectSystem=full
ProtectHome=true
ReadWritePaths=${DATA_DIR} ${LOG_DIR}

[Install]
WantedBy=multi-user.target
EOF
}

# 控制面无 systemd 时的兜底日志；正常安装由 journald 收集，文件通常不存在。
install_control_logrotate() {
  [[ -d /etc/logrotate.d ]] || return 0
  cat > /etc/logrotate.d/lagran-control <<'EOF'
# Lagran CDN control fallback log (generated by install.sh).
/var/log/lagran/lagran-control.log {
    su lagran-control lagran
    weekly
    rotate 4
    compress
    delaycompress
    missingok
    notifempty
    copytruncate
}
EOF
  chmod 0644 /etc/logrotate.d/lagran-control
}

install_update_helper() {
  [[ -f "$STAGE/update.sh" ]] || return 0
  if [[ -f "$BIN_DIR/lagran-update" ]] && ! grep -q 'updater-schema: 2' "$STAGE/update.sh"; then
    warn "release contains an older update helper; keeping the installed helper"
  else
    install -m 0755 "$STAGE/update.sh" "$BIN_DIR/lagran-update"
  fi
  cat > "$CONF_DIR/update.env" <<EOF
LAGRAN_PREFIX=$(dirname "$BIN_DIR")
LAGRAN_DATA_DIR=${DATA_DIR}
LAGRAN_UPDATE_REPO=${REPO}
LAGRAN_UPDATE_REQUEST_PATH=${DATA_DIR}/control/update.request
LAGRAN_UPDATE_STATUS_PATH=${DATA_DIR}/control/update.status
EOF
  chmod 0644 "$CONF_DIR/update.env"
  cat > /etc/systemd/system/lagran-update.service <<EOF
[Unit]
Description=Lagran CDN privileged updater
After=network-online.target
Wants=network-online.target

[Service]
Type=oneshot
ExecStart=${BIN_DIR}/lagran-update
TimeoutStartSec=600
EOF
  cat > /etc/systemd/system/lagran-update.path <<EOF
[Unit]
Description=Watch for Lagran CDN update requests

[Path]
PathExists=${DATA_DIR}/control/update.request
Unit=lagran-update.service

[Install]
WantedBy=multi-user.target
EOF
  if command -v systemctl >/dev/null 2>&1; then
    systemctl daemon-reload
    if [[ "$START_SERVICE" == "1" ]]; then
      systemctl enable --now lagran-update.path
    else
      systemctl enable lagran-update.path
    fi
  fi
}

# Edge 访问日志默认写到 /var/log/lagran/edge-access.log。进程整个生命周期都持
# 着这个文件，所以轮转必须用 copytruncate 而不是改名。
install_edge_logrotate() {
  [[ -d /etc/logrotate.d ]] || return 0
  cat > /etc/logrotate.d/lagran-edge <<'EOF'
# Lagran CDN edge access log (generated by install.sh).
/var/log/lagran/edge-access.log {
    su lagran-edge lagran
    weekly
    rotate 4
    compress
    delaycompress
    missingok
    notifempty
    copytruncate
}
EOF
  chmod 0644 /etc/logrotate.d/lagran-edge
}

install_edge_update_helper() {
  if [[ ! -f "$STAGE/edge-update.sh" ]]; then
    warn "release has no edge-update.sh; console edge upgrade will be unavailable"
    return 0
  fi
  install -m 0755 "$STAGE/edge-update.sh" "$BIN_DIR/lagran-edge-update"
  cat > "$CONF_DIR/edge-update.env" <<EOF
LAGRAN_PREFIX=$(dirname "$BIN_DIR")
LAGRAN_DATA_DIR=${DATA_DIR}
LAGRAN_UPDATE_REPO=${REPO}
EDGE_UPDATE_REQUEST_PATH=${DATA_DIR}/edge/edge-update.request
EDGE_UPDATE_STATUS_PATH=${DATA_DIR}/edge/edge-update.status
EOF
  chmod 0644 "$CONF_DIR/edge-update.env"
  cat > /etc/systemd/system/lagran-edge-update.service <<EOF
[Unit]
Description=Lagran CDN edge privileged updater
After=network-online.target
Wants=network-online.target

[Service]
Type=oneshot
ExecStart=${BIN_DIR}/lagran-edge-update
TimeoutStartSec=600
EOF
  cat > /etc/systemd/system/lagran-edge-update.path <<EOF
[Unit]
Description=Watch for Lagran CDN edge update requests

[Path]
PathExists=${DATA_DIR}/edge/edge-update.request
Unit=lagran-edge-update.service

[Install]
WantedBy=multi-user.target
EOF
  if command -v systemctl >/dev/null 2>&1; then
    systemctl daemon-reload
    if [[ "$START_SERVICE" == "1" ]]; then
      systemctl enable --now lagran-edge-update.path
    else
      systemctl enable lagran-edge-update.path
    fi
  fi
}

write_edge_env() {
  local env_file="$CONF_DIR/edge.env"
  if [[ -f "$env_file" ]]; then
    log "Keeping existing $env_file"
    sed -i "s|^EDGE_UPDATE_REQUEST_PATH=${DATA_DIR}/edge-update\.request\$|EDGE_UPDATE_REQUEST_PATH=${DATA_DIR}/edge/edge-update.request|" "$env_file" 2>/dev/null || true
    sed -i "s|^LARGE_CACHE_DIR=${DATA_DIR}/large-cache\$|LARGE_CACHE_DIR=${DATA_DIR}/edge/large-cache|" "$env_file" 2>/dev/null || true
    chown root:lagran-edge "$env_file" 2>/dev/null || true
    chmod 0640 "$env_file"
    return
  fi
  [[ -n "${AGENT_TOKEN:-}" ]] || die "edge install requires AGENT_TOKEN (create a node in the console first)"
  local node_id="${NODE_ID:-$(hostname -s)}"
  local control_url="${CONTROL_URL:-http://127.0.0.1:8080}"
  local edge_listen="${EDGE_LISTEN:-0.0.0.0:80}"
  local https_listen="${EDGE_HTTPS_LISTEN:-0.0.0.0:443}"
  local admin_listen="${EDGE_ADMIN_LISTEN:-0.0.0.0:8081}"
  local agent_url="${AGENT_URL:-http://127.0.0.1:8081}"
  local challenge_secret="${CHALLENGE_SECRET:-$(rand_hex 32)}"
  local waf_rulepack_secret="${WAF_RULEPACK_SECRET:-}"
  if [[ -z "$waf_rulepack_secret" && -f "$CONF_DIR/control.env" ]]; then
    waf_rulepack_secret="$(sed -n 's/^WAF_RULEPACK_SECRET=//p' "$CONF_DIR/control.env" | tail -1)"
  fi
  [[ -n "$waf_rulepack_secret" ]] || warn "WAF_RULEPACK_SECRET is empty; edges will reject signed WAF rulepacks"
  umask 077
  cat > "$env_file" <<EOF
EDGE_LISTEN=${edge_listen}
EDGE_HTTPS_LISTEN=${https_listen}
EDGE_ADMIN_LISTEN=${admin_listen}
NODE_ID=${node_id}
NODE_REGION=${NODE_REGION:-local}
PUBLIC_IP=${PUBLIC_IP:-}
CONTROL_URL=${control_url}
AGENT_URL=${agent_url}
AGENT_TOKEN=${AGENT_TOKEN}
WAF_RULEPACK_SECRET=${waf_rulepack_secret}
CACHE_BACKEND=memory
CACHE_TTL=60
DISK_CACHE_DIR=${DISK_CACHE_DIR:-${DATA_DIR}/cache}
REDIS_URL=${REDIS_URL:-}
CC_REDIS_PREFIX=${CC_REDIS_PREFIX:-lagran:cc}
CC_REDIS_TIMEOUT_MS=${CC_REDIS_TIMEOUT_MS:-50}
RATE_LIMIT_REDIS_PREFIX=${RATE_LIMIT_REDIS_PREFIX:-lagran:rate}
CC_STATIC_MULTIPLIER=${CC_STATIC_MULTIPLIER:-8}
CC_AUTH_DIVISOR=${CC_AUTH_DIVISOR:-2}
CC_DOWNLOAD_MULTIPLIER=${CC_DOWNLOAD_MULTIPLIER:-2}
CC_BEHAVIOR_ENABLED=${CC_BEHAVIOR_ENABLED:-false}
CC_BEHAVIOR_SCORE=${CC_BEHAVIOR_SCORE:-4}
LARGE_CACHE_ENABLED=${LARGE_CACHE_ENABLED:-false}
LARGE_CACHE_DIR=${LARGE_CACHE_DIR:-${DATA_DIR}/edge/large-cache}
LARGE_CACHE_MIN_OBJECT_BYTES=${LARGE_CACHE_MIN_OBJECT_BYTES:-8388608}
LARGE_CACHE_MAX_OBJECT_BYTES=${LARGE_CACHE_MAX_OBJECT_BYTES:-1073741824}
LARGE_CACHE_FILL_MAX_BYTES=${LARGE_CACHE_FILL_MAX_BYTES:-0}
LARGE_CACHE_CHUNK_BYTES=${LARGE_CACHE_CHUNK_BYTES:-1048576}
LARGE_CACHE_FILL_QUEUE_BYTES=${LARGE_CACHE_FILL_QUEUE_BYTES:-134217728}
LARGE_CACHE_FILL_QUEUE_TOTAL_BYTES=${LARGE_CACHE_FILL_QUEUE_TOTAL_BYTES:-268435456}
LARGE_CACHE_MIN_FREE_BYTES=${LARGE_CACHE_MIN_FREE_BYTES:-1073741824}
LARGE_CACHE_MAX_BYTES=${LARGE_CACHE_MAX_BYTES:-21474836480}
CERT_DIR=${CERT_DIR:-${DATA_DIR}/certs}
ACCESS_LOG_PATH=${ACCESS_LOG_PATH:-${LOG_DIR}/edge-access.log}
CHALLENGE_SECRET=${challenge_secret}
EDGE_UPDATE_HELPER=${BIN_DIR}/lagran-edge-update
EDGE_UPDATE_REQUEST_PATH=${DATA_DIR}/edge/edge-update.request
EOF
  chown root:lagran-edge "$env_file"
  chmod 0640 "$env_file"
}

write_edge_unit() {
  cat > /etc/systemd/system/lagran-edge.service <<EOF
[Unit]
Description=Lagran CDN Edge Node
After=network-online.target
Wants=network-online.target

[Service]
Type=simple
User=lagran-edge
Group=lagran-edge
SupplementaryGroups=lagran
EnvironmentFile=${CONF_DIR}/edge.env
# Ensure the edge-private data directory exists and is owned by the edge user.
ExecStartPre=+/bin/mkdir -p ${DATA_DIR}/edge
ExecStartPre=+/bin/chown lagran-edge:lagran-edge ${DATA_DIR}/edge
ExecStartPre=+/bin/chmod 0750 ${DATA_DIR}/edge
ExecStart=${BIN_DIR}/lagran-edge
WorkingDirectory=${DATA_DIR}
Restart=always
RestartSec=3
LimitNOFILE=1048576
AmbientCapabilities=CAP_NET_BIND_SERVICE
CapabilityBoundingSet=CAP_NET_BIND_SERVICE
UMask=0077
NoNewPrivileges=true
PrivateTmp=true
ProtectSystem=strict
ProtectHome=true
ReadWritePaths=${DATA_DIR} ${LOG_DIR}

[Install]
WantedBy=multi-user.target
EOF
}

write_dns_env() {
  local env_file="$CONF_DIR/dns.env"
  if [[ -f "$env_file" ]]; then
    log "Keeping existing $env_file"
    chown root:lagran-dns "$env_file" 2>/dev/null || true
    chmod 0640 "$env_file"
    return
  fi
  local agent_token="${AGENT_TOKEN:-}"
  if [[ -z "$agent_token" && -f "$CONF_DIR/control.env" ]]; then
    agent_token="$(sed -n 's/^AGENT_TOKEN=//p' "$CONF_DIR/control.env" | tail -1)"
  fi
  [[ -n "$agent_token" ]] || warn "AGENT_TOKEN is empty; DNS /schedule requests may be rejected"
  umask 077
  cat > "$env_file" <<EOF
DNS_LISTEN=${DNS_LISTEN:-0.0.0.0:53}
DNS_ZONE=${DNS_ZONE:-edge.lagranedge.com}
DNS_NS_NAME=${DNS_NS_NAME:-ns1.edge.lagranedge.com}
DNS_NS_IP=${DNS_NS_IP:-127.0.0.1}
DNS_TTL=${DNS_TTL:-30}
DNS_TCP=${DNS_TCP:-true}
DNS_WORKERS=${DNS_WORKERS:-8}
CONTROL_URL=${CONTROL_URL:-http://127.0.0.1:8080}
AGENT_TOKEN=${agent_token}
DNS_CACHE_SECS=${DNS_CACHE_SECS:-30}
DNS_STALE_SECS=${DNS_STALE_SECS:-300}
DNS_CONTROL_TIMEOUT_MS=${DNS_CONTROL_TIMEOUT_MS:-2000}
DNS_FALLBACK_IP=${DNS_FALLBACK_IP:-}
EOF
  chown root:lagran-dns "$env_file"
  chmod 0640 "$env_file"
}

write_dns_unit() {
  cat > /etc/systemd/system/lagran-dns.service <<EOF
[Unit]
Description=Lagran CDN Authoritative DNS
After=network-online.target
Wants=network-online.target

[Service]
Type=simple
User=lagran-dns
Group=lagran-dns
SupplementaryGroups=lagran
EnvironmentFile=${CONF_DIR}/dns.env
ExecStartPre=+/bin/mkdir -p ${DATA_DIR}/dns
ExecStartPre=+/bin/chown lagran-dns:lagran-dns ${DATA_DIR}/dns
ExecStartPre=+/bin/chmod 0750 ${DATA_DIR}/dns
ExecStart=${BIN_DIR}/lagran-dns
WorkingDirectory=${DATA_DIR}
Restart=always
RestartSec=3
LimitNOFILE=65535
AmbientCapabilities=CAP_NET_BIND_SERVICE
CapabilityBoundingSet=CAP_NET_BIND_SERVICE
UMask=0077
NoNewPrivileges=true
PrivateTmp=true
ProtectSystem=strict
ProtectHome=true
ReadWritePaths=${DATA_DIR} ${LOG_DIR}

[Install]
WantedBy=multi-user.target
EOF
}

check_web_readable() {
  local dir="$1"
  local index="${dir}/index.html"
  [[ -f "$index" ]] || die "web root is missing ${index}"
  if ! command -v setpriv >/dev/null 2>&1 \
     || ! setpriv --reuid=65534 --regid=65534 --clear-groups true 2>/dev/null; then
    warn "cannot drop privileges to verify ${dir}; skipping the readability check"
    return 0
  fi
  if ! setpriv --reuid=65534 --regid=65534 --clear-groups test -r "$index" 2>/dev/null; then
    die "web root ${dir} is not readable by an unprivileged user; the reverse proxy would answer 403 (fix: chmod -R a+rX ${dir})"
  fi
  if ! setpriv --reuid=65534 --regid=65534 --clear-groups test -x "$dir" 2>/dev/null; then
    die "web root ${dir} is not traversable by an unprivileged user; the reverse proxy would answer 403 (fix: chmod a+x ${dir})"
  fi
}

install_frontend() {
  [[ -f "$STAGE/web/index.html" ]] || die "release does not contain web/index.html"
  install -d -m 0755 "$WEB_DIR"
  if command -v rsync >/dev/null 2>&1; then
    rsync -a --delete "$STAGE/web/" "$WEB_DIR/"
  else
    cp -a "$STAGE/web/." "$WEB_DIR/"
  fi
  chmod -R a+rX "$WEB_DIR"
  check_web_readable "$WEB_DIR"
  install_env_example frontend.env.example
  if [[ "$WITH_CADDY" == "1" ]]; then
    local caddy_site="${LAGRAN_CADDY_SITE:-:80}"
    if [[ "$caddy_site" == ":80" ]]; then
      warn "Caddy site defaults to plaintext :80; set LAGRAN_CADDY_SITE=console.example.com for automatic HTTPS"
    fi
    cat > "$CONF_DIR/Caddyfile.lagran" <<EOF
${caddy_site} {
    root * ${WEB_DIR}
    encode gzip
    @api path /api/* /health /ready
    handle @api {
        reverse_proxy 127.0.0.1:8080
    }
    handle {
        try_files {path} /index.html
        file_server
    }
}
EOF
    log "Wrote ${CONF_DIR}/Caddyfile.lagran"
  fi
}

enable_service() {
  local service=$1
  if [[ "$START_SERVICE" != "1" ]]; then
    log "Installed ${service}.service; start with: systemctl enable --now ${service}"
    return
  fi
  if ! command -v systemctl >/dev/null 2>&1; then
    warn "systemd not available; start ${BIN_DIR}/${service} manually"
    return
  fi
  systemctl daemon-reload
  systemctl enable --now "${service}.service"
}

main_control() {
  install_binary lagran-control
  ensure_users
  install_env_example control.env.example
  write_control_env
  write_control_unit
  install_update_helper
  install_control_logrotate
  enable_service lagran-control
  local control_port
  control_port="$(sed -n 's/^CONTROL_BIND=//p' "$CONF_DIR/control.env" | tail -1)"
  control_port="${control_port##*:}"
  control_port="${control_port:-8080}"
  if command -v systemctl >/dev/null 2>&1 && [[ "$START_SERVICE" == "1" ]]; then
    for _ in $(seq 1 30); do
      if curl -fsS "http://127.0.0.1:${control_port}/health" >/dev/null 2>&1; then break; fi
      sleep 1
    done
    curl -fsS "http://127.0.0.1:${control_port}/health" \
      || die "control health check failed; see: journalctl -u lagran-control -n 50 --no-pager"
  fi
  cat <<EOF

Control installed.
  binary : ${BIN_DIR}/lagran-control
  env    : ${CONF_DIR}/control.env
  health : http://127.0.0.1:${control_port}/health
  demo   : demo@lagran.dev / demo123 (if SEED_DEMO=true)
EOF
}

main_edge() {
  install_binary lagran-edge
  ensure_users
  install_env_example edge.env.example
  write_edge_env
  write_edge_unit
  install_edge_update_helper
  install_edge_logrotate
  enable_service lagran-edge
  cat <<EOF

Edge installed.
  binary : ${BIN_DIR}/lagran-edge
  env    : ${CONF_DIR}/edge.env
  health : http://127.0.0.1:8081/__lagran/health
EOF
}

main_dns() {
  install_binary lagran-dns
  ensure_users
  install_env_example dns.env.example
  write_dns_env
  write_dns_unit
  enable_service lagran-dns
  cat <<EOF

DNS installed.
  binary : ${BIN_DIR}/lagran-dns
  env    : ${CONF_DIR}/dns.env
  test   : dig @127.0.0.1 -p 53 <domain> A
EOF
}

main_frontend() {
  install_frontend
  cat <<EOF

Frontend installed.
  web    : ${WEB_DIR}
  caddy  : ${CONF_DIR}/Caddyfile.lagran (if --with-caddy)

Serve it with Caddy/Nginx and proxy /api/*, /health, /ready
to the control plane at 127.0.0.1:8080.
EOF
}

main() {
  parse_args "$@"
  [[ "$EUID" -eq 0 ]] || die "run as root (use sudo)"
  command -v curl >/dev/null 2>&1 || die "curl is required"
  command -v tar >/dev/null 2>&1 || die "tar is required"
  if [[ "$WITH_CADDY" == "1" && "$COMPONENT" != "frontend" ]]; then
    die "--with-caddy is only valid for frontend"
  fi

  resolve_release
  ensure_dirs
  if [[ -f "$STAGE/LICENSE" ]]; then
    install -m 0644 "$STAGE/LICENSE" "$PREFIX/LICENSE"
  fi
  case "$COMPONENT" in
    control) main_control ;;
    edge) main_edge ;;
    dns) main_dns ;;
    frontend) main_frontend ;;
    *) die "unknown component: $COMPONENT" ;;
  esac
}

main "$@"