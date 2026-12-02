#!/usr/bin/env bash
# Shared server bootstrap for scripts/smoke.sh and the browser suite (web/e2e global setup).
# Source it; it defines functions only and changes no shell options.
#
#   source scripts/lib/server.sh
#   lullaby_server_start <port> <db_url> <config_dir>   # alias: start
#   lullaby_server_stop  <port> [config_dir]            # alias: stop
#
# `start` expects <config_dir>/config.toml (and uses <config_dir>/static when it exists). It
# refuses a database not named lullaby_test_*, drops and creates it, starts a private redis-server
# on port+100, or LULLABY_REDIS_PORT (bound to 127.0.0.1, no persistence), runs the server from / with LULLABY_CONFIG
# (plus the extra environment in LULLABY_SERVER_ENV, an array of NAME=value) and waits for
# /health on 127.0.0.1:<port>. It records the process ids in <config_dir>/pids and the server log
# in <config_dir>/server.log. `stop <port>` kills both and drops the database; it finds them in
# the pids file of the directory `start` was given for that port (remembered in this shell, or
# in LULLABY_SERVER_DIR_<port>).
#
# Needs: curl, redis-server, createdb, dropdb. The caller supplies the binary in LULLABY_BIN
# (default: target/debug/lullaby in this repository).

_lullaby_server_root() { (cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd); }

_lullaby_db_name() { local n="${1##*/}"; echo "${n%%\?*}"; }

# Refuses anything that is not a lullaby_test_* database.
lullaby_server_check_db() {
  local name; name="$(_lullaby_db_name "$1")"
  case "$name" in
    lullaby_test_*) ;;
    *) echo "refusing: database name '$name' must start with lullaby_test_" >&2; return 1 ;;
  esac
}

lullaby_server_start() { # lullaby_server_start <port> <db_url> <config_dir>
  local port="$1" db="$2" dir="$3"
  [ -n "$port" ] && [ -n "$db" ] && [ -n "$dir" ] || { echo "usage: start <port> <db_url> <config_dir>" >&2; return 2; }
  [ -f "$dir/config.toml" ] || { echo "missing $dir/config.toml" >&2; return 1; }
  lullaby_server_check_db "$db" || return 1
  local name admin_db redis_port bin log
  name="$(_lullaby_db_name "$db")"
  admin_db="${db%/*}/postgres"
  redis_port="${LULLABY_REDIS_PORT:-$((port + 100))}"
  bin="${LULLABY_BIN:-$(_lullaby_server_root)/target/debug/lullaby}"
  log="$dir/server.log"
  : > "$dir/pids"
  printf %s "$db" > "$dir/db_url"

  dropdb --if-exists --maintenance-db="$admin_db" "$name" || return 1
  createdb --maintenance-db="$admin_db" "$name" || return 1
  redis-server --port "$redis_port" --bind 127.0.0.1 --save '' --appendonly no \
    --dir "$dir" > "$dir/redis.log" 2>&1 &
  local redis_pid=$!
  echo "redis $redis_pid" >> "$dir/pids"
  LULLABY_REDIS_PID="$redis_pid"

  # The server runs from / and finds its configuration through LULLABY_CONFIG (and static/ beside
  # it), as in the image.
  (
    cd /
    exec env HOST=127.0.0.1 PORT="$port" DATABASE_URL="$db" REDIS_URL="redis://127.0.0.1:${redis_port}" \
      ${LULLABY_SERVER_ENV[@]+"${LULLABY_SERVER_ENV[@]}"} LULLABY_CONFIG="$dir/config.toml" "$bin"
  ) > "$log" 2>&1 &
  local server_pid=$!
  echo "server $server_pid" >> "$dir/pids"
  LULLABY_SERVER_PID="$server_pid"
  eval "LULLABY_SERVER_DIR_${port}=\$dir"
  export "LULLABY_SERVER_DIR_${port}"

  local _
  for _ in $(seq 1 120); do
    curl -fsS "http://127.0.0.1:${port}/health" > /dev/null 2>&1 && return 0
    if ! kill -0 "$server_pid" 2>/dev/null; then
      echo "server exited before becoming healthy; log follows" >&2; tail -40 "$log" >&2; return 1
    fi
    sleep 0.5
  done
  echo "server did not become healthy on port $port; log follows" >&2; tail -40 "$log" >&2
  return 1
}

lullaby_server_stop() { # lullaby_server_stop <port> [config_dir]
  local port="$1" dir="${2:-}" var pid db
  if [ -z "$dir" ]; then var="LULLABY_SERVER_DIR_${port}"; dir="${!var:-}"; fi
  [ -n "$dir" ] || { echo "stop: no config directory known for port $port" >&2; return 1; }
  if [ -f "$dir/pids" ]; then
    while read -r _ pid; do
      [ -n "$pid" ] && kill "$pid" 2>/dev/null && wait "$pid" 2>/dev/null || true
    done < "$dir/pids"
    : > "$dir/pids"
  fi
  if [ -f "$dir/db_url" ]; then
    db="$(cat "$dir/db_url")"
    lullaby_server_check_db "$db" || return 1
    dropdb --if-exists --maintenance-db="${db%/*}/postgres" "$(_lullaby_db_name "$db")" 2>/dev/null \
      || dropdb --if-exists "$db" 2>/dev/null || true
  fi
}

start() { lullaby_server_start "$@"; }
stop() { lullaby_server_stop "$@"; }
