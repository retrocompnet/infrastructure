#!/bin/sh
set -eu

if [ "${RAFT_ID_FROM_HOSTNAME:-false}" = "true" ]; then
  host="${HOSTNAME:-$(hostname)}"
  case "$host" in
    *-[0-9]*)
      ordinal="${host##*-}"
      case "$ordinal" in
        ''|*[!0-9]*)
          echo "coord-entrypoint: cannot parse numeric StatefulSet ordinal from HOSTNAME='${host}'" >&2
          exit 1
          ;;
      esac
      raft_id=$((ordinal + 1))
      exec /usr/local/bin/coord --raft-id="${raft_id}" "$@"
      ;;
    *)
      echo "coord-entrypoint: HOSTNAME='${host}' does not end with a StatefulSet ordinal (expected <name>-<ordinal>)" >&2
      exit 1
      ;;
  esac
fi

exec /usr/local/bin/coord "$@"
