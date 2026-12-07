#!/bin/sh
set -eu

if [ "${RAFT_ID_FROM_HOSTNAME:-false}" = "true" ]; then
  host="${POD_NAME:-$(hostname)}"
  case "$host" in
    *-[0-9]*)
      ordinal="${host##*-}"
      case "$ordinal" in
        ''|*[!0-9]*)
          echo "coord-entrypoint: cannot parse numeric StatefulSet ordinal from hostname '${host}'" >&2
          exit 1
          ;;
      esac
      raft_id=$((ordinal + 1))

      has_tls_cert=false
      has_tls_key=false
      for arg in "$@"; do
        case "$arg" in
          --tls-cert|--tls-cert=*) has_tls_cert=true ;;
          --tls-key|--tls-key=*) has_tls_key=true ;;
        esac
      done

      tls_dir="${COORD_TLS_DIR:-/etc/rcn/tls}"
      peer_cert="${tls_dir}/coord-${ordinal}.crt"
      peer_key="${tls_dir}/coord-${ordinal}.key"

      if [ "${TLS_CERT_FROM_ORDINAL:-false}" = "true" ]; then
        if [ ! -r "${peer_cert}" ] || [ ! -r "${peer_key}" ]; then
          echo "coord-entrypoint: missing per-ordinal TLS cert/key (${peer_cert}, ${peer_key})" >&2
          exit 1
        fi
        exec /usr/local/bin/coord --raft-id="${raft_id}" "$@" --tls-cert="${peer_cert}" --tls-key="${peer_key}"
      fi

      if [ "${has_tls_cert}" = "false" ] && [ "${has_tls_key}" = "false" ] && \
         [ -r "${peer_cert}" ] && [ -r "${peer_key}" ]; then
        exec /usr/local/bin/coord --raft-id="${raft_id}" --tls-cert="${peer_cert}" --tls-key="${peer_key}" "$@"
      fi

      exec /usr/local/bin/coord --raft-id="${raft_id}" "$@"
      ;;
    *)
      echo "coord-entrypoint: hostname '${host}' does not end with a StatefulSet ordinal (expected <name>-<ordinal>)" >&2
      exit 1
      ;;
  esac
fi

exec /usr/local/bin/coord "$@"
