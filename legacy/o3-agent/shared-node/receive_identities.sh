#!/usr/bin/env bash
# Restricted SSH receiver: only the listed panel database identities are exposed.
set -euo pipefail
case "${SSH_ORIGINAL_COMMAND:-}" in
  netping) container=netping_marzban_1 ;;
  netping-hybrid) container=netping-hybrid-marzyar ;;
  kovira-lite) container=kovira-lite-marzyar ;;
  aex) container=aex_marzban_1 ;;
  *) exit 64 ;;
esac
exec docker exec -i "$container" python - < /opt/o3-shared-quota/marzyar_identities.py
