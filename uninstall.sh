#!/usr/bin/env bash
set -euo pipefail

[[ ${EUID:-$(id -u)} -eq 0 ]] || { printf 'ERROR: Run with sudo: sudo ./uninstall.sh\n' >&2; exit 1; }

if command -v systemctl >/dev/null 2>&1; then
  systemctl disable --now gandiva.service 2>/dev/null || true
fi
rm -f -- /etc/systemd/system/gandiva.service /usr/local/bin/gandiva
rm -rf -- /opt/gandiva
if command -v systemctl >/dev/null 2>&1; then
  systemctl daemon-reload
  systemctl reset-failed gandiva.service 2>/dev/null || true
fi

cat <<'EOF'
Application removed.

Preserved:
  /etc/gandiva
  /var/lib/gandiva
  /var/log/gandiva
  /opt/exploitdb
  /usr/local/bin/searchsploit (when present)

To purge these manually after reviewing their contents:
  sudo rm -rf -- /etc/gandiva /var/lib/gandiva /var/log/gandiva

Shared operating-system packages and the gandiva system account were not removed.
SearchSploit/Exploit-DB is preserved because it remains independently useful.
EOF
