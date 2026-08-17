#!/usr/bin/env bash
set -euo pipefail

APP_ROOT=/opt/gandiva
APP_DIR="$APP_ROOT/app"
RUNTIME_DIR="$APP_ROOT/runtime"
CONFIG_DIR=/etc/gandiva
DATA_DIR=/var/lib/gandiva
LOG_DIR=/var/log/gandiva
LAUNCHER=/usr/local/bin/gandiva
SERVICE_FILE=/etc/systemd/system/gandiva.service
SOURCE_DIR=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)

fail() { printf 'ERROR: %s\n' "$*" >&2; exit 1; }
info() { printf '[Gandiva] %s\n' "$*"; }

[[ ${EUID:-$(id -u)} -eq 0 ]] || fail "Run this installer with sudo: sudo ./install.sh"
[[ -d "$SOURCE_DIR/gandiva" && -f "$SOURCE_DIR/requirements.txt" ]] || \
  fail "Run install.sh from a Project Gandiva repository checkout."
[[ -r /etc/os-release ]] || fail "Cannot identify this Linux distribution."
command -v systemctl >/dev/null 2>&1 || fail "systemd/systemctl is required for the Gandiva service installation."

# shellcheck disable=SC1091
source /etc/os-release
DISTRO_ID=${ID,,}
DISTRO_LIKE=${ID_LIKE:-}
if [[ "$DISTRO_ID" =~ ^(debian|ubuntu|kali|parrot)$ || "$DISTRO_LIKE" == *debian* ]]; then
  FAMILY=apt
elif [[ "$DISTRO_ID" =~ ^(fedora|rocky|almalinux)$ || "$DISTRO_LIKE" == *fedora* || "$DISTRO_LIKE" == *rhel* ]]; then
  FAMILY=dnf
else
  fail "Unsupported distribution '$DISTRO_ID'. Supported families: Debian/Ubuntu/Kali/Parrot and Fedora/Rocky/AlmaLinux."
fi

install_system_packages() {
  info "Installing justified system dependencies with $FAMILY"
  if [[ "$FAMILY" == apt ]]; then
    export DEBIAN_FRONTEND=noninteractive
    if command -v debconf-set-selections >/dev/null 2>&1; then
      printf 'wireshark-common wireshark-common/install-setuid boolean false\n' | debconf-set-selections
    fi
    apt-get update
    apt-get install -y --no-install-recommends \
      python3 python3-venv python3-pip python3-dev build-essential acl git \
      ca-certificates nmap tshark tcpdump openssl libssl-dev libffi-dev
  else
    dnf install -y \
      python3 python3-pip python3-devel gcc gcc-c++ make acl git \
      ca-certificates nmap wireshark-cli tcpdump openssl \
      openssl-devel libffi-devel
  fi
}

install_system_packages

# SearchSploit is metadata-only and optional at runtime. Ubuntu is the primary
# validated platform, where the official Exploit-DB GitLab repository is used.
install_searchsploit() {
  local official_url=https://gitlab.com/exploit-database/exploitdb.git
  local managed=0
  if [[ "$DISTRO_ID" == ubuntu ]]; then
    if [[ -d /opt/exploitdb/.git ]]; then
      local origin
      origin=$(git -C /opt/exploitdb remote get-url origin 2>/dev/null || true)
      if [[ "$origin" == "$official_url" ]]; then
        managed=1
        info "Updating SearchSploit metadata from the official Exploit-DB GitLab repository"
        if git -C /opt/exploitdb diff --quiet && git -C /opt/exploitdb diff --cached --quiet; then
          if git -C /opt/exploitdb fetch --depth 1 origin; then
            git -C /opt/exploitdb merge --ff-only FETCH_HEAD || \
              info "SearchSploit update was not a safe fast-forward; existing revision preserved."
          fi
        else
          info "Existing /opt/exploitdb has local changes; preserving it without update."
        fi
      else
        info "Existing /opt/exploitdb does not use the approved origin; preserving it without integration."
      fi
    elif [[ ! -e /opt/exploitdb ]]; then
      local staging
      staging=$(mktemp -d /opt/exploitdb.install.XXXXXX)
      info "Installing SearchSploit from the official Exploit-DB GitLab repository"
      if git clone --depth 1 "$official_url" "$staging/repository"; then
        mv "$staging/repository" /opt/exploitdb
        managed=1
      fi
      rm -rf -- "$staging"
    else
      info "Existing /opt/exploitdb is not a managed Git checkout; preserving it."
    fi
    if [[ $managed -eq 1 && -x /opt/exploitdb/searchsploit ]]; then
      ln -sfn /opt/exploitdb/searchsploit /usr/local/bin/searchsploit
    fi
  elif command -v searchsploit >/dev/null 2>&1; then
    return
  elif [[ "$FAMILY" == apt ]] && apt-cache show exploitdb >/dev/null 2>&1; then
    info "Installing optional SearchSploit integration from the configured distribution repository"
    apt-get install -y --no-install-recommends exploitdb || true
  fi
}

install_searchsploit

if systemctl is-active --quiet gandiva.service 2>/dev/null; then
  info "Stopping the running Gandiva service for a controlled application update"
  systemctl stop gandiva.service
fi

for managed_path in "$APP_ROOT" "$APP_DIR" "$RUNTIME_DIR" "$CONFIG_DIR" "$DATA_DIR" "$LOG_DIR"; do
  [[ ! -L "$managed_path" ]] || fail "Managed installation path must not be a symbolic link: $managed_path"
done

if ! getent group gandiva >/dev/null; then
  groupadd --system gandiva
fi
if ! id gandiva >/dev/null 2>&1; then
  useradd --system --gid gandiva --home-dir "$DATA_DIR" --no-create-home \
    --shell /usr/sbin/nologin gandiva
fi

install -d -o root -g root -m 0755 "$APP_ROOT" "$APP_DIR"
install -d -o root -g gandiva -m 0750 "$CONFIG_DIR"
install -d -o gandiva -g gandiva -m 2770 \
  "$DATA_DIR" "$DATA_DIR/nmap" "$DATA_DIR/reports" "$DATA_DIR/cache" "$DATA_DIR/traffic" \
  "$DATA_DIR/temporary-scans" "$DATA_DIR/saved-scans" "$LOG_DIR"

info "Installing application source into $APP_DIR"
find "$APP_DIR" -mindepth 1 -maxdepth 1 -exec rm -rf -- {} +
tar -C "$SOURCE_DIR" \
  --exclude='__pycache__' --exclude='*.py[co]' --exclude='.pytest_cache' \
  --exclude='.ruff_cache' --exclude='.git' --exclude='.venv' --exclude='outputs' \
  -cf - gandiva requirements.txt README.md docs | tar -C "$APP_DIR" -xf -
chown -R root:root "$APP_DIR"
find "$APP_DIR" -type d -exec chmod 0755 {} +
find "$APP_DIR" -type f -exec chmod 0644 {} +

# Fail closed if the installed Python source differs from the checkout. This
# catches stale/excluded management modules before the service is started.
python3 - "$SOURCE_DIR" "$APP_DIR" <<'PY'
from hashlib import sha256
from pathlib import Path
import sys

source, installed = map(Path, sys.argv[1:])
relative = sorted(path.relative_to(source) for path in (source / "gandiva").rglob("*.py"))
installed_relative = sorted(path.relative_to(installed) for path in (installed / "gandiva").rglob("*.py"))
if relative != installed_relative:
    raise SystemExit("installed Python module inventory differs from the repository")
for item in relative:
    if sha256((source / item).read_bytes()).digest() != sha256((installed / item).read_bytes()).digest():
        raise SystemExit(f"installed source verification failed: {item}")
PY

if [[ ! -x "$RUNTIME_DIR/bin/python" ]]; then
  info "Creating isolated Python runtime in $RUNTIME_DIR"
  rm -rf -- "$RUNTIME_DIR"
  python3 -m venv "$RUNTIME_DIR"
fi
"$RUNTIME_DIR/bin/python" -m pip install --disable-pip-version-check \
  -r "$APP_DIR/requirements.txt"

FRESH_CONFIG=0
if [[ -L "$CONFIG_DIR/gandiva.env" ]]; then
  fail "$CONFIG_DIR/gandiva.env must not be a symbolic link."
elif [[ ! -e "$CONFIG_DIR/gandiva.env" ]]; then
  install -o root -g gandiva -m 0640 "$SOURCE_DIR/packaging/gandiva.env" "$CONFIG_DIR/gandiva.env"
  FRESH_CONFIG=1
else
  info "Preserving existing $CONFIG_DIR/gandiva.env"
  chown root:gandiva "$CONFIG_DIR/gandiva.env"
  chmod 0640 "$CONFIG_DIR/gandiva.env"
fi

# Avoid concatenating a newly added default onto a preserved final line that
# lacks a newline (common after manual edits).
if [[ -s "$CONFIG_DIR/gandiva.env" ]]; then
  LAST_BYTE=$(tail -c 1 "$CONFIG_DIR/gandiva.env" | od -An -t u1 | tr -d '[:space:]')
  [[ "$LAST_BYTE" == 10 ]] || printf '\n' >> "$CONFIG_DIR/gandiva.env"
fi

ensure_config() {
  local key=$1 value=$2
  if ! grep -q "^${key}=" "$CONFIG_DIR/gandiva.env"; then
    printf '%s=%s\n' "$key" "$value" >> "$CONFIG_DIR/gandiva.env"
  fi
}
ensure_config GANDIVA_BIND 0.0.0.0
ensure_config GANDIVA_PORT 8834
ensure_config NVD_API_KEY ""
ensure_config GANDIVA_OUTPUT_DIR /var/lib/gandiva/nmap
ensure_config GANDIVA_REPORT_DIR /var/lib/gandiva/reports
ensure_config GANDIVA_CACHE_DIR /var/lib/gandiva/cache
ensure_config GANDIVA_TRAFFIC_DIR /var/lib/gandiva/traffic
ensure_config GANDIVA_LOG_DIR /var/log/gandiva
ensure_config GANDIVA_TEMPORARY_SCAN_DIR /var/lib/gandiva/temporary-scans
ensure_config GANDIVA_SAVED_SCAN_DIR /var/lib/gandiva/saved-scans
chown root:gandiva "$CONFIG_DIR/gandiva.env"
chmod 0640 "$CONFIG_DIR/gandiva.env"

install -o root -g root -m 0755 "$SOURCE_DIR/packaging/gandiva-launcher" "$LAUNCHER"
install -o root -g root -m 0644 "$SOURCE_DIR/packaging/gandiva.service" "$SERVICE_FILE"

NVD_PROMPT_ARGS=()
[[ $FRESH_CONFIG -eq 1 ]] && NVD_PROMPT_ARGS=(--fresh)
"$RUNTIME_DIR/bin/python" -I -B -c \
  'import sys; sys.path.insert(0, "/opt/gandiva/app"); from gandiva.install_config import main; raise SystemExit(main(sys.argv[1:]))' \
  "${NVD_PROMPT_ARGS[@]}"

# Grant the invoking administrator normal CLI access to Gandiva-owned output.
if [[ -n ${SUDO_USER:-} && "$SUDO_USER" != root ]] && id "$SUDO_USER" >/dev/null 2>&1; then
  if usermod -a -G gandiva "$SUDO_USER"; then
    info "Added $SUDO_USER to the gandiva group (a new login may be required)."
  else
    info "Could not add $SUDO_USER to the gandiva group; use sudo or grant group membership manually."
  fi
  # Supplementary groups do not refresh in the invoking user's existing shell.
  # A narrow ACL provides immediate CLI access while the group membership takes effect.
  setfacl -m "u:${SUDO_USER}:rx" "$CONFIG_DIR"
  setfacl -m "u:${SUDO_USER}:r" "$CONFIG_DIR/gandiva.env"
  for writable_dir in "$DATA_DIR" "$DATA_DIR/nmap" "$DATA_DIR/reports" \
      "$DATA_DIR/cache" "$DATA_DIR/traffic" "$DATA_DIR/temporary-scans" \
      "$DATA_DIR/saved-scans" "$LOG_DIR"; do
    setfacl -m "u:${SUDO_USER}:rwx,d:u:${SUDO_USER}:rwx" "$writable_dir"
  done
fi

systemctl daemon-reload

info "Running installation self-tests"
cd "$APP_DIR"
"$RUNTIME_DIR/bin/python" -I -B -c \
  'import sys; sys.path.insert(0, "/opt/gandiva/app"); import gandiva; from gandiva.config import load_environment; load_environment(); from gandiva.web.app import create_app; app=create_app({"TESTING": True}); rules={r.rule for r in app.url_map.iter_rules()}; assert "/scans/<uuid:scan_id>/progress" in rules and "/scans/<uuid:scan_id>/status" in rules'
"$RUNTIME_DIR/bin/python" -I -B -c \
  'import sys; sys.path.insert(0, "/opt/gandiva/app"); from pathlib import Path; from gandiva.config import validate_config_file; validate_config_file(Path("/etc/gandiva/gandiva.env"))'
"$LAUNCHER" --help >/dev/null
"$LAUNCHER" version
"$LAUNCHER" info >/dev/null
"$LAUNCHER" config show >/dev/null
"$LAUNCHER" providers >/dev/null
"$LAUNCHER" self-test

info "Enabling and starting the Gandiva service"
systemctl enable --now gandiva.service
GANDIVA_INSTALLED=1 "$LAUNCHER" doctor
systemctl status gandiva.service --no-pager >/dev/null

WEB_READY=0
WEB_BIND=$("$RUNTIME_DIR/bin/python" -I -B -c \
  'import sys; sys.path.insert(0, "/opt/gandiva/app"); from pathlib import Path; from gandiva.config import read_config; print(read_config(Path("/etc/gandiva/gandiva.env"))["GANDIVA_BIND"])')
WEB_PORT=$("$RUNTIME_DIR/bin/python" -I -B -c \
  'import sys; sys.path.insert(0, "/opt/gandiva/app"); from pathlib import Path; from gandiva.config import read_config; print(read_config(Path("/etc/gandiva/gandiva.env"))["GANDIVA_PORT"])')
WEB_CHECK_HOST=$WEB_BIND
if [[ "$WEB_CHECK_HOST" == 0.0.0.0 || "$WEB_CHECK_HOST" == localhost ]]; then
  WEB_CHECK_HOST=127.0.0.1
fi
for _attempt in {1..10}; do
  if "$RUNTIME_DIR/bin/python" -c \
    'import sys; from urllib.request import urlopen; response=urlopen(sys.argv[1], timeout=2); raise SystemExit(0 if response.status < 500 else 1)' \
    "http://${WEB_CHECK_HOST}:${WEB_PORT}/" \
    >/dev/null 2>&1; then
    WEB_READY=1
    break
  fi
  sleep 1
done
[[ $WEB_READY -eq 1 ]] || fail "The Gandiva service started but its local HTTP listener did not become ready."

NVD_SUMMARY=$("$RUNTIME_DIR/bin/python" -I -B -c \
  'import sys; sys.path.insert(0, "/opt/gandiva/app"); from pathlib import Path; from gandiva.config import read_config; print("Configured" if read_config(Path("/etc/gandiva/gandiva.env"))["NVD_API_KEY"] else "Not configured")')
SEARCHSPLOIT_SUMMARY=$("$RUNTIME_DIR/bin/python" -I -B -c \
  'import sys; sys.path.insert(0, "/opt/gandiva/app"); from gandiva.intelligence.searchsploit import check_searchsploit; h=check_searchsploit(); print("Installed" if h.usable else "Not installed (optional integration unavailable)" if not h.executable else "Installed but unusable (optional integration degraded)")')

cat <<'EOF'

====================================================
 Project Gandiva 2.1 Installation Complete
====================================================

CLI:
  gandiva --help
  gandiva 10.15.20.23 --verbose
  gandiva doctor

Web UI:
  http://127.0.0.1:8834
  http://192.168.x.x:8834

Service:
  systemctl start gandiva
  systemctl status gandiva
  systemctl restart gandiva

Configuration: /etc/gandiva/gandiva.env
Reports:       /var/lib/gandiva/reports

The Python runtime is isolated internally; never activate a virtual environment.

SECURITY WARNING:
The Web UI listens on all interfaces without authentication.
Use it only on trusted lab/demo networks and restrict TCP/8834 with a firewall.

Offline PCAP analysis needs no capture privilege. Live capture requires separately
authorised dumpcap/TShark capture permissions; none are granted by this installer.
====================================================
EOF

printf '\nProject Gandiva Vulnerability Intelligence\n\n'
printf 'NVD\n  API Key: %s\n' "$NVD_SUMMARY"
if [[ "$NVD_SUMMARY" == 'Not configured' ]]; then
  printf '  Configure later:\n    sudo gandiva config set nvd-api-key\n'
fi
printf '\nCISA KEV\n  Enabled\n\n'
printf 'SearchSploit\n  %s\n' "$SEARCHSPLOIT_SUMMARY"
[[ "$SEARCHSPLOIT_SUMMARY" == 'Installed' && -d /opt/exploitdb ]] && printf '  Database: /opt/exploitdb\n'
printf '\nEPSS\n  Disabled\n\n'

if [[ "$SEARCHSPLOIT_SUMMARY" != 'Installed' ]]; then
  info "Optional SearchSploit integration is unavailable; install Exploit-DB from your distribution's trusted package repository if desired."
fi
