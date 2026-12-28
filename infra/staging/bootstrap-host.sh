#!/usr/bin/env bash
# Ubuntu 24.04 arm64, dedicated fake-data staging host. Dry run by default.
set -euo pipefail
usage() { printf '%s\n' 'Usage: bootstrap-host.sh --admin USER --ssh-cidr CIDR [--apply | --confirm-firewall]' >&2; exit 2; }
admin= cidr= mode=dry
while (($#)); do
  case "$1" in
    --admin) [[ $# -ge 2 && -z "$admin" ]] || usage; admin=$2; shift 2;;
    --ssh-cidr) [[ $# -ge 2 && -z "$cidr" ]] || usage; cidr=$2; shift 2;;
    --apply) [[ $mode == dry ]] || usage; mode=apply; shift;;
    --confirm-firewall) [[ $mode == dry ]] || usage; mode=confirm; shift;;
    *) usage;;
  esac
done
[[ "$admin" =~ ^[a-z_][a-z0-9_-]*$ && "$admin" != root && -n "$cidr" ]] || usage
python3 - "$cidr" <<'PY'
import ipaddress, sys
try:
    network = ipaddress.ip_network(sys.argv[1], strict=True)
    if network.prefixlen < (24 if network.version == 4 else 64):
        raise ValueError()
except ValueError:
    sys.exit('SSH management CIDR must be a narrow IPv4 /24+ or IPv6 /64+')
PY
printf '%s\n' "STAGING ONLY: public TCP 80/443; SSH TCP 22 only from approved management CIDR." \
  'Use OCI NSG with the same rules; Docker publishes only Caddy. Keep the original SSH session open; confirm from a new key-authenticated SSH connection.' \
  'Install Ubuntu security updates, Docker/Compose and unattended upgrades; preserve OCI firewall rules; disable password/root SSH.'
[[ $mode != dry ]] || { echo 'DRY RUN: no host changes.'; exit 0; }
[[ $(id -u) == 0 && $(uname -s) == Linux && $(uname -m) == aarch64 ]] || { echo 'Requires root on dedicated Linux ARM64 host' >&2; exit 1; }
. /etc/os-release
[[ "$ID" == ubuntu && "$VERSION_ID" == 24.04 ]] || { echo 'Only Ubuntu 24.04 is supported by this script' >&2; exit 1; }
[[ "${SUDO_USER:-}" == "$admin" ]] || { echo 'Run via sudo from the approved SSH admin account' >&2; exit 1; }
# Existing user/key only: never create an account or key. Verify the executing
# SSH peer would still be allowed after firewall activation.
entry=$(getent passwd "$admin")
[[ -n "$entry" ]] || exit 1
home=$(cut -d: -f6 <<<"$entry")
[[ -d "$home/.ssh" && -s "$home/.ssh/authorized_keys" ]] || { echo 'Existing authorized key required' >&2; exit 1; }
[[ $(stat -c %u "$home/.ssh/authorized_keys") == $(id -u "$admin") ]] || exit 1
[[ -n "${SSH_CONNECTION:-}" ]] || { echo 'Run from approved SSH management session (preserve SSH_CONNECTION)' >&2; exit 1; }
python3 - "$cidr" "${SSH_CONNECTION%% *}" <<'PY'
import ipaddress, sys
if ipaddress.ip_address(sys.argv[2]) not in ipaddress.ip_network(sys.argv[1]):
    sys.exit('Current SSH peer is outside management CIDR; refusing firewall changes')
PY
here=$(cd -- "$(dirname -- "$0")" && pwd)
# Confirmation is a second connection, not a second invocation in the same shell.
if [[ $mode == confirm ]]; then
  exec /usr/bin/python3 "$here/oci_firewall.py" confirm "$cidr" "$admin"
fi
# Oracle images have essential boot/block-volume rules. Never enable, disable
# or reset another firewall manager. Require existing boot persistence.
if [[ -f /etc/ufw/ufw.conf ]] && grep -Eq '^[[:space:]]*ENABLED[[:space:]]*=[[:space:]]*yes[[:space:]]*$' /etc/ufw/ufw.conf; then
  echo 'Active UFW detected: reconcile from OCI console, do not run this bootstrap.' >&2; exit 1
fi
systemctl is-enabled --quiet netfilter-persistent.service || { echo 'OCI netfilter-persistent must already be configured' >&2; exit 1; }
[[ -f /etc/iptables/rules.v4 && -f /etc/iptables/rules.v6 ]] || { echo 'Both vendor firewall files required; reconcile missing family manually' >&2; exit 1; }
apt-get update
DEBIAN_FRONTEND=noninteractive apt-get install -y ca-certificates curl python3 gnupg openssh-server unattended-upgrades docker.io docker-compose-v2
systemctl enable --now docker unattended-upgrades
docker compose version >/dev/null
install -d -m 0755 /etc/ssh/sshd_config.d
# Security updates, no unattended reboot. Schedule maintenance deliberately.
cat > /etc/apt/apt.conf.d/20auto-upgrades <<'APT'
APT::Periodic::Update-Package-Lists "1";
APT::Periodic::Unattended-Upgrade "1";
APT
cat > /etc/apt/apt.conf.d/52duetvault-staging <<'APT'
Unattended-Upgrade::Automatic-Reboot "false";
APT
systemctl enable --now apt-daily.timer apt-daily-upgrade.timer
# Trial last: rollback timer is scheduled before modifying SSH or live INPUT.
/usr/bin/python3 "$here/oci_firewall.py" prepare "$cidr" "$admin"
