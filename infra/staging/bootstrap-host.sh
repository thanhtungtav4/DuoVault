#!/usr/bin/env bash
# Ubuntu 24.04 arm64, dedicated fake-data staging host. Dry run by default.
set -euo pipefail
usage() { printf '%s\n' 'Usage: bootstrap-host.sh --admin USER --ssh-cidr CIDR [--apply]' >&2; exit 2; }
admin= cidr= apply=0
while (($#)); do
  case "$1" in
    --admin) [[ $# -ge 2 && -z "$admin" ]] || usage; admin=$2; shift 2;;
    --ssh-cidr) [[ $# -ge 2 && -z "$cidr" ]] || usage; cidr=$2; shift 2;;
    --apply) [[ $apply == 0 ]] || usage; apply=1; shift;;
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
  'Use OCI NSG with the same rules; Docker publishes only Caddy. Keep a second SSH session open.' \
  'Install Ubuntu security updates, Docker/Compose, UFW and unattended upgrades; disable password/root SSH.'
[[ $apply == 1 ]] || { echo 'DRY RUN: no host changes.'; exit 0; }
[[ $(id -u) == 0 && $(uname -s) == Linux && $(uname -m) == aarch64 ]] || { echo 'Requires root on dedicated Linux ARM64 host' >&2; exit 1; }
. /etc/os-release
[[ "$ID" == ubuntu && "$VERSION_ID" == 24.04 ]] || { echo 'Only Ubuntu 24.04 is supported by this script' >&2; exit 1; }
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
# Only an empty/inactive UFW policy is safe to initialize. Existing firewall
# requires explicit operator review rather than silently deleting rules.
if command -v ufw >/dev/null; then
  if ufw status | grep -q '^Status: active' || ufw show added | grep -Eq '^ufw (allow|deny|reject|limit|route) '; then
    echo 'Existing active or saved UFW rules: reconcile manually before apply' >&2; exit 1
  fi
fi
apt-get update
DEBIAN_FRONTEND=noninteractive apt-get install -y ca-certificates curl python3 gnupg openssh-server ufw unattended-upgrades docker.io docker-compose-v2
systemctl enable --now docker unattended-upgrades
# Do not assume package availability/version. Fail before operating Compose.
docker compose version >/dev/null
install -d -m 0755 /etc/ssh/sshd_config.d
config=/etc/ssh/sshd_config.d/00-duetvault-staging.conf
[[ ! -e "$config" ]] || { echo 'Existing staging SSH config: inspect manually' >&2; exit 1; }
tmp=$(mktemp /etc/ssh/sshd_config.d/.duetvault.XXXXXX)
trap 'rm -f -- "$tmp"' EXIT
cat > "$tmp" <<'SSH'
PasswordAuthentication no
KbdInteractiveAuthentication no
PermitRootLogin no
PubkeyAuthentication yes
AuthenticationMethods publickey
SSH
chmod 0644 "$tmp"
mv "$tmp" "$config"
if ! /usr/sbin/sshd -t || ! /usr/sbin/sshd -T -C "user=$admin,host=localhost,addr=${SSH_CONNECTION%% *}" | awk '
  $1=="passwordauthentication" && $2=="no" {a=1}
  $1=="kbdinteractiveauthentication" && $2=="no" {b=1}
  $1=="permitrootlogin" && $2=="no" {c=1}
  $1=="pubkeyauthentication" && $2=="yes" {d=1}
  $1=="authenticationmethods" && $2=="publickey" {e=1}
  END{exit !(a&&b&&c&&d&&e)}'; then
  rm -f -- "$config"; echo 'SSH effective settings failed; prior config retained' >&2; exit 1
fi
systemctl reload ssh
# Inactive UFW can still have pre-existing rules; reject any *configured* user
# rules rather than trust them. Ubuntu ships only commented defaults.
if ufw show added | grep -Eq '^ufw (allow|deny|reject|limit|route) '; then
  echo 'Existing saved UFW rules: reconcile manually before enable' >&2; exit 1
fi
grep -Eq '^IPV6=yes$' /etc/default/ufw || { echo 'IPv6 firewall not enabled; reconcile OCI NSG and UFW first' >&2; exit 1; }
ufw default deny incoming
ufw default allow outgoing
ufw allow from "$cidr" to any port 22 proto tcp
ufw allow 80/tcp
ufw allow 443/tcp
ufw --force enable
# Security updates, no unattended reboot. Schedule maintenance deliberately.
cat > /etc/apt/apt.conf.d/20auto-upgrades <<'APT'
APT::Periodic::Update-Package-Lists "1";
APT::Periodic::Unattended-Upgrade "1";
APT
cat > /etc/apt/apt.conf.d/52duetvault-staging <<'APT'
Unattended-Upgrade::Automatic-Reboot "false";
APT
systemctl enable --now apt-daily.timer apt-daily-upgrade.timer
printf '%s\n' 'Host bootstrap done. Verify second key SSH session + OCI NSG from outside before closing current session.'
