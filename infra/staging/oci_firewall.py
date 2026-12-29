#!/usr/bin/env python3
"""OCI-only firewall preparation: preserve vendor rules; never save live tables.

The first phase changes only tagged INPUT rules. Persistence is deferred until
an independent SSH connection confirms. A root-only systemd timer reverts all
our changes on timeout, including partial live application/confirmation.
"""
from __future__ import annotations

import fcntl
import ipaddress
import json
import os
from pathlib import Path
import shlex
import stat
import subprocess
import sys
import tempfile
import time
import uuid

PREFIX = "duetvault-staging-"
STATE = Path("/var/lib/duetvault-staging-firewall")
RULES = Path("/etc/iptables")
TIMEOUT = 180
SSH_CONFIG = Path("/etc/ssh/sshd_config.d/00-duetvault-staging.conf")
SSH_POLICY = "PasswordAuthentication no\nKbdInteractiveAuthentication no\nPermitRootLogin no\nPubkeyAuthentication yes\nAuthenticationMethods publickey\n"



def require(condition, message):
    if not condition:
        raise ValueError(message)


def network(cidr):
    net = ipaddress.ip_network(cidr, strict=True)
    require(net.prefixlen >= (24 if net.version == 4 else 64), "SSH CIDR too broad")
    return net


def connection(value, net):
    fields = value.split()
    require(len(fields) == 4, "distinct SSH_CONNECTION required")
    peer, local = ipaddress.ip_address(fields[0]), ipaddress.ip_address(fields[2])
    require(peer in net and local.version == peer.version, "SSH peer outside management CIDR")
    source_port, dest_port = int(fields[1]), int(fields[3])
    require(0 < source_port <= 65535 and dest_port == 22, "SSH port mismatch")
    return [str(peer), source_port, str(local), dest_port]


def tagged(net, version):
    def rule(port, label, action, source=None):
        match = ["-s", str(source)] if source is not None else []
        return ["-A", "INPUT", *match, "-p", "tcp", "-m", "tcp", "--dport", str(port),
                "-m", "comment", "--comment", PREFIX + label, "-j", action]
    ssh = [rule(22, "ssh-allow", "ACCEPT", net)] if net.version == version else []
    ssh.append(rule(22, "ssh-deny", "REJECT"))
    return ssh, [rule(80, "http", "ACCEPT"), rule(443, "https", "ACCEPT")]


def tokens(line):
    return shlex.split(line, comments=False)


def canonical(rule):
    result = list(rule)
    # iptables-save can omit the host mask and show the implicit reject type.
    if "-s" in result:
        pos = result.index("-s") + 1
        result[pos] = str(ipaddress.ip_network(result[pos], strict=False))
    if "--reject-with" in result:
        pos = result.index("--reject-with")
        if result[pos + 1] in ("icmp-port-unreachable", "icmp6-port-unreachable"):
            del result[pos:pos + 2]
    return result


def parse(text, *, require_terminal=True):
    lines = text.splitlines(keepends=True)
    require(text.endswith("\n"), "rules file needs terminal newline")
    start = [i for i, line in enumerate(lines) if line.strip() == "*filter"]
    require(len(start) == 1, "exactly one filter table required")
    begin = start[0]
    stop = next((i for i in range(begin + 1, len(lines)) if lines[i].strip() == "COMMIT"), -1)
    require(stop > begin, "unterminated filter table")
    block = [tokens(line) for line in lines[begin + 1:stop] if not line.startswith("#") and line.strip()]
    require(any(rule[0] == ":INPUT" for rule in block), "missing INPUT chain")
    require(not any(rule[0].lower().startswith(":ufw") for rule in block), "active UFW chains: stop for operator review")
    inputs = [(i, tokens(lines[i])) for i in range(begin + 1, stop) if lines[i].startswith("-A INPUT ")]
    require(inputs, "missing INPUT rules")
    # The supported OCI policy ends in an unconditional reject/drop. Never
    # guess the insert point for arbitrary/unsupported firewall managers.
    last = canonical(inputs[-1][1])
    require(not require_terminal or last in (["-A", "INPUT", "-j", "REJECT"], ["-A", "INPUT", "-j", "DROP"],
                     ["-A", "INPUT", "-j", "REJECT", "--reject-with", "icmp-host-prohibited"],
                     ["-A", "INPUT", "-j", "REJECT", "--reject-with", "icmp6-adm-prohibited"]),
            "unsupported OCI INPUT layout: final unconditional reject/drop required")
    return lines, inputs, block


def transform(text, net, version, *, persistent):
    """Return desired text and live insertion steps without deleting vendor lines."""
    lines, inputs, _ = parse(text)
    if persistent:
        all_rules = [tokens(line) for line in lines if line.startswith((":", "-A "))]
        require(not any(rule[0].startswith(":DOCKER") or any(t.startswith("DOCKER") for t in rule[1:]) for rule in all_rules),
                "persistent file contains Docker-managed chains; resolve manually")
    if version == 4:
        require("169.254.0.2" in text and "169.254.2.0/24" in text,
                "OCI storage link-local rules not found; refuse to guess")
    ssh, web = tagged(net, version)
    wanted = ssh + web
    found = [canonical(rule) for _, rule in inputs if any(t.startswith(PREFIX) for t in rule)]
    # Refuse stray or altered tags anywhere; an idempotent rerun must have
    # precisely our ordered rules and placement. CIDR change is manual.
    marker_lines = [i for i, line in enumerate(lines) if PREFIX in line]
    found_lines = [i for i, rule in inputs if any(t.startswith(PREFIX) for t in rule)]
    require(marker_lines == found_lines, "unexpected managed marker")
    if found:
        require(found == wanted, "existing managed rules differ; resolve manually")
        require([canonical(r) for _, r in inputs[:len(ssh)]] == ssh
                and [canonical(r) for _, r in inputs[-1-len(web):-1]] == web,
                "managed rules moved; resolve manually")
        return text, []
    # Insert SSH before vendor's broad default port-22 ACCEPT; reject other
    # port-22 traffic even in the opposite family. Web before terminal reject.
    first, last = inputs[0][0], inputs[-1][0]
    render = lambda rules: [" ".join(rule) + "\n" for rule in rules]
    out = lines[:first] + render(ssh) + lines[first:last] + render(web) + lines[last:]
    # Live rule indices are 1-based. Insert SSH in order, then web in order.
    steps = [(idx + 1, rule[2:]) for idx, rule in enumerate(ssh)]
    steps += [(len(inputs) + len(ssh) + idx, rule[2:]) for idx, rule in enumerate(web)]
    return "".join(out), steps


def run(args, *, data=None, check=True):
    return subprocess.run(args, input=data, text=True, capture_output=True, check=check)


def cli(version):
    return "iptables" if version == 4 else "ip6tables"


def read_rules(version):
    path = RULES / f"rules.v{version}"
    st = path.lstat()
    require(stat.S_ISREG(st.st_mode) and st.st_uid == 0 and not st.st_mode & 0o022,
            "vendor firewall file must be root-owned regular non-writable-to-others")
    return path.read_bytes().decode("utf-8"), stat.S_IMODE(st.st_mode)


def atomic(path, content, mode=0o600):
    fd, tmp = tempfile.mkstemp(prefix=".duetvault-", dir=path.parent)
    try:
        with os.fdopen(fd, "w") as stream:
            os.fchmod(stream.fileno(), mode)
            stream.write(content); stream.flush(); os.fsync(stream.fileno())
        os.replace(tmp, path)
        fd = os.open(path.parent, os.O_RDONLY | os.O_DIRECTORY)
        try: os.fsync(fd)
        finally: os.close(fd)
    finally:
        if os.path.exists(tmp): os.unlink(tmp)


def live(version):
    return run([cli(version) + "-save", "-t", "filter"]).stdout


def validate(version, text):
    run([cli(version) + "-restore", "--wait", "10", "--test"], data=text)


def live_edit(version, action, *args):
    run([cli(version), "-w", "10", "-t", "filter", action, "INPUT", *args])


def boot_id():
    return Path("/proc/sys/kernel/random/boot_id").read_text().strip()


def journal(data):
    atomic(STATE / "pending.json", json.dumps(data) + "\n")


def get_journal():
    path = STATE / "pending.json"
    return json.loads(path.read_text()) if path.exists() else None


def verify_ssh(admin, ssh):
    run(["/usr/sbin/sshd", "-t"])
    effective = run(["/usr/sbin/sshd", "-T", "-C", f"user={admin},host=localhost,addr={ssh[0]}"]).stdout
    required = {"passwordauthentication no", "kbdinteractiveauthentication no", "permitrootlogin no",
                "pubkeyauthentication yes", "authenticationmethods publickey"}
    require(required <= set(effective.splitlines()), "effective SSH key-only settings failed")


def ssh_original():
    if not SSH_CONFIG.exists():
        require(not SSH_CONFIG.is_symlink(), "unsafe SSH config symlink")
        return None
    st = SSH_CONFIG.lstat()
    require(stat.S_ISREG(st.st_mode) and st.st_uid == 0 and not st.st_mode & 0o022,
            "unsafe existing SSH config")
    content = SSH_CONFIG.read_bytes().decode("utf-8")
    require(content == SSH_POLICY, "existing staging SSH config differs; inspect manually")
    return content


def restore_ssh(data):
    if data["ssh_original"] is None:
        if SSH_CONFIG.exists() or SSH_CONFIG.is_symlink():
            require(ssh_original() == SSH_POLICY, "SSH config changed externally; refusing overwrite")
            SSH_CONFIG.unlink()
            fd = os.open(SSH_CONFIG.parent, os.O_RDONLY | os.O_DIRECTORY)
            try: os.fsync(fd)
            finally: os.close(fd)
        # Retry reload even if an earlier rollback removed the file already.
        run(["/usr/sbin/sshd", "-t"])
        run(["systemctl", "reload", "ssh"])


def plan(net):
    run(["systemctl", "is-enabled", "--quiet", "netfilter-persistent.service"])
    families = []
    for version in (4, 6):
        original, mode = read_rules(version)
        desired, psteps = transform(original, net, version, persistent=True)
        before = live(version)
        after, steps = transform(before, net, version, persistent=False)
        require(bool(psteps) == bool(steps), "persistent/live managed state differs; resolve manually")
        validate(version, desired)
        validate(version, after)  # test only, never restore this live snapshot
        families.append(dict(version=version, original=original, mode=mode, desired=desired, steps=steps))
    require(bool(families[0]["steps"]) == bool(families[1]["steps"]), "IPv4/IPv6 managed state differs")
    return families


def verify_live(version, net):
    text = live(version)
    _, steps = transform(text, net, version, persistent=False)
    require(not steps, "managed live rules missing")


def rollback(data):
    if data is None or data["state"] != "pending":
        return
    errors = []
    net = network(data["cidr"])
    for row in data["families"]:
        version = row["version"]
        try:
            # Never restore saved live tables or delete vendor/Docker rules.
            # Match only the exact tagged rules introduced by this operation.
            _, inputs, _ = parse(live(version), require_terminal=False)
            ssh, web = tagged(net, version)
            wanted = ssh + web
            for rule in reversed(wanted):
                matches = [r for _, r in inputs if canonical(r) == rule]
                require(len(matches) <= 1, "duplicate managed rules; operator recovery needed")
                if matches:
                    live_edit(version, "-D", *matches[0][2:])
        except (ValueError, OSError, subprocess.SubprocessError) as exc:
            errors.append(str(exc))
        try:
            current, _ = read_rules(version)
            require(current in (row["original"], row["desired"]), "persistent rules changed externally; refusing overwrite")
            if current != row["original"]:
                atomic(RULES / f"rules.v{version}", row["original"], row["mode"])
        except (ValueError, OSError, subprocess.SubprocessError) as exc:
            errors.append(str(exc))
    try:
        restore_ssh(data)
    except (ValueError, OSError, subprocess.SubprocessError) as exc:
        errors.append(str(exc))
    if errors:
        raise RuntimeError("rollback incomplete: " + "; ".join(errors))
    data["state"] = "rolled_back"
    journal(data)
    print("Unconfirmed firewall changes rolled back; original persistent files retained.")


def prepare(net, ssh, admin):
    previous = get_journal()
    require(previous is None or previous["state"] != "pending", "previous firewall confirmation pending; wait for rollback UNIT")
    families = plan(net)
    original_ssh = ssh_original()
    if not families[0]["steps"]:
        require(original_ssh == SSH_POLICY, "managed firewall exists but SSH config missing")
        verify_ssh(admin, ssh)
        print("OCI firewall already configured; no live or persistent change.")
        return
    data = dict(state="pending", cidr=str(net), ssh=ssh, boot=boot_id(),
                deadline=time.monotonic() + TIMEOUT, unit="duetvault-firewall-" + uuid.uuid4().hex,
                families=families, admin=admin, ssh_original=original_ssh)
    # Preserve a distinct original snapshot even after future reruns.
    backup = STATE / (data["unit"] + ".json")
    atomic(backup, json.dumps(data) + "\n")
    atomic(STATE / "rollback.py", Path(__file__).read_text())
    journal(data)
    try:
        run(["systemd-run", "--unit=" + data["unit"], f"--on-active={TIMEOUT}s",
             "--timer-property=AccuracySec=1s", "--property=Restart=on-failure", "--property=RestartSec=10s",
             "/usr/bin/python3", str(STATE / "rollback.py"), "rollback", data["unit"]])
        run(["systemctl", "is-active", "--quiet", data["unit"] + ".timer"])
        if original_ssh is None:
            atomic(SSH_CONFIG, SSH_POLICY, 0o644)
        verify_ssh(admin, ssh)
        run(["systemctl", "reload", "ssh"])
        for row in families:
            for index, rule in row["steps"]:
                live_edit(row["version"], "-I", str(index), *rule)
            verify_live(row["version"], net)
    except (ValueError, OSError, subprocess.SubprocessError):
        rollback(data)
        raise
    print(f"Live firewall trial active for {TIMEOUT}s. Confirm from a NEW SSH connection; otherwise automatic rollback. Files not changed yet.")


def confirm(net, ssh, admin):
    data = get_journal()
    require(data is not None and data["cidr"] == str(net) and data["admin"] == admin, "no matching firewall trial")
    if data["state"] == "confirmed":
        for version in (4, 6): verify_live(version, net)
        verify_ssh(admin, ssh)
        print("Firewall already confirmed."); return
    require(data["state"] == "pending" and data["boot"] == boot_id() and time.monotonic() < data["deadline"], "firewall trial expired; wait for rollback UNIT")
    require(ssh != data["ssh"], "confirmation must use a distinct SSH connection")
    run(["systemctl", "is-active", "--quiet", data["unit"] + ".timer"])
    try:
        verify_ssh(admin, ssh)
        run(["systemctl", "is-enabled", "--quiet", "netfilter-persistent.service"])
        for row in data["families"]:
            version = row["version"]
            verify_live(version, net)
            current, _ = read_rules(version)
            require(current == row["original"], "vendor rules changed during trial")
            validate(version, row["desired"])
        for row in data["families"]:
            atomic(RULES / f"rules.v{row['version']}", row["desired"], row["mode"])
        require(time.monotonic() < data["deadline"], "confirmation exceeded rollback deadline")
        data["state"] = "confirmed"; journal(data)
    except (ValueError, OSError, subprocess.SubprocessError):
        data["state"] = "pending"
        rollback(data)
        raise
    # If stopping timer fails, its serialized callback sees confirmed and
    # does nothing. Confirmation was already durably recorded.
    run(["systemctl", "stop", data["unit"] + ".timer"], check=False)
    print("OCI firewall confirmed and vendor-based rules persisted. Reboot/test before staging data.")


def rollback_for_unit(unit):
    data = get_journal()
    if data is not None and data["unit"] == unit:
        rollback(data)


def main():
    require(sys.platform.startswith("linux") and os.geteuid() == 0, "OCI root only")
    require(len(sys.argv) in (3, 4), "usage: oci_firewall.py prepare|confirm CIDR ADMIN, or rollback UNIT")
    STATE.mkdir(mode=0o700, exist_ok=True)
    st = STATE.lstat()
    require(stat.S_ISDIR(st.st_mode) and st.st_uid == 0 and stat.S_IMODE(st.st_mode) == 0o700, "unsafe firewall state directory")
    with (STATE / "lock").open("a") as lock:
        fcntl.flock(lock, fcntl.LOCK_EX)
        action = sys.argv[1]
        if action == "rollback" and len(sys.argv) == 3:
            # An old transient timer may fire after a later trial is started.
            rollback_for_unit(sys.argv[2])
            return
        require(action in ("prepare", "confirm") and len(sys.argv) == 4, "invalid command")
        net = network(sys.argv[2]); ssh = connection(os.environ.get("SSH_CONNECTION", ""), net)
        (prepare if action == "prepare" else confirm)(net, ssh, sys.argv[3])


if __name__ == "__main__":
    try:
        main()
    except (ValueError, OSError, RuntimeError, subprocess.SubprocessError) as error:
        print(f"OCI firewall refused: {error}", file=sys.stderr)
        sys.exit(1)
