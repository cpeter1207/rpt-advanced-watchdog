# SPDX-License-Identifier: GPL-2.0-or-later
"""One bounded health and recovery pass for an RPT Advanced host."""

import argparse
import json
import logging
import os
import re
import stat
import subprocess
import time
from pathlib import Path
from typing import NamedTuple

SYSTEMCTL = "/usr/bin/systemctl"
NMCLI = "/usr/bin/nmcli"
IP = "/usr/sbin/ip"
JOURNALCTL = "/usr/bin/journalctl"
APT_GET = "/usr/bin/apt-get"
OPENSSL = "/usr/bin/openssl"
APT_CACHE = "/var/cache/apt/archives"
CONFIG_PATH = Path("/etc/rpt-advanced-watchdog/watchdog.json")
RUN_DIR = Path("/run/rpt-advanced-watchdog")
RECEIPT_PATH = Path("/var/lib/rpt-advanced-watchdog/disk-reboot")
UNIT = re.compile(r"[A-Za-z0-9_][\w.@:-]*\.service", re.ASCII)
INTERFACE = re.compile(r"[A-Za-z0-9_][\w.-]{0,14}", re.ASCII)
PROFILE = re.compile(r"[a-fA-F0-9]{8}(?:-[a-fA-F0-9]{4}){3}-[a-fA-F0-9]{12}")
REPAIRABLE_UNIT_STATES = {"enabled", "enabled-runtime", "static"}
COMMAND_TIMEOUT = 20
RENEWAL_TIMEOUT = 180
LOG = logging.getLogger("rpt-advanced-watchdog")


class Capacity(NamedTuple):
    """Available non-reserved bytes and inodes on the containing filesystem."""

    device: int
    bytes: int
    inodes: int | None


class Host:
    """The systemd, NetworkManager, storage and certificate boundary."""

    def __init__(self, receipt=RECEIPT_PATH):
        self.receipt = receipt
        self.deadline = time.monotonic() + 65 + RENEWAL_TIMEOUT

    def command(self, argv, *, timeout=COMMAND_TIMEOUT):
        timeout = min(timeout, self.deadline - time.monotonic())
        if timeout <= 0:
            return subprocess.CompletedProcess(argv, 124, "")
        try:
            return subprocess.run(
                argv,
                capture_output=True,
                text=True,
                encoding="utf-8",
                errors="replace",
                check=False,
                timeout=timeout,
                env={**os.environ, "LC_ALL": "C"},
            )
        except (OSError, subprocess.TimeoutExpired):
            return subprocess.CompletedProcess(argv, 124, "")

    def capacity(self, path):
        try:
            device = os.stat(path).st_dev
            usage = os.statvfs(path)
            return Capacity(
                device,
                usage.f_bavail * usage.f_frsize,
                usage.f_favail if usage.f_files else None,
            )
        except OSError:
            return None

    def journal_path(self):
        try:
            identity = Path("/etc/machine-id").read_text(encoding="ascii").strip()
        except (OSError, ValueError):
            return None
        if re.fullmatch(r"[0-9a-f]{32}", identity):
            return f"/var/log/journal/{identity}"
        return None

    def incident_receipt(self, action):
        try:
            if action == "clear":
                self.receipt.unlink(missing_ok=True)
                return True
            with self.receipt.open("xb") as receipt:
                receipt.write(b"disk recovery requested a reboot\n")
                receipt.flush()
                os.fsync(receipt.fileno())
            directory = os.open(self.receipt.parent, os.O_RDONLY | os.O_DIRECTORY)
            try:
                os.fsync(directory)
            finally:
                os.close(directory)
            return True
        except FileExistsError:
            return False
        except OSError:
            LOG.warning("Could not durably record the disk recovery action")
            return False


def fields(output):
    """Parse named systemd properties without interpreting their values."""
    return dict(line.split("=", 1) for line in output.splitlines() if "=" in line)


class Watchdog:
    """Apply the site's bounded recovery policy to current host observations."""

    def __init__(
        self, settings, state, host, now, *, repair=True, save_state=lambda: None
    ):
        self.settings = settings
        self.state = state
        self.host = host
        self.now = now
        self.repair = repair
        self.save_state = save_state
        self.samples = settings.get("failure_samples", 2)
        self.cooldown = settings.get("cooldown_seconds", 300)
        self.failures = state.setdefault("failures", {})
        self.attempts = state.setdefault("attempts", {})

    def failed(self, key, failed):
        if not failed:
            self.failures.pop(key, None)
            return False
        count = min(self.samples, self.failures.get(key, 0) + 1)
        self.failures[key] = count
        return count >= self.samples

    def may_repair(self, key):
        previous = self.attempts.get(key, -self.cooldown)
        return self.repair and self.now - previous >= self.cooldown

    def effect(self, label, argv, *, timeout=COMMAND_TIMEOUT):
        result = self.host.command(argv, timeout=timeout)
        if result.returncode:
            LOG.warning("%s failed (exit %s)", label, result.returncode)
        else:
            LOG.info("%s completed", label)
        return result.returncode == 0

    def check(self):
        disk_ready = self.disk() if "disk" in self.settings else True
        self.services(disk_ready)
        if wifi := self.settings.get("wifi"):
            self.wireless(wifi)
        for certificate in self.settings.get("certificates", []):
            self.certificate(certificate, disk_ready)

    def disk(self):
        policy = self.settings["disk"]

        def enough(space):
            return (
                space is not None
                and space.bytes >= policy.get("minimum_free_bytes", 268435456)
                and (
                    space.inodes is None
                    or space.inodes >= policy.get("minimum_free_inodes", 128)
                )
            )

        space = self.host.capacity("/var")
        if enough(space):
            self.failed("disk", False)
            return True
        if space is None:
            LOG.warning("Cannot read free space on /var")
            return False
        # A return to pressure invalidates permission based on an earlier cleanup.
        self.state.pop("controller_start", None)
        if self.failures.get("disk", 0) == 0:
            self.state.pop("disk_cleanup", None)
            LOG.warning("Free space or inodes are below the /var threshold")
        confirmed = self.failed("disk", True)
        if not (confirmed and policy.get("cleanup", True) and self.may_repair("disk")):
            return False
        self.attempts["disk"] = self.now

        def on_var(path):
            usage = self.host.capacity(path) if path else None
            return usage is not None and usage.device == space.device

        journal = self.host.journal_path()
        cleaned = False
        if on_var(journal):
            self.effect("Journal rotation", [JOURNALCTL, "--rotate"])
            cleaned = self.effect(
                "Archived journal cleanup",
                [
                    JOURNALCTL,
                    f"--directory={journal}",
                    "--vacuum-size=64M",
                    "--vacuum-files=4",
                ],
            )
        if not enough(self.host.capacity("/var")) and on_var(APT_CACHE):
            cleaned = (
                self.effect(
                    "APT download cache cleanup",
                    [APT_GET, "clean", "-o", f"Dir::Cache::archives={APT_CACHE}"],
                )
                or cleaned
            )
        ready = enough(self.host.capacity("/var"))
        if cleaned and ready:
            self.state["disk_cleanup"] = True
        return ready

    def services(self, disk_ready):
        for item in self.settings.get("services", []):
            unit = item["unit"]
            result = self.host.command(
                [
                    SYSTEMCTL,
                    "show",
                    (
                        "--property=LoadState,ActiveState,UnitFileState,"
                        "Result,ExecMainStartTimestampMonotonic,ExecMainCode,ExecMainStatus"
                    ),
                    unit,
                ]
            )
            status = fields(result.stdout) if result.returncode == 0 else {}
            active = status.get("ActiveState")
            known = status.get("LoadState") == "loaded"
            selected = status.get("UnitFileState") in REPAIRABLE_UNIT_STATES
            started = status.get("ExecMainStartTimestampMonotonic", "0")
            started = int(started) if started.isdecimal() else 0
            healthy = None
            if known and active == "active":
                probe = item.get("health_command")
                healthy = self.host.command(probe).returncode if probe else 0
            controller = unit == self.settings.get("controller", "rpt-advanced.service")
            if controller and disk_ready:
                if healthy == 0 and self.repair:
                    self.state.pop("controller_start", None)
                    self.state.pop("disk_cleanup", None)
                    if selected and "disk" in self.settings:
                        self.host.incident_receipt("clear")
                before = self.state.get("controller_start")
                startup_failed = (
                    "disk" in self.settings
                    and known
                    and selected
                    and active == "failed"
                    and status.get("Result") not in (None, "success")
                    and before is not None
                    and started > before
                )
                if startup_failed:
                    code = status.get("ExecMainCode")
                    exit_status = status.get("ExecMainStatus", "")
                    # systemd reserves exit statuses 200 and above for execution setup.
                    controller_failed = code in {"2", "3"} or (
                        code == "1"
                        and exit_status.isdecimal()
                        and 0 < int(exit_status) < 200
                    )
                    if controller_failed and self.disk_reboot():
                        return
            failed = (
                known
                and selected
                and (
                    active == "failed"
                    or (healthy == 1 and item.get("restart_unhealthy", False))
                )
            )
            if healthy not in (0, None) and self.failures.get(unit, 0) == 0:
                LOG.warning("Health check for %s reports exit %d", unit, healthy)
            if failed and self.failures.get(unit, 0) == 0:
                LOG.warning("Watchdog observed a failure in %s", unit)
            confirmed = self.failed(unit, failed)
            if not (confirmed and disk_ready and self.may_repair(unit)):
                continue
            self.attempts[unit] = self.now
            if (
                active == "failed"
                and status.get("Result") == "start-limit-hit"
                and not self.effect(
                    f"Clear {unit} start limit", [SYSTEMCTL, "reset-failed", unit]
                )
            ):
                continue
            if controller and active == "failed" and self.state.get("disk_cleanup"):
                self.state.setdefault("controller_start", started)
            action = "start" if active == "failed" else "restart"
            self.effect(f"{action} {unit}", [SYSTEMCTL, action, unit])

    def disk_reboot(self):
        policy = self.settings["disk"]
        if not self.may_repair("disk-reboot") or not policy.get(
            "reboot_after_failed_start", True
        ):
            return False
        self.attempts["disk-reboot"] = self.now
        guard = policy.get("reboot_guard")
        if guard and self.host.command(guard).returncode:
            LOG.warning("Disk recovery reboot guard withheld approval")
            return False
        if not self.host.incident_receipt("set"):
            return False
        self.effect("Disk recovery reboot", [SYSTEMCTL, "reboot"])
        return True

    def wireless(self, policy):
        result = self.host.command(
            [NMCLI, "-t", "-f", "DEVICE,TYPE,STATE", "device", "status"]
        )
        if result.returncode:
            return
        devices = []
        for line in result.stdout.splitlines():
            name, _, remainder = line.partition(":")
            kind, _, state = remainder.partition(":")
            if (
                kind == "wifi"
                and INTERFACE.fullmatch(name)
                and name == policy.get("device", name)
            ):
                devices.append((name, state))
        if len(devices) != 1:
            return
        name, state = devices[0]
        remembered = self.state.setdefault("profiles", {})
        if state == "connected":
            active = self.host.command(
                [
                    NMCLI,
                    "-t",
                    "-f",
                    "UUID,TYPE,DEVICE",
                    "connection",
                    "show",
                    "--active",
                ]
            )
            for line in active.stdout.splitlines() if active.returncode == 0 else ():
                profile, _, rest = line.partition(":")
                if rest in (
                    f"802-11-wireless:{name}",
                    f"wifi:{name}",
                ) and PROFILE.fullmatch(profile):
                    remembered[name] = profile
        key = f"wifi:{name}"
        lost = state in {"disconnected", "failed"}
        if lost and self.failures.get(key, 0) == 0:
            LOG.warning("Wireless device %s is disconnected", name)
        confirmed = self.failed(key, lost)
        profile = policy.get("profile", remembered.get(name))
        if not (
            confirmed
            and profile
            and policy.get("recover", False)
            and self.may_repair(key)
        ):
            return
        radio = self.host.command([NMCLI, "-t", "-f", "WIFI-HW,WIFI", "radio"])
        if radio.returncode or radio.stdout.strip() != "enabled:enabled":
            return
        device_status = self.host.command(
            [NMCLI, "-g", "GENERAL.AUTOCONNECT", "device", "show", name]
        )
        if device_status.returncode or device_status.stdout.strip() != "yes":
            return
        profile_status = self.host.command(
            [
                NMCLI,
                "-g",
                "connection.type,connection.interface-name,connection.autoconnect",
                "connection",
                "show",
                "uuid",
                profile,
            ]
        )
        if profile_status.returncode or profile_status.stdout.splitlines() not in (
            ["802-11-wireless", name, "yes"],
            ["802-11-wireless", "", "yes"],
            ["802-11-wireless", "--", "yes"],
        ):
            return
        self.attempts[key] = self.now
        if policy.get("cycle", False):
            link = [IP, "link", "set", "dev", name]
            self.effect(f"Bring down {name}", [*link, "down"])
            self.effect(f"Bring up {name}", [*link, "up"])
        self.effect(
            f"Reconnect {name}",
            [
                NMCLI,
                "--wait",
                "12",
                "connection",
                "up",
                "uuid",
                profile,
                "ifname",
                name,
            ],
        )

    def certificate(self, item, disk_ready):
        name, path = item["name"], item["path"]
        days = item.get("renew_before_days", 30)
        inspect = [
            OPENSSL,
            "x509",
            "-in",
            path,
            "-noout",
            "-checkend",
            str(days * 86400),
        ]
        now = self.host.command(inspect)
        failed = now.returncode != 0
        key = f"tls:{name}"
        if failed and self.failures.get(key, 0) == 0:
            LOG.warning("Certificate %s expires soon or cannot be read", name)
        self.failed(key, failed)
        hook = item.get("renew_command")
        pending = self.state.setdefault("certificate_reload", {})
        if not (disk_ready and self.may_repair(key)):
            return
        if failed:
            if now.stdout.strip() != "Certificate will expire" or not hook:
                return
            self.attempts[key] = self.now
            pending[key] = True
            self.save_state()
            if (
                not self.effect(f"Renew {name}", hook, timeout=RENEWAL_TIMEOUT)
                or self.host.command(inspect).returncode
            ):
                LOG.warning("Certificate %s did not renew successfully", name)
                return
        elif not pending.get(key):
            return
        else:
            self.attempts[key] = self.now
        verify = [OPENSSL, "verify", "-purpose", item.get("purpose", "sslserver")]
        if ca := item.get("ca_file"):
            verify.extend(["-CAfile", ca])
        if hostname := item.get("hostname"):
            verify.extend(["-verify_hostname", hostname])
        if address := item.get("ip_address"):
            verify.extend(["-verify_ip", address])
        if not self.effect(f"Verify {name}", [*verify, "-untrusted", path, path]):
            return
        if (validate := item.get("validate_command")) and not self.effect(
            f"Validate {name}", validate
        ):
            return
        if (unit := item.get("reload_unit")) and not self.effect(
            f"Reload {unit}", [SYSTEMCTL, "reload", unit]
        ):
            return
        pending.pop(key, None)


def checked_json(config):
    """Reject a writable, non-root or linked configuration before running helpers."""
    descriptor = os.open(config, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    with os.fdopen(descriptor, encoding="utf-8") as source:
        info = os.fstat(source.fileno())
        if info.st_uid != 0 or info.st_mode & 0o022 or not stat.S_ISREG(info.st_mode):
            raise ValueError("Watchdog configuration must be a root-owned regular file")
        return json.load(source)


def validate(settings):
    """Validate every configured action before executing the first check."""

    def check(value, valid):
        if not valid(value):
            raise ValueError("Invalid watchdog configuration")

    def command(value):
        return (
            isinstance(value, list)
            and value
            and all(isinstance(arg, str) and "\0" not in arg for arg in value)
            and os.path.isabs(value[0])
        )

    def booleans(section, *keys):
        check(section, lambda value: isinstance(value, dict))
        for key in keys:
            if key in section:
                check(section[key], lambda value: type(value) is bool)

    def path(value):
        return isinstance(value, str) and "\0" not in value and os.path.isabs(value)

    check(settings, lambda value: isinstance(value, dict))
    for key in ("failure_samples", "cooldown_seconds"):
        check(settings.get(key, 1), lambda value: type(value) is int and value > 0)
    check(settings.get("controller", "rpt-advanced.service"), UNIT.fullmatch)
    services = settings.get("services", [])
    check(services, lambda value: isinstance(value, list))
    for item in services:
        booleans(item, "restart_unhealthy")
        check(item["unit"], UNIT.fullmatch)
        if "health_command" in item:
            check(item["health_command"], command)
    disk = settings.get("disk", {})
    booleans(disk, "cleanup", "reboot_after_failed_start")
    for key in ("minimum_free_bytes", "minimum_free_inodes"):
        check(disk.get(key, 1), lambda value: type(value) is int and value > 0)
    if "reboot_guard" in disk:
        check(disk["reboot_guard"], command)
    wifi = settings.get("wifi", {})
    booleans(wifi, "recover", "cycle")
    if "device" in wifi:
        check(wifi["device"], INTERFACE.fullmatch)
    if "profile" in wifi:
        check(wifi["profile"], PROFILE.fullmatch)
    certificates = settings.get("certificates", [])
    check(certificates, lambda value: isinstance(value, list))
    for item in certificates:
        check(item, lambda value: isinstance(value, dict))
        check(item["name"], lambda value: isinstance(value, str) and bool(value))
        check(item["path"], path)
        if "ca_file" in item:
            check(item["ca_file"], path)
        check(item.get("purpose", "sslserver"), {"sslserver", "sslclient"}.__contains__)
        check(
            item.get("renew_before_days", 30),
            lambda value: type(value) is int and value > 0,
        )
        for key in ("renew_command", "validate_command"):
            if key in item:
                check(item[key], command)
        if "reload_unit" in item:
            check(item["reload_unit"], UNIT.fullmatch)


def main():
    """Run once. The installed timer and its sandbox bound each invocation."""
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--config", type=Path, default=CONFIG_PATH)
    parser.add_argument("--check-only", action="store_true")
    args = parser.parse_args()
    logging.basicConfig(level=logging.INFO, format="%(levelname)s: %(message)s")
    if (RUN_DIR / "paused").exists():
        return 0
    path = RUN_DIR / "state.json"
    try:
        settings = checked_json(args.config)
        validate(settings)
        state = json.loads(path.read_text(encoding="utf-8")) if path.exists() else {}

        def save_state():
            temporary = path.with_suffix(".new")
            temporary.write_text(json.dumps(state), encoding="utf-8")
            temporary.replace(path)

        Watchdog(
            settings,
            state,
            Host(),
            time.monotonic(),
            repair=not args.check_only,
            save_state=save_state,
        ).check()
        if not args.check_only:
            save_state()
        return 0
    except (KeyError, OSError, TypeError, ValueError):
        LOG.error("Watchdog could not read its configuration or runtime state")
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
