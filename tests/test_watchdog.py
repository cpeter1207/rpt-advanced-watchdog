"""Exercise watchdog decisions without changing a host service or network."""

import contextlib
import io
import json
import os
import runpy
import stat
import subprocess
import sys
import tempfile
import unittest
from collections import deque
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

import watchdog
from watchdog import Capacity, Host, Watchdog

CONTROLLER = "rpt-advanced.service"
NGINX = "nginx.service"
PROFILE = "64dcf146-4002-43b6-93f9-c854ad3fc177"


def unit(
    active="active", enabled="enabled", started=10, result="success", exit_status=1
):
    return (
        f"LoadState=loaded\nActiveState={active}\nUnitFileState={enabled}\n"
        f"ExecMainStartTimestampMonotonic={started}\nResult={result}\n"
        f"ExecMainCode=1\nExecMainStatus={exit_status}\n"
    )


class Fixture:
    def __init__(self):
        self.now = 600
        self.units = {CONTROLLER: unit(), NGINX: unit()}
        self.commands = []
        self.command_timeouts = {}
        self.responses = {}
        self.spaces = {"/var": Capacity(1, 100, 100)}
        self.receipt = False
        self.journal = "/var/log/journal/fixture"
        self.settings = {
            "controller": CONTROLLER,
            "services": [{"unit": CONTROLLER}, {"unit": NGINX}],
            "failure_samples": 2,
            "cooldown_seconds": 300,
        }
        self.state = {}

    def command(self, argv, *, timeout=20):
        argv = tuple(argv)
        self.commands.append(argv)
        self.command_timeouts[argv] = timeout
        if argv not in self.responses and argv[:2] == ("/usr/bin/systemctl", "show"):
            return subprocess.CompletedProcess(argv, 0, self.units[argv[-1]])
        response = self.responses.get(argv, (0, ""))
        code, output = response.popleft() if isinstance(response, deque) else response
        return subprocess.CompletedProcess(argv, code, output)

    def capacity(self, path):
        space = self.spaces.get(path)
        return space.popleft() if isinstance(space, deque) else space

    def journal_path(self):
        return self.journal

    def incident_receipt(self, action):
        if action == "set":
            if self.receipt:
                return False
            self.receipt = True
            return True
        self.receipt = False
        return True

    def check(self, repair=True):
        Watchdog(self.settings, self.state, self, self.now, repair=repair).check()
        self.now += 60

    def actions(self, executable, verb):
        return [args for args in self.commands if args[:2] == (executable, verb)]


class WatchdogTests(unittest.TestCase):
    def test_appliance_listener_obeys_opt_in_recovery(self):
        config = Path(__file__).resolve().parents[1] / "config/watchdog.json"
        services = json.loads(config.read_text())["services"]
        name = "rpt-advanced-management.service"
        self.assertIn({"unit": name}, services)
        for state, enabled, recovered in (
            ("failed", "enabled", True),
            ("inactive", "enabled", False),
            ("failed", "masked", False),
            ("failed", "disabled", False),
        ):
            f = Fixture()
            f.settings["services"] = [{"unit": name}]
            f.units[name] = unit(state, enabled, result="exit-code")
            f.check()
            f.check()
            self.assertEqual(bool(f.actions("/usr/bin/systemctl", "start")), recovered)

    def test_waits_for_failure_confirmation_and_respects_an_intentional_stop(self):
        f = Fixture()
        f.units[CONTROLLER] = unit("failed", result="exit-code")
        f.units[NGINX] = unit("inactive", enabled="disabled")
        f.check()
        self.assertEqual(f.actions("/usr/bin/systemctl", "start"), [])
        f.check()
        self.assertEqual(
            f.actions("/usr/bin/systemctl", "start"),
            [("/usr/bin/systemctl", "start", CONTROLLER)],
        )
        f.check()
        self.assertEqual(len(f.actions("/usr/bin/systemctl", "start")), 1)
        self.assertEqual(f.actions("/usr/bin/systemctl", "reboot"), [])

    def test_observe_only_leaves_failed_service_alone(self):
        f = Fixture()
        f.units[CONTROLLER] = unit("failed", result="exit-code")
        f.check(repair=False)
        f.check(repair=False)
        self.assertEqual(f.actions("/usr/bin/systemctl", "start"), [])

    def test_recovery_clears_start_limit_at_most_once_per_cooldown(self):
        f = Fixture()
        # systemd can retain the first exit result even after refusing another start.
        f.units[CONTROLLER] = unit("failed", result="exit-code")
        reset = (watchdog.SYSTEMCTL, "reset-failed", CONTROLLER)
        f.responses[reset] = (1, "")
        f.check()
        f.check()
        f.check()
        self.assertEqual(f.commands.count(reset), 1)
        self.assertEqual(f.actions(watchdog.SYSTEMCTL, "start"), [])
        f.now += 300
        f.responses[reset] = (0, "")
        f.check()
        self.assertEqual(f.commands.count(reset), 2)
        self.assertEqual(
            f.actions(watchdog.SYSTEMCTL, "start"),
            [(watchdog.SYSTEMCTL, "start", CONTROLLER)],
        )

    def test_responsive_degraded_controller_does_not_trigger_restart(self):
        f = Fixture()
        f.settings["services"][0].update(
            health_command=["/probe-controller"], restart_unhealthy=True
        )
        f.responses[("/probe-controller",)] = (2, "")
        f.check()
        f.check()
        self.assertEqual(f.actions("/usr/bin/systemctl", "restart"), [])
        f.responses[("/probe-controller",)] = (1, "")
        f.check()
        f.check()
        self.assertEqual(
            f.actions("/usr/bin/systemctl", "restart"),
            [("/usr/bin/systemctl", "restart", CONTROLLER)],
        )

    def test_disk_cleanup_and_new_failed_controller_invocation_allow_one_reboot(self):
        f = Fixture()
        f.settings["disk"] = {
            "minimum_free_bytes": 50,
            "minimum_free_inodes": 20,
            "cleanup": True,
        }
        f.spaces.update(
            {
                "/var": Capacity(1, 60, 5),
                f.journal: Capacity(1, 60, 5),
                "/var/cache/apt/archives": Capacity(2, 60, 5),
            }
        )
        f.units[CONTROLLER] = unit("failed", result="exit-code")
        f.check()
        self.assertEqual(f.actions("/usr/bin/systemctl", "start"), [])
        self.assertEqual(f.actions("/usr/bin/apt-get", "clean"), [])
        self.assertEqual(f.actions("/usr/bin/journalctl", "--rotate"), [])
        restored = Capacity(1, 100, 100)
        f.spaces["/var"] = deque([Capacity(1, 60, 5), restored, restored])
        f.check()
        self.assertEqual(len(f.actions("/usr/bin/journalctl", "--rotate")), 1)
        self.assertEqual(f.actions("/usr/bin/apt-get", "clean"), [])
        self.assertEqual(
            f.actions("/usr/bin/systemctl", "start"),
            [(watchdog.SYSTEMCTL, "start", CONTROLLER)],
        )
        self.assertTrue(f.state["disk_cleanup"])
        f.spaces["/var"] = restored
        self.assertEqual(f.actions("/usr/bin/systemctl", "reboot"), [])
        f.units[CONTROLLER] = unit("failed", started=30, result="exit-code")
        f.check()
        self.assertTrue(f.receipt)
        self.assertEqual(len(f.actions("/usr/bin/systemctl", "reboot")), 1)
        f.check()
        self.assertEqual(len(f.actions("/usr/bin/systemctl", "reboot")), 1)
        f.units[CONTROLLER] = unit()
        f.check()
        self.assertFalse(f.receipt)

    def test_wireless_recovery_uses_selected_profile_and_device(self):
        f = Fixture()
        f.settings["wifi"] = {"device": "wlan0", "profile": PROFILE, "recover": True}
        f.responses[
            ("/usr/bin/nmcli", "-t", "-f", "DEVICE,TYPE,STATE", "device", "status")
        ] = (0, "wlan0:wifi:disconnected\neth0:ethernet:connected\n")
        f.responses[("/usr/bin/nmcli", "-t", "-f", "WIFI-HW,WIFI", "radio")] = (
            0,
            "enabled:enabled\n",
        )
        f.responses[
            ("/usr/bin/nmcli", "-g", "GENERAL.AUTOCONNECT", "device", "show", "wlan0")
        ] = (0, "yes\n")
        f.responses[
            (
                "/usr/bin/nmcli",
                "-g",
                "connection.type,connection.interface-name,connection.autoconnect",
                "connection",
                "show",
                "uuid",
                PROFILE,
            )
        ] = (0, "802-11-wireless\nwlan0\nyes\n")
        reconnect = (
            "/usr/bin/nmcli",
            "--wait",
            "12",
            "connection",
            "up",
            "uuid",
            PROFILE,
            "ifname",
            "wlan0",
        )
        f.check()
        self.assertNotIn(reconnect, f.commands)
        f.check()
        self.assertIn(reconnect, f.commands)

    def test_rejects_unrenewed_certificate_before_reloading_nginx(self):
        f = Fixture()
        f.settings["certificates"] = [
            {
                "name": "console",
                "path": "/test/console.pem",
                "renew_before_days": 7,
                "renew_command": ["/renew-console"],
                "validate_command": ["/usr/sbin/nginx", "-t"],
                "reload_unit": NGINX,
            }
        ]
        f.responses[
            (
                "/usr/bin/openssl",
                "x509",
                "-in",
                "/test/console.pem",
                "-noout",
                "-checkend",
                "604800",
            )
        ] = (1, "Certificate will expire")
        f.check()
        self.assertIn(("/renew-console",), f.commands)
        self.assertNotIn(("/usr/sbin/nginx", "-t"), f.commands)
        self.assertEqual(f.actions("/usr/bin/systemctl", "reload"), [])

    def test_pressure_can_clean_apt_downloads_without_a_persistent_journal(self):
        f = Fixture()
        f.settings["disk"] = {"minimum_free_bytes": 50, "minimum_free_inodes": 20}
        f.spaces["/var"] = Capacity(1, 40, None)
        f.spaces[watchdog.APT_CACHE] = Capacity(1, 40, None)
        f.journal = None
        f.check()
        f.check()
        self.assertEqual(
            f.actions(watchdog.APT_GET, "clean"),
            [
                (
                    watchdog.APT_GET,
                    "clean",
                    "-o",
                    "Dir::Cache::archives=/var/cache/apt/archives",
                )
            ],
        )
        self.assertEqual(f.actions(watchdog.JOURNALCTL, "--rotate"), [])
        self.assertNotIn("disk_cleanup", f.state)
        self.assertEqual(f.actions(watchdog.SYSTEMCTL, "reboot"), [])
        f.spaces["/var"] = Capacity(1, 100, None)
        f.check()
        self.assertNotIn("disk_cleanup", f.state)

    def test_unknown_space_or_disabled_cleanup_cannot_restart_the_controller(self):
        for space in (None, Capacity(1, 0, 0)):
            with self.subTest(space=space):
                f = Fixture()
                f.settings["disk"] = {"cleanup": False}
                f.units[CONTROLLER] = unit("failed", result="exit-code")
                f.spaces["/var"] = space
                f.check()
                f.check()
                self.assertEqual(f.actions(watchdog.SYSTEMCTL, "start"), [])
                self.assertEqual(f.actions(watchdog.APT_GET, "clean"), [])

    def test_unavailable_same_filesystem_caches_do_not_arm_a_reboot(self):
        f = Fixture()
        f.settings["disk"] = {"minimum_free_bytes": 50}
        f.spaces["/var"] = Capacity(1, 40, 256)
        f.spaces[f.journal] = Capacity(2, 100, 256)
        f.spaces[watchdog.APT_CACHE] = Capacity(2, 100, 256)
        f.units[CONTROLLER] = unit("failed", result="exit-code")
        f.check()
        f.check()
        self.assertNotIn("disk_cleanup", f.state)
        self.assertEqual(f.actions(watchdog.JOURNALCTL, "--rotate"), [])
        self.assertEqual(f.actions(watchdog.APT_GET, "clean"), [])
        f.spaces["/var"] = Capacity(1, 100, 256)
        f.check()
        self.assertEqual(
            f.actions(watchdog.SYSTEMCTL, "start"),
            [(watchdog.SYSTEMCTL, "start", CONTROLLER)],
        )
        self.assertNotIn("controller_start", f.state)
        f.units[CONTROLLER] = unit("failed", started=11, result="exit-code")
        f.check()
        self.assertEqual(f.actions(watchdog.SYSTEMCTL, "reboot"), [])

    def test_disk_reboot_is_fenced_by_policy_guard_and_existing_receipt(self):
        for marker, guard, enabled, observed, wanted in (
            (False, False, False, 20, 0),
            (False, True, True, 20, 0),
            (True, False, True, 20, 0),
            (False, False, True, 10, 0),
            (False, False, True, 20, 1),
        ):
            with self.subTest(
                marker=marker, guard=guard, enabled=enabled, observed=observed
            ):
                f = Fixture()
                f.settings["disk"] = {
                    "minimum_free_bytes": 50,
                    "minimum_free_inodes": 20,
                    "reboot_after_failed_start": enabled,
                }
                if guard:
                    f.settings["disk"]["reboot_guard"] = ["/require-unkeyed"]
                    f.responses[("/require-unkeyed",)] = (1, "")
                f.state = {"controller_start": 10, "disk_cleanup": True}
                f.units[CONTROLLER] = unit(
                    "failed", started=observed, result="exit-code"
                )
                f.receipt = marker
                f.check()
                self.assertEqual(len(f.actions(watchdog.SYSTEMCTL, "reboot")), wanted)

    def test_systemd_setup_failure_cannot_authorize_disk_reboot(self):
        f = Fixture()
        f.settings["disk"] = {"minimum_free_bytes": 50, "minimum_free_inodes": 20}
        f.state = {"controller_start": 10, "disk_cleanup": True}
        f.units[CONTROLLER] = unit(
            "failed", started=20, result="exit-code", exit_status=203
        )
        f.check()
        self.assertFalse(f.receipt)
        self.assertEqual(f.actions(watchdog.SYSTEMCTL, "reboot"), [])

    def test_wireless_discovery_remembers_only_the_interface_active_profile(self):
        f = Fixture()
        f.settings["wifi"] = {"recover": True, "cycle": True}
        devices = (watchdog.NMCLI, "-t", "-f", "DEVICE,TYPE,STATE", "device", "status")
        active = (
            watchdog.NMCLI,
            "-t",
            "-f",
            "UUID,TYPE,DEVICE",
            "connection",
            "show",
            "--active",
        )
        radio = (watchdog.NMCLI, "-t", "-f", "WIFI-HW,WIFI", "radio")
        device_autoconnect = (
            watchdog.NMCLI,
            "-g",
            "GENERAL.AUTOCONNECT",
            "device",
            "show",
            "wlan0",
        )
        profile_status = (
            watchdog.NMCLI,
            "-g",
            "connection.type,connection.interface-name,connection.autoconnect",
            "connection",
            "show",
            "uuid",
            PROFILE,
        )
        f.responses[devices] = (0, "wlan0:wifi:connected\n")
        f.responses[active] = (
            0,
            f"ignored:802-11-wireless:wlan0\n{PROFILE}:802-11-wireless:wlan0\n",
        )
        f.check()
        self.assertEqual(f.state["profiles"], {"wlan0": PROFILE})
        f.responses[devices] = (0, "wlan0:wifi:disconnected\n")
        f.responses[radio] = (0, "disabled:enabled\n")
        f.check()
        f.check()
        self.assertNotIn(profile_status, f.commands)
        f.responses[radio] = (0, "enabled:enabled\n")
        f.responses[device_autoconnect] = (0, "yes\n")
        f.responses[profile_status] = (0, "802-11-wireless\nwlan0\nno\n")
        f.check()
        self.assertFalse(f.actions("/usr/sbin/ip", "link"))
        f.responses[profile_status] = (0, "802-11-wireless\n--\nyes\n")
        f.responses[device_autoconnect] = (0, "no\n")
        f.check()
        self.assertFalse(f.actions(watchdog.NMCLI, "--wait"))
        f.responses[device_autoconnect] = (0, "yes\n")
        f.check()
        self.assertEqual(
            [
                item
                for item in f.commands
                if item[:2] in (("/usr/sbin/ip", "link"), (watchdog.NMCLI, "--wait"))
            ],
            [
                ("/usr/sbin/ip", "link", "set", "dev", "wlan0", "down"),
                ("/usr/sbin/ip", "link", "set", "dev", "wlan0", "up"),
                (
                    watchdog.NMCLI,
                    "--wait",
                    "12",
                    "connection",
                    "up",
                    "uuid",
                    PROFILE,
                    "ifname",
                    "wlan0",
                ),
            ],
        )

    def test_wireless_ambiguous_or_unavailable_device_is_left_alone(self):
        f = Fixture()
        f.settings["wifi"] = {"profile": PROFILE, "recover": True}
        status = (watchdog.NMCLI, "-t", "-f", "DEVICE,TYPE,STATE", "device", "status")
        f.responses[status] = (1, "")
        f.check()
        f.responses[status] = (0, "wlan0:wifi:disconnected\nwlan1:wifi:disconnected\n")
        f.check()
        self.assertFalse(
            any(argv[:2] == (watchdog.NMCLI, "--wait") for argv in f.commands)
        )

    def test_refreshed_certificate_is_verified_before_validation_and_reload(self):
        f = Fixture()
        f.settings["certificates"] = [
            {
                "name": "console",
                "path": "/test/console.pem",
                "renew_command": ["/renew-console"],
                "ca_file": "/test/ca.pem",
                "hostname": "radio.example",
                "ip_address": "192.0.2.1",
                "reload_unit": NGINX,
                "validate_command": ["/usr/sbin/nginx", "-t"],
            }
        ]
        inspect = (
            watchdog.OPENSSL,
            "x509",
            "-in",
            "/test/console.pem",
            "-noout",
            "-checkend",
            "2592000",
        )
        verify = (
            watchdog.OPENSSL,
            "verify",
            "-purpose",
            "sslserver",
            "-CAfile",
            "/test/ca.pem",
            "-verify_hostname",
            "radio.example",
            "-verify_ip",
            "192.0.2.1",
            "-untrusted",
            "/test/console.pem",
            "/test/console.pem",
        )
        for phase in ("verify", "validate", "passed"):
            with self.subTest(phase=phase):
                f.state.clear()
                f.commands.clear()
                f.responses[inspect] = deque([(1, "Certificate will expire"), (0, "")])
                f.responses[verify] = (int(phase == "verify"), "")
                f.responses[("/usr/sbin/nginx", "-t")] = (int(phase == "validate"), "")
                f.check()
                self.assertEqual(f.command_timeouts[("/renew-console",)], 180)
                self.assertIn(verify, f.commands)
                self.assertEqual(
                    f.actions(watchdog.SYSTEMCTL, "reload"),
                    [(watchdog.SYSTEMCTL, "reload", NGINX)]
                    if phase == "passed"
                    else [],
                )
        f.responses[inspect] = (0, "Certificate will not expire")
        f.now += 300
        f.check()
        self.assertNotIn("tls:console", f.state["failures"])
        self.assertEqual(f.commands.count(verify), 1)

    def test_certificate_checks_without_mutating_when_unconfigured_or_disk_is_low(self):
        f = Fixture()
        cert = {"name": "console", "path": "/test/console.pem"}
        f.settings["certificates"] = [cert]
        inspect = (
            watchdog.OPENSSL,
            "x509",
            "-in",
            cert["path"],
            "-noout",
            "-checkend",
            "2592000",
        )
        verify = (
            watchdog.OPENSSL,
            "verify",
            "-purpose",
            "sslserver",
            "-untrusted",
            cert["path"],
            cert["path"],
        )
        renew = ("/renew-console",)
        f.responses[inspect] = (1, "Certificate will expire")
        f.check()
        cert["renew_command"] = list(renew)
        f.responses[inspect] = (1, "")
        f.check()
        f.responses[inspect] = (1, "Certificate will expire")
        f.settings["disk"] = {"minimum_free_bytes": 150, "cleanup": False}
        f.check()
        self.assertEqual(f.commands.count(inspect), 3)
        self.assertNotIn(renew, f.commands)
        self.assertNotIn(verify, f.commands)
        f.spaces["/var"] = Capacity(1, 300, 256)
        f.responses[inspect] = deque([(1, "Certificate will expire"), (0, "")])
        f.check()
        self.assertIn(renew, f.commands)
        self.assertIn(verify, f.commands)
        self.assertEqual(f.state["certificate_reload"], {})

    def test_client_certificate_reload_retries_without_requesting_new_issuance(self):
        f = Fixture()
        f.settings["certificates"] = [
            {
                "name": "proxy",
                "path": "/test/proxy.pem",
                "purpose": "sslclient",
                "ca_file": "/test/ca.pem",
                "renew_command": ["/renew-proxy"],
                "reload_unit": NGINX,
            }
        ]
        inspect = (
            watchdog.OPENSSL,
            "x509",
            "-in",
            "/test/proxy.pem",
            "-noout",
            "-checkend",
            "2592000",
        )
        verify = (
            watchdog.OPENSSL,
            "verify",
            "-purpose",
            "sslclient",
            "-CAfile",
            "/test/ca.pem",
            "-untrusted",
            "/test/proxy.pem",
            "/test/proxy.pem",
        )
        reload = (watchdog.SYSTEMCTL, "reload", NGINX)
        f.responses[inspect] = deque([(1, "Certificate will expire"), (0, "")])
        f.responses[reload] = (1, "")
        f.check()
        self.assertEqual(f.commands.count(verify), 1)
        self.assertEqual(f.state["certificate_reload"], {"tls:proxy": True})
        f.responses[inspect] = (0, "Certificate will not expire")
        f.responses[reload] = (0, "")
        f.check()
        self.assertEqual(f.commands.count(reload), 1)
        f.now += 300
        f.check()
        self.assertEqual(f.commands.count(reload), 2)
        self.assertEqual(f.commands.count(("/renew-proxy",)), 1)
        self.assertEqual(f.state["certificate_reload"], {})


class SystemBoundaryTests(unittest.TestCase):
    def test_command_execution_is_bounded_and_handles_missing_commands(self):
        host = Host()
        self.assertEqual(host.command(["/usr/bin/true"]).returncode, 0)
        self.assertEqual(host.command(["/missing-watchdog-fixture"]).returncode, 124)
        with patch.object(
            subprocess, "run", side_effect=subprocess.TimeoutExpired("test", 1)
        ):
            self.assertEqual(host.command(["/usr/bin/true"]).returncode, 124)
        host.deadline = 0
        self.assertEqual(host.command(["/usr/bin/true"]).returncode, 124)

    def test_disk_and_journal_path_are_queried_without_choosing_other_filesystems(self):
        host = Host()
        self.assertGreater(host.capacity("/").bytes, 0)
        self.assertIsNone(host.capacity("/missing-watchdog-fixture"))
        with patch.object(Path, "read_text", return_value="a" * 32 + "\n"):
            self.assertEqual(host.journal_path(), "/var/log/journal/" + "a" * 32)
        with patch.object(Path, "read_text", return_value="bad identity"):
            self.assertIsNone(host.journal_path())
        with patch.object(Path, "read_text", side_effect=OSError):
            self.assertIsNone(host.journal_path())

    def test_reboot_receipt_survives_until_recovery_and_fails_closed_on_io_error(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "receipt"
            host = Host(path)
            self.assertTrue(host.incident_receipt("set"))
            self.assertFalse(host.incident_receipt("set"))
            self.assertTrue(host.incident_receipt("clear"))
            self.assertFalse(path.exists())
            host = Host(path / "receipt")
            self.assertFalse(host.incident_receipt("set"))

    def test_configuration_requires_an_unlinked_root_owned_regular_file(self):
        with tempfile.TemporaryDirectory() as directory:
            file = Path(directory) / "watchdog.json"
            file.write_text('{"services": []}', encoding="utf-8")
            for uid, mode, allowed in (
                (0, stat.S_IFREG | 0o644, True),
                (1000, stat.S_IFREG | 0o644, False),
                (0, stat.S_IFREG | 0o664, False),
                (0, stat.S_IFIFO | 0o644, False),
            ):
                with (
                    self.subTest(uid=uid, mode=mode),
                    patch.object(
                        os,
                        "fstat",
                        return_value=SimpleNamespace(st_uid=uid, st_mode=mode),
                    ),
                ):
                    if allowed:
                        self.assertEqual(watchdog.checked_json(file), {"services": []})
                    else:
                        with self.assertRaises(ValueError):
                            watchdog.checked_json(file)
            link = file.with_name("linked.json")
            link.symlink_to(file)
            with self.assertRaises(OSError):
                watchdog.checked_json(link)

    def test_validation_rejects_ambiguous_actions_and_accepts_explicit_configuration(
        self,
    ):
        for settings in (
            [],
            {"failure_samples": 0},
            {"services": "invalid"},
            {"services": [{"unit": "-invalid.service"}]},
            {"services": [{"unit": CONTROLLER, "health_command": ["relative"]}]},
            {"disk": {"cleanup": "false"}},
            {"disk": {"minimum_free_bytes": 0}},
            {"disk": {"reboot_guard": ["/test", 1]}},
            {"wifi": {"device": "space invalid"}},
            {"wifi": {"profile": "not a UUID"}},
            {"certificates": [{"name": "test", "path": "relative"}]},
            {
                "certificates": [
                    {"name": "test", "path": "/test.pem", "ca_file": "relative"}
                ]
            },
            {
                "certificates": [
                    {"name": "test", "path": "/test.pem", "renew_command": []}
                ]
            },
        ):
            with self.subTest(settings=settings), self.assertRaises(ValueError):
                watchdog.validate(settings)
        watchdog.validate(
            {
                "controller": CONTROLLER,
                "services": [
                    {
                        "unit": CONTROLLER,
                        "health_command": ["/probe"],
                        "restart_unhealthy": True,
                    },
                    {"unit": NGINX},
                ],
                "disk": {"reboot_guard": ["/probe"]},
                "wifi": {"device": "wlan0", "profile": PROFILE},
                "certificates": [
                    {
                        "name": "test",
                        "path": "/test.pem",
                        "ca_file": "/ca.pem",
                        "renew_command": ["/renew"],
                        "reload_unit": NGINX,
                    },
                    {"name": "monitor", "path": "/monitor.pem"},
                ],
            }
        )

    def test_entrypoint_observes_persisted_state_check_only_and_pause(self):
        with tempfile.TemporaryDirectory() as directory:
            runtime = Path(directory)
            with (
                patch.object(watchdog, "RUN_DIR", runtime),
                patch.object(watchdog, "checked_json", return_value={}),
                patch.object(Watchdog, "check") as check,
                patch.object(sys, "argv", ["watchdog.py", "--check-only"]),
            ):
                state = runtime / "state.json"
                self.assertEqual(watchdog.main(), 0)
                self.assertFalse(state.exists())
                sys.argv.pop()
                self.assertEqual(watchdog.main(), 0)
                self.assertEqual(
                    json.loads(state.read_text()), {"attempts": {}, "failures": {}}
                )
                self.assertEqual(watchdog.main(), 0)
                self.assertEqual(check.call_count, 3)
                (runtime / "paused").touch()
                self.assertEqual(watchdog.main(), 0)
                self.assertEqual(check.call_count, 3)
                (runtime / "paused").unlink()
                state.write_text("{invalid", encoding="utf-8")
                self.assertEqual(watchdog.main(), 1)
        with (
            patch.object(sys, "argv", ["watchdog.py", "--help"]),
            contextlib.redirect_stdout(io.StringIO()),
            self.assertRaises(SystemExit) as status,
        ):
            runpy.run_path(watchdog.__file__, run_name="__main__")
        self.assertEqual(status.exception.code, 0)

    def test_interrupted_renewal_reloads_a_published_certificate_on_a_later_pass(self):
        f = Fixture()
        settings = {
            "certificates": [
                {
                    "name": "console",
                    "path": "/test/console.pem",
                    "renew_command": ["/renew"],
                    "reload_unit": NGINX,
                }
            ]
        }
        inspect = (
            watchdog.OPENSSL,
            "x509",
            "-in",
            "/test/console.pem",
            "-noout",
            "-checkend",
            "2592000",
        )
        f.responses[inspect] = (1, "Certificate will expire")
        real_command = f.command

        def interrupt_after_publish(argv, **options):
            result = real_command(argv, **options)
            if argv == ["/renew"]:
                f.responses[inspect] = (0, "Certificate will not expire")
                raise KeyboardInterrupt
            return result

        with (
            tempfile.TemporaryDirectory() as directory,
            patch.object(watchdog, "RUN_DIR", Path(directory)),
            patch.object(watchdog, "checked_json", return_value=settings),
            patch.object(watchdog, "Host", return_value=f),
            patch.object(watchdog.time, "monotonic", side_effect=[600, 900]),
            patch.object(f, "command", side_effect=interrupt_after_publish),
            patch.object(sys, "argv", ["watchdog.py"]),
        ):
            with self.assertRaises(KeyboardInterrupt):
                watchdog.main()
            self.assertTrue((Path(directory) / "state.json").exists())
            self.assertEqual(watchdog.main(), 0)
        self.assertEqual(f.commands.count(("/renew",)), 1)
        self.assertEqual(
            f.actions(watchdog.SYSTEMCTL, "reload"),
            [(watchdog.SYSTEMCTL, "reload", NGINX)],
        )


if __name__ == "__main__":
    unittest.main()
