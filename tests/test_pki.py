# SPDX-License-Identifier: GPL-2.0-or-later
"""Appliance PKI tests moved from scripts/test-image.py."""

import fcntl
import hashlib
import json
import os
import runpy
import socket
import ssl
import subprocess
import sys
import tempfile
import unittest
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from unittest.mock import patch

import pki as provision


class ImageInputs(unittest.TestCase):
    def test_appliance_keys_are_unique_and_restart_keeps_them(self):
        ca_public = []
        auth_keys = []
        previous_mode = os.umask(0o077)
        try:
            for hostname in ("first.local", "second.local"):
                with tempfile.TemporaryDirectory() as directory:
                    cfg = Path(directory)
                    credentials = cfg / "credentials"
                    with patch.multiple(provision, CONFIG=cfg, CREDENTIALS=credentials):
                        provision.make_certificates(hostname)
                        ca = credentials / "ca.pem"
                        store_key = credentials / provision.STORE_KEY
                        ca_public.append(ca.read_bytes())
                        auth_keys.append(store_key.read_bytes())
                        self.assertEqual(len(auth_keys[-1]), 32)
                        self.assertEqual(store_key.stat().st_mode & 0o077, 0)
                        self.assertEqual(
                            (credentials / "root.key").stat().st_mode & 0o077, 0
                        )
                        active = credentials / "active"
                        subprocess.run(
                            [
                                "openssl",
                                "verify",
                                "-CAfile",
                                ca,
                                "-untrusted",
                                active / "issuer.pem",
                                "-verify_hostname",
                                hostname,
                                active / "frontend.pem",
                            ],
                            check=True,
                            capture_output=True,
                        )
                        subprocess.run(
                            [
                                "openssl",
                                "verify",
                                "-CAfile",
                                ca,
                                "-untrusted",
                                active / "issuer.pem",
                                "-purpose",
                                "sslclient",
                                active / "proxy-leaf.pem",
                                active / "operator-leaf.pem",
                            ],
                            check=True,
                            capture_output=True,
                        )
                        provision.make_certificates(hostname)
                        self.assertEqual(store_key.read_bytes(), auth_keys[-1])
                        self.assertEqual(ca.read_bytes(), ca_public[-1])
        finally:
            os.umask(previous_mode)
        self.assertNotEqual(ca_public[0], ca_public[1])
        self.assertNotEqual(auth_keys[0], auth_keys[1])

    def test_first_boot_and_renewal_share_one_trusted_root(self):
        from time import time

        with tempfile.TemporaryDirectory() as directory:
            cfg = Path(directory)
            credentials = cfg / "credentials"
            with patch.multiple(provision, CONFIG=cfg, CREDENTIALS=credentials):
                provision.make_certificates("radio.local")
                active = credentials / "active"
                self.assertTrue(
                    active.is_symlink(),
                    "renewal needs a replaceable certificate generation",
                )
                ca = credentials / "ca.pem"
                root = ca.read_bytes()
                store_key = (credentials / provision.STORE_KEY).read_bytes()
                first = active.resolve()
                first_cert = (first / "frontend.pem").read_bytes()

                self.assertFalse(provision.certificates_due())
                self.assertFalse(provision.certificates_due(now=time() + 89 * 86400))
                self.assertTrue(provision.certificates_due(now=time() + 90 * 86400))
                provision.switch_generation(provision.stage_certificates("radio.local"))
                self.assertNotEqual(active.resolve(), first)
                self.assertNotEqual((active / "frontend.pem").read_bytes(), first_cert)
                self.assertNotEqual(
                    (active / "issuer.pem").read_bytes(),
                    (first / "issuer.pem").read_bytes(),
                )
                self.assertEqual(ca.read_bytes(), root)
                self.assertEqual(
                    (credentials / provision.STORE_KEY).read_bytes(), store_key
                )
                for name, identity in (
                    ("frontend", "radio.local"),
                    ("server-leaf", "localhost"),
                ):
                    subprocess.run(
                        [
                            "openssl",
                            "verify",
                            "-CAfile",
                            ca,
                            "-untrusted",
                            active / "issuer.pem",
                            "-verify_hostname",
                            identity,
                            active / (name + ".pem"),
                        ],
                        check=True,
                        capture_output=True,
                    )
                for name in ("operator-leaf", "proxy-leaf"):
                    subprocess.run(
                        [
                            "openssl",
                            "verify",
                            "-CAfile",
                            ca,
                            "-untrusted",
                            active / "issuer.pem",
                            "-purpose",
                            "sslclient",
                            active / (name + ".pem"),
                        ],
                        check=True,
                        capture_output=True,
                    )


class Appliance(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        root = Path(temporary.name)
        self.cfg = root / "config"
        self.cfg.mkdir()
        self.credentials = self.cfg / "image-credentials"
        self.active = self.credentials / "active"
        self.jobs = root / "jobs"
        self.jobs.mkdir()
        self.enabled = root / "enabled"
        self.journal = self.credentials / "rotation.json"
        self.identity = self.cfg / "image-identity.json"
        self.identity.write_text(json.dumps({"id": "site", "host": "radio.local"}))
        self.enterContext(
            patch.multiple(
                provision,
                CONFIG=self.cfg,
                CREDENTIALS=self.credentials,
                NGINX=root / "nginx",
                DROPINS=root / "systemd",
                JOBS=self.jobs,
                ENABLED=self.enabled,
            )
        )
        self.addCleanup(os.umask, os.umask(0o077))

    def test_installed_credentials_and_existing_image_keep_the_root(self):
        provision.main(["bootstrap"])
        ca = (self.credentials / "ca.pem").read_bytes()
        key = (self.credentials / provision.STORE_KEY).read_bytes()
        old = self.active.resolve()
        provision.main(["bootstrap"])
        self.assertEqual(self.active.resolve(), old)
        (old / "appliance-leaf.der").unlink()
        provision.main(["bootstrap"])
        self.assertNotEqual(self.active.resolve(), old)
        self.assertEqual((self.cfg / "appliance-ca.pem").read_bytes(), ca)
        trust = self.cfg / "appliance-ca.pem"
        trust.write_bytes(b"other authority")
        with self.assertRaisesRegex(ValueError, "reenrollment"):
            provision.main(["bootstrap"])
        self.assertEqual(trust.read_bytes(), b"other authority")
        trust.write_bytes(ca)
        self.assertEqual((self.credentials / provision.STORE_KEY).read_bytes(), key)
        for name in (
            "appliance-client.pem",
            "appliance-client.key",
            "appliance-ca.pem",
            "frontend.pem",
            "management-client.key",
            "management-client.pem",
            "management-ca.pem",
            "frontend.key",
        ):
            self.assertTrue((provision.NGINX / name).is_file(), name)
        for name in ("client.key", "client.pem", "server-ca.pem"):
            self.assertTrue((self.cfg / "cli" / name).is_file(), name)
        for unit, count in (
            (provision.MANAGEMENT, 4),
            ("rpt-advanced-management-job@.service", 6),
            ("rpt-advanced-management-finish.service", 6),
        ):
            path = provision.DROPINS / (unit + ".d") / "10-image-tls.conf"
            entries = path.read_text().splitlines()[1:]
            self.assertEqual(len(entries), count)
            for line in entries:
                key, source = line.split(":")
                self.assertTrue(key.startswith("LoadCredential=rpt-advanced."))
                self.assertTrue(Path(source).is_file())
        self.assertEqual(
            (self.active / "appliance-leaf.der").read_bytes(),
            ssl.PEM_cert_to_DER_cert((self.active / "appliance-leaf.pem").read_text()),
        )
        self.assertEqual((self.active / "appliance-key.der").stat().st_mode & 0o077, 0)
        self.assertFalse((self.active / "issuer.key").exists())
        self.assertEqual(
            (self.active / "client-ca.der").read_bytes(),
            ssl.PEM_cert_to_DER_cert(ca.decode()),
        )
        subprocess.run(
            [
                "openssl",
                "verify",
                "-CAfile",
                self.credentials / "ca.pem",
                "-verify_hostname",
                "management.rpt-advanced.invalid",
                self.active / "appliance-leaf.pem",
            ],
            check=True,
            capture_output=True,
        )
        for role in ("probe-leaf", "appliance-proxy-leaf"):
            subprocess.run(
                [
                    "openssl",
                    "verify",
                    "-CAfile",
                    self.credentials / "ca.pem",
                    "-untrusted",
                    self.active / "issuer.pem",
                    "-purpose",
                    "sslclient",
                    self.active / (role + ".pem"),
                ],
                check=True,
                capture_output=True,
            )
        (self.credentials / "root.key").unlink()
        with self.assertRaisesRegex(ValueError, "reenrollment"):
            provision.main(["bootstrap"])
        self.assertEqual((self.credentials / "ca.pem").read_bytes(), ca)

    def test_recovery_and_enrollment_guard(self):
        (self.cfg / "recovered-store").mkdir()
        provision.main(["bootstrap"])
        self.assertFalse((self.credentials / provision.STORE_KEY).exists())
        self.identity.write_text(json.dumps({"host": "invalid/host"}))
        with self.assertRaises(ValueError):
            provision.main(["bootstrap"])

    def test_unrelated_signing_key_does_not_replace_or_extend_an_existing_root(self):
        self.identity.write_text(json.dumps({"host": "a" * 63 + ".local"}))
        provision.main(["bootstrap"])
        root = self.credentials / "root.key"
        root.write_bytes((self.active / "frontend.key").read_bytes())
        with self.assertRaisesRegex(ValueError, "reenrollment"):
            provision.main(["bootstrap"])

    def test_live_handshakes_reject_a_stale_generation_or_no_http_response(self):
        provision.main(["bootstrap"])
        for client, expected, response in (
            (None, "frontend", b"HTTP/1.1 302 Found\r\n"),
            ("probe-leaf", "frontend", b"HTTP/1.1 200 OK\r\n"),
            ("appliance-proxy-leaf", "frontend", b"HTTP/1.1 403 Forbidden\r\n"),
            ("operator-leaf", "server-leaf", None),
            (None, "frontend", b""),
        ):
            with (
                self.subTest(client=client, expected=expected),
                socket.socket() as listener,
            ):
                context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
                context.load_cert_chain(
                    self.active / "frontend-chain.pem", self.active / "frontend.key"
                )
                if client:
                    context.verify_mode = ssl.CERT_REQUIRED
                    context.load_verify_locations(cafile=self.credentials / "ca.pem")
                listener.bind(("127.0.0.1", 0))
                listener.settimeout(3)
                listener.listen()

                def serve(context, client, response):
                    conn, _ = listener.accept()
                    with conn, context.wrap_socket(conn, server_side=True) as tls:
                        tls.settimeout(3)
                        if client:
                            self.assertEqual(
                                tls.getpeercert(binary_form=True),
                                (self.active / (client + ".der")).read_bytes(),
                            )
                        if response is not None:
                            self.assertTrue(tls.recv(2048).startswith(b"GET / "))
                            tls.sendall(response)

                with ThreadPoolExecutor(max_workers=1) as pool:
                    serving = pool.submit(serve, context, client, response)
                    args = (listener.getsockname()[1], "radio.local", expected, client)
                    if response:
                        provision.handshake(*args)
                    else:
                        with self.assertRaises(ssl.SSLError):
                            provision.handshake(*args)
                    serving.result(timeout=5)

    def test_a_confirmed_retirement_is_idempotent_but_never_erases_the_active_keys(
        self,
    ):
        self.provisioned()
        previous = "generation-" + "c" * 32
        self.journal.write_text(
            json.dumps(
                {
                    "previous": self.original.name,
                    "candidate": previous,
                    "confirmed": True,
                }
            )
        )
        with self.assertRaisesRegex(ValueError, "disagrees"):
            provision.main(["renew"])
        self.assertTrue(self.original.exists())
        self.journal.write_text(
            json.dumps(
                {
                    "previous": previous,
                    "candidate": self.original.name,
                    "confirmed": True,
                }
            )
        )
        provision.main(["renew"])
        self.assertFalse(self.journal.exists())
        self.assertTrue(self.original.exists())
        self.assertFalse(self.commands)

    def test_no_silent_root_replacement_or_unrequested_activation(self):
        marker = self.cfg / "image-provisioned"
        provision.main(["renew"])
        marker.touch()
        provision.main(["renew", "--force"])
        self.assertFalse(self.credentials.exists())
        with self.assertRaisesRegex(ValueError, "reenrollment"):
            provision.main(["bootstrap"])
        with (
            patch.object(sys, "argv", ["pki.py", "invalid"]),
            self.assertRaises(SystemExit),
        ):
            runpy.run_path(str(Path(provision.__file__)), run_name="__main__")

    def provisioned(self):
        provision.main(["bootstrap"])
        (self.cfg / "image-provisioned").touch()
        self.enabled.touch()
        self.original = self.active.resolve()
        self.commands = []
        self.states = {
            u: "active"
            for u in (provision.CONTROLLER, provision.MANAGEMENT, provision.PROXY)
        }
        self.enabled_states = {}
        self.reload_error = None
        real_run = provision.run

        def command(*args, **kwargs):
            if args[0] == "openssl":
                return real_run(*args, **kwargs)
            self.commands.append(args)
            if args[:2] == ("systemctl", "show"):
                unit = args[-1]
                return subprocess.CompletedProcess(
                    args,
                    0,
                    f"ActiveState={self.states[unit]}\nUnitFileState={self.enabled_states.get(unit, 'enabled')}\n",
                )
            if args[:2] == ("systemctl", "reload") and self.reload_error:
                error, self.reload_error = self.reload_error, None
                raise error
            self.assertIn(args[0], ["nginx", "systemctl"])
            return subprocess.CompletedProcess(args, 0)

        self.enterContext(patch.object(provision, "run", side_effect=command))
        self.probes = self.enterContext(patch.object(provision, "handshake"))
        self.enterContext(patch.object(provision.time, "sleep"))

    def test_scheduled_rotation_is_exclusive_and_confirms_every_running_listener(self):
        self.provisioned()
        provision.main(["renew"])
        self.assertFalse(self.commands)
        with (self.jobs / "worker.lock").open("ab") as lock:
            fcntl.flock(lock, fcntl.LOCK_EX)
            with self.assertRaises(BlockingIOError):
                provision.main(["renew", "--force"])
        pending = self.jobs / "restore.json"
        pending.touch()
        with self.assertRaisesRegex(ValueError, "restore"):
            provision.main(["renew", "--force"])
        pending.unlink()
        self.assertEqual(self.active.resolve(), self.original)
        self.probes.side_effect = [OSError(), None, None, None, None, None]
        provision.main(["renew", "--force"])
        self.assertFalse(self.original.exists())
        self.assertTrue(self.active.resolve().is_dir())
        self.assertFalse(self.journal.exists())
        self.assertEqual(self.commands.count(("nginx", "-t")), 2)
        self.assertIn(("systemctl", "try-restart", provision.MANAGEMENT), self.commands)
        self.assertIn(("systemctl", "try-restart", provision.CONTROLLER), self.commands)
        self.assertIn(("systemctl", "reload", provision.PROXY), self.commands)
        self.assertEqual(
            {a.args[0] for a in self.probes.call_args_list}, {443, 8443, 8445}
        )

    def assert_station_pins(self):
        pins = self.cfg / "api-client-pins.json"
        self.assertEqual(pins.stat().st_mode & 0o777, 0o644)
        self.assertEqual(
            json.loads(pins.read_text()),
            {
                leaf: list(
                    hashlib.sha256((self.active / f"{leaf}.der").read_bytes()).digest()
                )
                for leaf in ("probe-leaf", "proxy-leaf", "operator-leaf")
            },
        )

    def test_api_rotation_updates_exact_client_pins_and_leaves_the_station_running(
        self,
    ):
        (self.cfg / "external-api").touch()
        self.provisioned()
        self.assert_station_pins()
        api = "rpt-advanced-api.service"
        self.states[api] = "active"
        self.states.pop(provision.CONTROLLER)
        provision.main(["renew", "--force"])
        self.assertNotEqual(self.active.resolve(), self.original)
        self.assert_station_pins()
        self.assertIn(("systemctl", "try-restart", api), self.commands)
        self.assertEqual([c.args[0] for c in self.probes.call_args_list].count(8443), 3)

        self.commands.clear()
        self.states[api] = "inactive"
        provision.main(["renew", "--force"])
        self.assert_station_pins()
        self.assertNotIn(("systemctl", "try-restart", api), self.commands)

    def test_api_rollback_restores_the_station_pins_without_restarting_the_station(
        self,
    ):
        (self.cfg / "external-api").touch()
        self.provisioned()
        self.states.pop(provision.CONTROLLER)
        self.states["rpt-advanced-api.service"] = "active"
        self.reload_error = OSError("proxy refused the candidate")
        with self.assertRaises(OSError):
            provision.main(["renew", "--force"])
        self.assertEqual(self.active.resolve(), self.original)
        self.assert_station_pins()
        self.assertFalse(self.journal.exists())

    def test_interrupted_api_renewal_requires_the_original_listener_owner(self):
        marker = self.cfg / "external-api"
        marker.touch()
        self.provisioned()
        self.states["rpt-advanced-api.service"] = "active"
        self.reload_error = KeyboardInterrupt()
        with self.assertRaises(KeyboardInterrupt):
            provision.main(["renew", "--force"])
        marker.unlink()
        self.commands.clear()
        with self.assertRaisesRegex(ValueError, "listener owner"):
            provision.main(["renew"])
        self.assertEqual(self.commands, [])
        marker.touch()
        provision.main(["renew"])
        self.assert_station_pins()
        self.assertFalse(self.journal.exists())

    def test_inactive_or_masked_services_are_left_alone(self):
        self.provisioned()
        self.assertFalse((self.cfg / "api-client-pins.json").exists())
        self.states[provision.CONTROLLER] = "inactive"
        self.enabled_states[provision.MANAGEMENT] = "masked"
        provision.main(["renew", "--force"])
        self.assertNotIn(
            ("systemctl", "try-restart", provision.CONTROLLER), self.commands
        )
        self.assertNotIn(
            ("systemctl", "try-restart", provision.MANAGEMENT), self.commands
        )
        self.assertIn(("systemctl", "reload", provision.PROXY), self.commands)

    def test_reload_failure_restores_previous_then_retains_only_verified_keys(self):
        self.provisioned()
        self.reload_error = subprocess.CalledProcessError(1, "reload")
        with self.assertRaises(subprocess.CalledProcessError):
            provision.main(["renew", "--force"])
        self.assertEqual(self.active.resolve(), self.original)
        self.assertEqual(list(self.credentials.glob("generation-*")), [self.original])
        self.assertFalse(self.journal.exists())
        self.assertEqual(
            self.commands.count(("systemctl", "reload", provision.PROXY)), 2
        )

    def test_interrupted_rotation_resumes_the_same_candidate(self):
        self.provisioned()
        self.reload_error = KeyboardInterrupt()
        with self.assertRaises(KeyboardInterrupt):
            provision.main(["renew", "--force"])
        candidate = self.active.resolve()
        self.assertNotEqual(self.original, candidate)
        self.assertTrue(self.journal.exists())
        self.assertTrue(self.original.exists())
        provision.main(["renew"])
        self.assertFalse(self.original.exists())
        self.assertEqual(self.active.resolve(), candidate)
        self.assertFalse(self.journal.exists())

    def test_a_listener_failed_by_the_candidate_is_recovered_under_the_prior_keys(self):
        self.provisioned()
        self.reload_error = KeyboardInterrupt()
        with self.assertRaises(KeyboardInterrupt):
            provision.main(["renew", "--force"])
        self.states[provision.MANAGEMENT] = "failed"
        self.states[provision.CONTROLLER] = "inactive"
        with self.assertRaises(OSError):
            provision.main(["renew"])
        self.assertEqual(self.active.resolve(), self.original)
        self.assertIn(("systemctl", "restart", provision.MANAGEMENT), self.commands)
        self.assertNotIn(("systemctl", "restart", provision.CONTROLLER), self.commands)
        self.assertFalse(self.journal.exists())

    def test_interrupted_rollback_never_reinstalls_rejected_credentials(self):
        self.provisioned()
        self.probes.side_effect = ssl.SSLError("wrong listener")
        with self.assertRaises(OSError):
            provision.main(["renew", "--force"])
        self.assertEqual(self.active.resolve(), self.original)
        self.assertTrue(self.journal.exists())
        self.probes.side_effect = None
        provision.main(["renew"])
        self.assertFalse(self.journal.exists())
        self.assertEqual(list(self.credentials.glob("generation-*")), [self.original])

    def test_untrusted_journal_cannot_select_an_unrelated_generation(self):
        self.provisioned()
        for old, new in (
            ("../../site-data", self.original.name),
            (self.original.name, self.original.name),
            ("generation-" + "a" * 32, "generation-" + "b" * 32),
        ):
            with self.subTest(old=old):
                self.journal.write_text(json.dumps({"previous": old, "candidate": new}))
                with self.assertRaises(ValueError):
                    provision.main(["renew"])
                self.assertEqual(self.active.resolve(), self.original)
                self.assertTrue(self.original.exists())
