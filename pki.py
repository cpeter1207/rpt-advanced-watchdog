#!/usr/bin/python3
# SPDX-License-Identifier: GPL-2.0-or-later
"""Bootstrap and rotate the SD appliance's private TLS generation."""

import fcntl
import hashlib
import json
import os
import re
import secrets
import shutil
import socket
import ssl
import subprocess
import sys
import time
from pathlib import Path
from tempfile import TemporaryDirectory
from uuid import uuid4

CONFIG = Path("/etc/rpt_advanced")
NGINX = Path("/etc/rpt-advanced/nginx")
CREDENTIALS = CONFIG / "image-credentials"
DROPINS = Path("/etc/systemd/system")
JOBS = Path("/var/lib/rpt-advanced-management-jobs")
ENABLED = Path("/etc/rpt-advanced-management/enabled")
STORE_KEY = "rpt-advanced.aead.image-key-1"
APPLIANCE = "management.rpt-advanced.invalid"
CONTROLLER = "rpt-advanced.service"
API = "rpt-advanced-api.service"
MANAGEMENT = "rpt-advanced-management.service"
PROXY = "nginx.service"
LEAVES = (
    "frontend",
    "server-leaf",
    "proxy-leaf",
    "operator-leaf",
    "appliance-leaf",
    "appliance-proxy-leaf",
    "probe-leaf",
)


def run(*args, **kwargs):
    return subprocess.run(
        args, check=True, stderr=subprocess.PIPE, timeout=90, **kwargs
    )


def sync(path):
    descriptor = os.open(path, os.O_RDONLY)
    try:
        os.fsync(descriptor)
    finally:
        os.close(descriptor)


def write(path, data, mode=0o600):
    """Publish a complete configuration file with its intended permissions."""
    with TemporaryDirectory(dir=path.parent) as temp:
        stage = Path(temp) / "new"
        stage.write_bytes(data.encode("utf-8") if isinstance(data, str) else data)
        stage.chmod(mode)
        sync(stage)
        stage.replace(path)
        sync(path.parent)


def put_json(path, value, **kwargs):
    write(path, json.dumps(value, indent=2) + "\n", **kwargs)


def directory(path, mode):
    path.mkdir(parents=True, exist_ok=True)
    path.chmod(mode)


def openssl(stage, *args):
    run("openssl", *args, cwd=stage, stdout=subprocess.DEVNULL)


def switch_generation(stage):
    with TemporaryDirectory(dir=CREDENTIALS) as temp:
        link = Path(temp) / "active"
        link.symlink_to(stage.name)
        link.replace(CREDENTIALS / "active")
        sync(CREDENTIALS)


def certificates_due(now=None):
    now = time.time() if now is None else now
    for name in ("issuer", *LEAVES):
        path = CREDENTIALS / "active" / (name + ".pem")
        issued = subprocess.check_output(
            ["openssl", "x509", "-in", path, "-noout", "-startdate"], text=True
        ).strip()
        if now >= ssl.cert_time_to_seconds(issued.partition("=")[2]) + 90 * 86400:
            return True
    return False


def make_certificates(host):
    """Issue once while image provisioning still gates every consumer."""
    reenroll = "The appliance signing key requires explicit reenrollment."
    if not CREDENTIALS.exists():
        if (CONFIG / "image-provisioned").exists() or (
            CONFIG / "appliance-ca.pem"
        ).exists():
            raise ValueError(reenroll)
        with TemporaryDirectory(dir=CONFIG) as temp:
            root = Path(temp) / "credentials"
            root.mkdir(mode=0o700)
            openssl(
                root,
                "req",
                "-x509",
                "-newkey",
                "ec",
                "-pkeyopt",
                "ec_paramgen_curve:P-256",
                "-noenc",
                "-keyout",
                "root.key",
                "-out",
                "ca.pem",
                "-days",
                "3650",
                "-subj",
                "/CN=" + ("RPT Advanced Root " + host)[:64],
                "-addext",
                "basicConstraints=critical,CA:TRUE,pathlen:1",
                "-addext",
                "keyUsage=critical,keyCertSign,cRLSign",
                "-addext",
                "subjectKeyIdentifier=hash",
            )
            (root / "root.key").chmod(0o600)
            if not (CONFIG / "recovered-store").exists():
                write(root / STORE_KEY, secrets.token_bytes(32))
            flush_generation(root)
            root.rename(CREDENTIALS)
            sync(CONFIG)
    check_signer(reenroll)
    active = CREDENTIALS / "active"
    if active.is_symlink() and (active / "appliance-leaf.der").is_file():
        return
    switch_generation(stage_certificates(host))


def check_signer(message):
    key = CREDENTIALS / "root.key"
    if (
        not key.is_file()
        or key.stat().st_mode & 0o077
        or key.is_symlink()
        or key.stat().st_uid != os.geteuid()
    ):
        raise ValueError(message)
    certificate = CREDENTIALS / "ca.pem"
    installed = CONFIG / "appliance-ca.pem"
    if installed.exists() and installed.read_bytes() != certificate.read_bytes():
        raise ValueError(message)
    if (
        run(
            "openssl",
            "x509",
            "-in",
            certificate,
            "-noout",
            "-pubkey",
            stdout=subprocess.PIPE,
        ).stdout
        != run("openssl", "pkey", "-in", key, "-pubout", stdout=subprocess.PIPE).stdout
    ):
        raise ValueError(message)


def flush_generation(stage):
    for path in stage.iterdir():
        sync(path)
    sync(stage)


def stage_certificates(host):
    """Build a private immutable generation and verify every leaf before use."""

    def issue(stage, name, subject, parent, key, extensions):
        (stage / "extensions").write_text(extensions, encoding="ascii")
        openssl(
            stage,
            "req",
            "-new",
            "-newkey",
            "ec",
            "-pkeyopt",
            "ec_paramgen_curve:P-256",
            "-noenc",
            "-keyout",
            name + ".key",
            "-out",
            name + ".csr",
            "-subj",
            "/CN=" + subject[:64],
        )
        openssl(
            stage,
            "x509",
            "-req",
            "-in",
            name + ".csr",
            "-CA",
            parent,
            "-CAkey",
            key,
            "-set_serial",
            str(secrets.randbits(128) | 1),
            "-days",
            "120",
            "-extfile",
            "extensions",
            "-out",
            name + ".pem",
        )
        openssl(
            stage,
            "x509",
            "-in",
            name + ".pem",
            "-outform",
            "DER",
            "-out",
            name + ".der",
        )
        (stage / (name + ".csr")).unlink()

    with TemporaryDirectory(dir=CREDENTIALS) as temp:
        stage = Path(temp) / "generation"
        stage.mkdir(mode=0o700)
        issue(
            stage,
            "issuer",
            "RPT Advanced Issuer " + host,
            CREDENTIALS / "ca.pem",
            CREDENTIALS / "root.key",
            "basicConstraints=critical,CA:TRUE,pathlen:0\nkeyUsage=critical,keyCertSign,cRLSign\n"
            "subjectKeyIdentifier=hash\nauthorityKeyIdentifier=keyid\n",
        )
        for name, subject, usage, san in (
            ("frontend", host, "serverAuth", f"DNS:{host}"),
            ("server-leaf", "localhost", "serverAuth", "DNS:localhost,IP:127.0.0.1"),
            ("proxy-leaf", "rpt-advanced-nginx", "clientAuth", ""),
            ("operator-leaf", "rpt-advanced-cli", "clientAuth", ""),
            ("probe-leaf", "appliance-management-probe", "clientAuth", ""),
            ("appliance-leaf", APPLIANCE, "serverAuth", f"DNS:{APPLIANCE}"),
            ("appliance-proxy-leaf", "rpt-advanced-appliance-nginx", "clientAuth", ""),
        ):
            extensions = (
                "basicConstraints=critical,CA:FALSE\nkeyUsage=critical,digitalSignature\n"
                f"extendedKeyUsage={usage}\nauthorityKeyIdentifier=keyid\n"
            )
            if san:
                extensions += f"subjectAltName={san}\n"
            # The appliance listener serves a single DER certificate.
            parent = (
                (CREDENTIALS / "ca.pem", CREDENTIALS / "root.key")
                if name == "appliance-leaf"
                else ("issuer.pem", "issuer.key")
            )
            issue(stage, name, subject, *parent, extensions)
            if name not in ("server-leaf", "appliance-leaf"):
                leaf = stage / (name + ".pem")
                (stage / (name + "-chain.pem")).write_bytes(
                    leaf.read_bytes() + (stage / "issuer.pem").read_bytes()
                )
            purpose = "sslserver" if usage == "serverAuth" else "sslclient"
            verify = ["-verify_hostname", subject] if san else []
            openssl(
                stage,
                "verify",
                "-CAfile",
                CREDENTIALS / "ca.pem",
                "-untrusted",
                "issuer.pem",
                "-purpose",
                purpose,
                *verify,
                name + ".pem",
            )
            ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER).load_cert_chain(
                stage / (name + ".pem"), stage / (name + ".key")
            )
        openssl(
            stage,
            "x509",
            "-in",
            CREDENTIALS / "ca.pem",
            "-outform",
            "DER",
            "-out",
            "client-ca.der",
        )
        for role in ("server", "appliance"):
            openssl(
                stage,
                "pkcs8",
                "-topk8",
                "-nocrypt",
                "-in",
                role + "-leaf.key",
                "-outform",
                "DER",
                "-out",
                role + "-key.der",
            )
        for name in (
            "extensions",
            "issuer.key",
            "server-leaf.key",
            "appliance-leaf.key",
        ):
            (stage / name).unlink()
        flush_generation(stage)
        published = CREDENTIALS / ("generation-" + uuid4().hex)
        stage.rename(published)
        sync(CREDENTIALS)
        return published


def link_credential(destination, source):
    with TemporaryDirectory(dir=destination.parent) as temp:
        link = Path(temp) / "credential"
        link.symlink_to(source)
        link.replace(destination)

        sync(destination.parent)


def profile(unit, entries):
    """Only the specified service receives these credentials at launch."""
    target = DROPINS / (unit + ".d")
    directory(target, 0o755)
    text = "[Service]\n" + "".join(
        f"LoadCredential=rpt-advanced.{name}:{source}\n" for name, source in entries
    )
    write(target / "10-image-tls.conf", text, 0o644)


def install_profiles():
    """The image owns the controller profile, store enrollment and backup key."""
    cli = CONFIG / "cli"
    directory(cli, 0o700)
    directory(NGINX, 0o755)
    for source, dest in (
        ("ca.pem", "server-ca.pem"),
        ("active/operator-leaf-chain.pem", "client.pem"),
        ("active/operator-leaf.key", "client.key"),
    ):
        link_credential(cli / dest, CREDENTIALS / source)
    for source, dest in (
        ("active/frontend-chain.pem", "frontend.pem"),
        ("active/frontend.key", "frontend.key"),
        ("active/proxy-leaf-chain.pem", "management-client.pem"),
        ("active/proxy-leaf.key", "management-client.key"),
        ("ca.pem", "management-ca.pem"),
        ("active/appliance-proxy-leaf-chain.pem", "appliance-client.pem"),
        ("active/appliance-proxy-leaf.key", "appliance-client.key"),
        ("ca.pem", "appliance-ca.pem"),
    ):
        link_credential(NGINX / dest, CREDENTIALS / source)
    write(CONFIG / "appliance-ca.pem", (CREDENTIALS / "ca.pem").read_bytes(), 0o644)
    active = CREDENTIALS / "active"
    profile(
        MANAGEMENT,
        [
            ("management.server-cert", active / "appliance-leaf.der"),
            ("management.server-key", active / "appliance-key.der"),
            ("management.client-ca", active / "client-ca.der"),
            ("management.proxy-cert", active / "appliance-proxy-leaf.der"),
        ],
    )
    for unit in (
        "rpt-advanced-management-job@.service",
        "rpt-advanced-management-finish.service",
    ):
        profile(
            unit,
            [
                ("probe.server-ca", CREDENTIALS / "ca.pem"),
                ("probe.client-cert", active / "probe-leaf-chain.pem"),
                ("probe.client-key", active / "probe-leaf.key"),
                ("cli.server-ca", cli / "server-ca.pem"),
                ("cli.client-cert", cli / "client.pem"),
                ("cli.client-key", cli / "client.key"),
            ],
        )


def hostname():
    host = json.loads((CONFIG / "image-identity.json").read_text(encoding="utf-8"))[
        "host"
    ]
    if not re.fullmatch(r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.local", host):
        raise ValueError("Invalid appliance hostname.")
    return host


def handshake(port, host, leaf, client):
    """Verify the new leaf on the actual listener, including TLS 1.3 client auth."""
    active = CREDENTIALS / "active"
    context = ssl.create_default_context(cafile=CREDENTIALS / "ca.pem")
    if client:
        context.load_cert_chain(
            active / (client + "-chain.pem"), active / (client + ".key")
        )
    with (
        socket.create_connection(("127.0.0.1", port), timeout=2) as conn,
        context.wrap_socket(conn, server_hostname=host) as tls,
    ):
        if tls.getpeercert(binary_form=True) != (active / (leaf + ".der")).read_bytes():
            raise ssl.SSLError("Old certificate still served")
        # A TLS 1.3 client can finish its handshake before the peer rejects
        # its credentials. Require a response, without supplying a user.
        resource, authority = {
            8443: ("/api/v1/health/", "localhost:8443"),
            8445: ("/api/v1/management/", "localhost:8445"),
        }.get(port, ("/", host))
        tls.sendall(
            f"GET {resource} HTTP/1.1\r\nHost: {authority}\r\nAccept: application/hal+json\r\nConnection: close\r\n\r\n".encode(
                "ascii"
            )
        )
        with tls.makefile("rb") as stream:
            if not stream.readline(256).startswith(b"HTTP/"):
                raise ssl.SSLError("No authenticated HTTP response")


def confirm(*endpoint):
    # nginx drains existing worker generations asynchronously.
    for _ in range(10):
        try:
            handshake(*endpoint)
            return
        except OSError:
            time.sleep(0.25)
    handshake(*endpoint)


def api_owner():
    return API if (CONFIG / "external-api").is_file() else CONTROLLER


def publish_pins():
    """Publish only public leaf hashes. The trust anchor stays with the station."""
    if api_owner() == API:
        active = CREDENTIALS / "active"
        put_json(
            CONFIG / "api-client-pins.json",
            {
                name: list(
                    hashlib.sha256((active / f"{name}.der").read_bytes()).digest()
                )
                for name in ("operator-leaf", "proxy-leaf", "probe-leaf")
            },
            mode=0o644,
        )


def activation(host, record):
    """Keep stopped, masked and disabled units in the operator's chosen state."""
    run("nginx", "-t")
    for unit, endpoints in (
        (
            record.get("api_owner", CONTROLLER),
            [
                (8443, "localhost", "server-leaf", client)
                for client in ("probe-leaf", "operator-leaf", "proxy-leaf")
            ],
        ),
        (MANAGEMENT, [(8445, APPLIANCE, "appliance-leaf", "appliance-proxy-leaf")]),
        (PROXY, [(443, host, "frontend", None)]),
    ):
        response = run(
            "systemctl",
            "show",
            "--property=ActiveState,UnitFileState",
            unit,
            stdout=subprocess.PIPE,
            text=True,
        )
        state = dict(line.split("=", 1) for line in response.stdout.splitlines())
        if state["UnitFileState"] not in (
            "enabled",
            "enabled-runtime",
            "static",
        ):
            continue
        touched = record.setdefault("listeners", [])
        if state["ActiveState"] == "active":
            action = "reload" if unit == PROXY else "try-restart"
            if unit not in touched:
                touched.append(unit)
                put_json(CREDENTIALS / "rotation.json", record)
        elif state["ActiveState"] == "failed" and unit in touched:
            # Only a listener we attempted to update can require recovery.
            if not record.get("rollback"):
                raise OSError("Listener failed after certificate activation.")
            action = "restart"
        else:
            continue
        run("systemctl", action, unit)
        for endpoint in endpoints:
            confirm(*endpoint)


def resume(host, record):
    """Record the selected direction before touching any running service."""
    journal = CREDENTIALS / "rotation.json"
    names = record["previous"], record["candidate"]
    active = (CREDENTIALS / "active").readlink()
    if (
        not all(re.fullmatch("generation-[0-9a-f]{32}", name) for name in names)
        or names[0] == names[1]
        or str(active) not in names
    ):
        raise ValueError("Invalid rotation journal.")
    previous, candidate = (CREDENTIALS / name for name in names)
    if record.get("api_owner", CONTROLLER) != api_owner():
        raise ValueError("Restore the original listener owner before resuming renewal.")
    rollback = record.get("rollback", False)
    selected, obsolete = (previous, candidate) if rollback else (candidate, previous)
    if not record.get("confirmed"):
        switch_generation(selected)
        try:
            publish_pins()
            activation(host, record)
        except (OSError, subprocess.SubprocessError):
            if not rollback:
                record["rollback"] = True
                put_json(journal, record)
                resume(host, record)
            raise
        record["confirmed"] = True
        put_json(journal, record)
    if (CREDENTIALS / "active").readlink().name != selected.name:
        raise ValueError("Rotation journal disagrees with active generation.")
    if obsolete.exists():
        shutil.rmtree(obsolete)
    journal.unlink()
    sync(CREDENTIALS)


def renew_certificates(force=False):
    """Share the appliance operation lock with upgrades, backup and restore."""
    host = hostname()
    check_signer("The appliance signing key requires explicit reenrollment.")
    journal = CREDENTIALS / "rotation.json"
    JOBS.mkdir(mode=0o700, exist_ok=True)
    with (JOBS / "worker.lock").open("ab") as lock:
        fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        if (JOBS / "restore.json").exists():
            raise ValueError("Pending restore prevents certificate activation.")
        if journal.exists():
            resume(host, json.loads(journal.read_text(encoding="utf-8")))
        elif force or certificates_due():
            active = (CREDENTIALS / "active").readlink()
            run("nginx", "-t")
            candidate = stage_certificates(host)
            record = {
                "previous": str(active),
                "candidate": candidate.name,
                "api_owner": api_owner(),
            }
            put_json(journal, record)
            resume(host, record)


def main(argv):
    os.umask(0o077)
    if argv == ["bootstrap"]:
        make_certificates(hostname())
        publish_pins()
        install_profiles()
    elif argv in (["renew"], ["renew", "--force"]):
        if (CONFIG / "image-provisioned").is_file() and ENABLED.is_file():
            renew_certificates(force="--force" in argv)
    else:
        raise SystemExit("Usage: pki.py bootstrap | renew [--force]")


if __name__ == "__main__":
    main(sys.argv[1:])
