# RPT Advanced watchdog

The watchdog is an independent Debian 13 package. It checks selected systemd
services, NetworkManager Wi-Fi, space and inodes on the filesystem containing
`/var`, and certificate expiry. It writes findings and recovery actions to the
system journal.

## Commissioning

1. Edit the root-owned configuration at
   `/etc/rpt-advanced-watchdog/watchdog.json`. Select the controller and service
   units actually in use. The shipped configuration selects
   `rpt-advanced.service`, `rpt-advanced-api.service`, `rpt-advanced-management.service`,
   `rpt-advanced-accounts.service`, and `nginx.service`.
   Trial installations must explicitly select their own unit names.
2. Run an observation pass with
   `sudo python3 -I /usr/libexec/rpt-advanced-watchdog/watchdog.py --check-only`.
3. Enable periodic checks with
   `sudo systemctl enable --now rpt-advanced-watchdog.timer`. View findings with
   `journalctl -u rpt-advanced-watchdog.service`.

The package leaves both timers disabled on install. For maintenance, stop the
timers or create `/run/rpt-advanced-watchdog/paused` and remove it when finished.
The watchdog respects inactive services and skips disabled, masked and absent
units. It lets systemd complete an active restart first and observes a failure
twice before recovering a service. Recovery attempts have a five-minute
cooldown by default.
When recovering a confirmed failed unit, the watchdog clears the selected
unit's systemd start rate limit before starting it.

An optional per-service `health_command` is a JSON array containing an absolute
executable and its arguments. Exit 0 means healthy, exit 1 means the service is
unreachable, and any other exit reports a condition for an operator. Set
`restart_unhealthy` to true only when the probe can distinguish a hung service
from an intentional controller inhibit, pending activation, or credential
failure. The controller's existing mTLS CLI can query `rpt:health` for
liveness checks.

## Wi-Fi and storage

Wi-Fi recovery is on in the shipped configuration once the timer is enabled.
Set `wifi.device` to select an interface and `wifi.profile` to give its saved
NetworkManager connection UUID. If omitted, discovery requires a single Wi-Fi
interface and uses the profile previously observed on that interface during
this boot. The watchdog honors NetworkManager's radio, device autoconnect,
and profile autoconnect settings. After confirmed disconnection it brings the
selected interface down and back up, then reactivates the saved profile. Set
`wifi.recover` to false to observe without reconnecting, or `wifi.cycle` to
false to reactivate the profile without cycling the interface.

The disk policy checks available bytes and inodes. On sustained pressure the
watchdog rotates and vacuums archived local system journal files and can clean
APT's package download cache, each only if it resides on the affected
filesystem. The controller's configuration, recordings and other application
files stay outside cleanup. Set `disk.cleanup` to false to report pressure
without clearing either cache.

After confirmed cleanup restores free space, the watchdog attempts to start a
failed configured controller. If a new controller process actually starts
and fails, the watchdog may request one reboot. A receipt under
`/var/lib/rpt-advanced-watchdog/` prevents another reboot for the same incident
and clears after recovery. Set `disk.reboot_after_failed_start` to false to
disable that action. An optional `disk.reboot_guard` command must exit zero to
approve reboot.

## Certificate monitoring and renewal

Add an entry to `certificates` for each configured TLS endpoint. Specify
`name`, the absolute PEM bundle `path`, and optionally `renew_before_days`.
The default warning window is 30 days. To enable renewal, set an absolute
`renew_command` argument array for the site's certifying authority, such as a
Certbot renewal command for an existing lineage. Each renewal command has up
to three minutes within the pass budget. Renewal hooks must stage and publish
their own certificate files safely and return an error on failure.
The watchdog verifies the refreshed certificate's lifetime and chain before
running an optional `validate_command` and reloading the configured
`reload_unit`. Specify `hostname`, `ip_address`, and `ca_file` as appropriate
for identity and private-CA verification. For nginx, set the validation command
to the configuration check for the exact nginx unit being monitored.
The watchdog records pending certificate reloads before renewal starts. It
retries verification, validation and reload after the cooldown if a pass is
interrupted after publication or any of those steps fail. During disk pressure
only the certificate check runs. Renewal and reload wait for free space to
recover.

For a standalone installation, a trial controller provisioned with pinned mTLS leaf
certificates needs coordinated peer pin and systemd credential updates when
those certificates change. Set `purpose` to `sslclient` for a proxy client
certificate. Its renewal hook owns the coordinated pin update and any
controller restart during idle time. The service sandbox permits writes to
an existing `/etc/letsencrypt` directory. A site that uses other certificate
paths must grant its configured renewal hook access through a systemd drop-in.

### SD appliance certificates

Appliance renewal requires the separate API service. Install the matching API
and controller release before enabling the renewal timer. The ordinary
watchdog checks do not require the API to be installed.

During first boot, the image writes a validated hostname to
`/etc/rpt_advanced/image-identity.json` and runs
`/usr/bin/python3 -I /usr/libexec/rpt-advanced-watchdog/pki.py bootstrap`
before enabling the listeners. Bootstrap retains the appliance CA, its
root-only signing key and the controller store keys. On a replacement card
with a staged store recovery, the image installs the recovered keys. An
existing appliance with a missing or mismatched signer requires explicit
reenrollment through its designated CA. Keep the signing key private.
Only `/etc/rpt_advanced/appliance-ca.pem` is intended for browser trust.

The image enables `rpt-advanced-watchdog-renew.timer` and removes the image
renewal timer during migration. Older images keep their current policy until
that migration. Do not configure a second renewal hook for these certificates.
The daily check renews the 120-day issuer and leaves after 90 days. It shares
the management worker lock and defers to a pending restore. Allow a brief
interruption of active controller and management sessions during renewal.

The helper checks nginx and staged credentials, then atomically selects
`/etc/rpt_advanced/image-credentials/active`. The HTTPS listener and management
service receive updated credentials on restart, and nginx reloads the
matching client certificates. The helper verifies new TLS handshakes before
retiring the old generation. Failed activation restores the old generation.
The next renewal check resumes an interrupted switch or rollback using
`image-credentials/rotation.json`. Leave that journal in place.
Inspect `journalctl -u rpt-advanced-watchdog-renew.service` for the result.

On the split-controller package cohort, port 8443 belongs to
`rpt-advanced-api.service`. Renewal leaves the station running.
Use watchdog alpha4 with controller alpha36 or later and API alpha2 or later.
When downgrading the controller, reinstall the preceding watchdog and API
packages with it; this package cannot rotate the old embedded listener.
Bootstrap, rotation and rollback atomically publish the three public SHA-256
leaf fingerprints in `/etc/rpt_advanced/api-client-pins.json`. The station
validates them against the client identities in its own profile and retains
the original CA. Finish a pending rotation using the previous package cohort
before upgrading; this version will not resume a journal for another
listener owner.

## Validation

Run `make test` with Python and OpenSSL for the isolated fault and recovery
tests, `make lint` with Ruff and ShellCheck,
and `make coverage` with coverage.py to require complete production coverage.
Build the Debian package with `dpkg-buildpackage -us -uc -b` and the source
archive with `make dist`.
