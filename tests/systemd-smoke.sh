#!/bin/bash
# SPDX-License-Identifier: GPL-2.0-or-later
# This test only runs in a disposable VM. It exercises the installed systemd unit.
set -euo pipefail

unit=rpt-advanced-watchdog-smoke.service
keep_disabled=rpt-advanced-watchdog-smoke-disabled.service
path=/run/rpt-advanced-watchdog-smoke
config=/etc/rpt-advanced-watchdog/watchdog.json
[[ ! -e "$config" && ! -e "$path" ]]

cleanup() {
  status=$?
  if (( status != 0 )); then
    systemctl show -p ActiveState -p Result -p ExecMainStartTimestampMonotonic \
      "$unit" "$keep_disabled" rpt-advanced-watchdog.service || true
    journalctl -b --no-pager -n 60 -u "$unit" -u rpt-advanced-watchdog.service || true
  fi
  systemctl disable --now "$unit" >/dev/null 2>&1 || true
  systemctl stop "$keep_disabled" >/dev/null 2>&1 || true
  rm -f "/etc/systemd/system/$unit" "/etc/systemd/system/$keep_disabled" "$path/allow-start"
  rmdir "$path"
  systemctl daemon-reload
}
install -d -m 0700 "$path"
trap cleanup EXIT
apt-get -q install -y --no-install-recommends "$PWD/$1"
test "$(stat -c '%a %u %g' /var/lib/rpt-advanced-watchdog)" = '700 0 0'
test "$(systemctl is-enabled rpt-advanced-watchdog.timer || true)" = disabled
test "$(systemctl is-enabled rpt-advanced-watchdog-renew.timer || true)" = disabled
test ! -e /etc/rpt_advanced/image-credentials
cat >"/etc/systemd/system/$unit" <<'UNIT'
[Unit]
Description=Watchdog start-limit recovery test
StartLimitIntervalSec=10min
StartLimitBurst=1
[Service]
Type=oneshot
RemainAfterExit=yes
ExecStart=/usr/bin/test -f /run/rpt-advanced-watchdog-smoke/allow-start
[Install]
WantedBy=multi-user.target
UNIT
cat >"/etc/systemd/system/$keep_disabled" <<'UNIT'
[Unit]
Description=Watchdog deliberate stop test
[Service]
Type=oneshot
RemainAfterExit=yes
ExecStart=/usr/bin/true
[Install]
WantedBy=multi-user.target
UNIT
cat >"$config" <<JSON
{
  "controller": "$unit",
  "services": [{"unit": "$unit"}, {"unit": "$keep_disabled"}],
  "failure_samples": 2,
  "cooldown_seconds": 60
}
JSON
systemctl daemon-reload
systemctl enable "$unit"
if systemctl start "$unit"; then
  exit 1
fi
failed_start=$(systemctl show --value -p ExecMainStartTimestampMonotonic "$unit")
test "$failed_start" -gt 0
touch "$path/allow-start"
if systemctl start "$unit"; then
  exit 1
fi
test "$(systemctl show --value -p ExecMainStartTimestampMonotonic "$unit")" = "$failed_start"
test "$(systemctl show --value -p ActiveState "$unit")" = failed
systemctl start rpt-advanced-watchdog.service
test "$(systemctl show --value -p ActiveState "$unit")" = failed
systemctl start rpt-advanced-watchdog.service
test "$(systemctl show --value -p ActiveState "$unit")" = active
test "$(systemctl show --value -p ActiveState "$keep_disabled")" = inactive
systemctl stop "$unit"
systemctl start rpt-advanced-watchdog.service
test "$(systemctl show --value -p ActiveState "$unit")" = inactive
