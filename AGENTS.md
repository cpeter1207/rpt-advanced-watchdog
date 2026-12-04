# RPT Advanced watchdog development

Keep recovery under the site's explicit systemd profile. Never install or
enable the watchdog, touch a node's live configuration, or request a reboot on
a node without approval. Use disposable systems for recovery tests.

Follow the shared RPT Advanced quality baseline. Run Ruff checks before a
push. Before merging, require Debian 13 native AMD64 and ARM64 source tests,
packages, and staged installation, with 100% production line and branch
coverage on AMD64. The CI systemd smoke test also exercises actual unit
recovery. Tag a verified main revision for release.

Preserve operator-disabled services, site content and credentials. Scope
recovery to named services, configured network profiles and approved cleanup
targets. Keep the timer disabled on installation. Update the configuration
example, tests and README when changing supported operational behavior.
