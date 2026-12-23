#!/usr/bin/env bash
set -euo pipefail
cd -- "$(dirname -- "${BASH_SOURCE[0]}")"
export LC_ALL=C.UTF-8
umask 022
version=2.0.0-rc4-dev42
# The internal Debian Version is 2.0.0~rc4~dev42. Avoid tilde in GitHub asset names.
package="mahal_${version}_all.deb"
for cmd in dpkg-deb python3 install gzip sha256sum; do
    command -v "$cmd" >/dev/null || { echo "Missing: $cmd" >&2; exit 1; }
done
python3 -I -B src/mahal.py --version
python3 -I -B src/mahal.py --self-test
stage=$(mktemp -d)
trap 'rm -rf -- "$stage"' EXIT
mkdir -p "$stage/DEBIAN" "$stage/opt/mahal" "$stage/usr/bin" \
    "$stage/usr/share/applications" "$stage/usr/share/icons/hicolor/scalable/apps" \
    "$stage/usr/share/doc/mahal" dist
chmod 0755 "$stage"
install -m 0644 packaging/control "$stage/DEBIAN/control"
install -m 0644 src/mahal.py "$stage/opt/mahal/mahal.py"
install -m 0644 src/file_diagnostic.py "$stage/opt/mahal/file_diagnostic.py"
install -m 0644 src/qualification_history.py "$stage/opt/mahal/qualification_history.py"
install -m 0644 src/requalification.py "$stage/opt/mahal/requalification.py"
install -m 0644 src/requalification_write.py "$stage/opt/mahal/requalification_write.py"
install -m 0644 src/requalification_persistence.py "$stage/opt/mahal/requalification_persistence.py"
install -m 0644 src/requalification_decision.py "$stage/opt/mahal/requalification_decision.py"
install -m 0644 src/requalification_derogation.py "$stage/opt/mahal/requalification_derogation.py"
install -m 0644 src/requalification_grant.py "$stage/opt/mahal/requalification_grant.py"
install -m 0644 src/requalification_recipe.py "$stage/opt/mahal/requalification_recipe.py"
install -m 0644 src/reconnect_check.py "$stage/opt/mahal/reconnect_check.py"
install -m 0644 src/f3_cold.py "$stage/opt/mahal/f3_cold.py"
install -m 0644 src/tool_output.py "$stage/opt/mahal/tool_output.py"
install -m 0644 src/qualification_exchange.py "$stage/opt/mahal/qualification_exchange.py"
install -m 0644 src/test_volume_prepare.py "$stage/opt/mahal/test_volume_prepare.py"
install -m 0644 src/f3probe_capacity.py "$stage/opt/mahal/f3probe_capacity.py"
install -m 0644 src/f3probe_fd.c "$stage/opt/mahal/f3probe_fd.c"
install -m 0644 src/diagnostic_exchange.py "$stage/opt/mahal/diagnostic_exchange.py"
install -m 0644 src/usb_diagnostics.py "$stage/opt/mahal/usb_diagnostics.py"
install -m 0644 src/usb_ports.py "$stage/opt/mahal/usb_ports.py"
install -m 0644 src/f3_integrity.py "$stage/opt/mahal/f3_integrity.py"
install -m 0644 src/raw_integrity.py "$stage/opt/mahal/raw_integrity.py"
install -m 0644 src/raw_iso.py "$stage/opt/mahal/raw_iso.py"
install -m 0644 src/hybrid_iso.py "$stage/opt/mahal/hybrid_iso.py"
install -m 0644 src/usb_benchmark.py "$stage/opt/mahal/usb_benchmark.py"
install -m 0644 src/reports.py "$stage/opt/mahal/reports.py"
install -m 0644 src/storage_guard.py "$stage/opt/mahal/storage_guard.py"
install -m 0644 src/archive_usage.py "$stage/opt/mahal/archive_usage.py"
install -m 0644 src/qualification_incidents.py "$stage/opt/mahal/qualification_incidents.py"
install -m 0644 src/io_monitor.py "$stage/opt/mahal/io_monitor.py"
install -m 0644 src/progress_view.py "$stage/opt/mahal/progress_view.py"
install -m 0644 src/graph_archive.py "$stage/opt/mahal/graph_archive.py"
install -m 0644 src/comparison.py "$stage/opt/mahal/comparison.py"
install -m 0644 src/updates.py "$stage/opt/mahal/updates.py"
install -m 0755 packaging/mahal "$stage/usr/bin/mahal"
install -m 0644 packaging/mahal.desktop "$stage/usr/share/applications/mahal.desktop"
install -m 0644 packaging/mahal.svg "$stage/usr/share/icons/hicolor/scalable/apps/mahal.svg"
install -m 0644 LICENSE "$stage/usr/share/doc/mahal/LICENSE"
install -m 0644 packaging/copyright "$stage/usr/share/doc/mahal/copyright"
install -m 0644 README.md "$stage/usr/share/doc/mahal/README.md"
install -m 0644 CAHIER_DES_CHARGES.md "$stage/usr/share/doc/mahal/CAHIER_DES_CHARGES.md"
install -m 0644 AUDIT_RC3.md "$stage/usr/share/doc/mahal/AUDIT_RC3.md"
install -m 0644 AUDIT_RC4.md "$stage/usr/share/doc/mahal/AUDIT_RC4.md"
install -m 0644 AUDIT_RC4_CLOTURE.md "$stage/usr/share/doc/mahal/AUDIT_RC4_CLOTURE.md"
gzip -n -9 -c CHANGELOG.md > "$stage/usr/share/doc/mahal/changelog.gz"
# Record package payload checksums for dpkg --verify.
(cd "$stage" && find opt usr -type f -print0 | sort -z | xargs -0 md5sum) > "$stage/DEBIAN/md5sums"
chmod 0644 "$stage/DEBIAN/md5sums"
dpkg-deb --root-owner-group -Zxz --build "$stage" "dist/$package"
(cd dist && sha256sum "$package" > SHA256SUMS.txt && sha256sum -c SHA256SUMS.txt)
dpkg-deb --info "dist/$package"
