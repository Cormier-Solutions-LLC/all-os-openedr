#!/bin/sh
set -eu

version=${1:?usage: build.sh VERSION OUTPUT_DIRECTORY}
output=${2:?usage: build.sh VERSION OUTPUT_DIRECTORY}
case "$version" in
    *[!a-zA-Z0-9.+-]*|[!0-9]*) printf 'Invalid package version\n' >&2; exit 2 ;;
esac
case "$version" in
    *-*) package_version=$(printf '%s' "$version" | sed 's/-/~/') ;;
    *) package_version=$version ;;
esac
dpkg --validate-version "$package_version"

root=$(CDPATH='' cd -- "$(dirname -- "$0")/../.." && pwd)
selector_version=$(sh "$root/packaging/debian/nautilus-intake/build-local.sh" --selector-version)
bash_selector_version=$(sh "$root/packaging/debian/bash-containment/build-local.sh" --selector-version)
bash_operand_version=$(sh "$root/packaging/debian/bash-containment/build-local.sh" --operand-version)
bash_source_policy_version=$(sh "$root/packaging/debian/bash-containment/build-local.sh" --source-policy-version)
bash_startup_policy_version=$(sh "$root/packaging/debian/bash-containment/build-local.sh" --startup-policy-version)
bash_python_operand_version=$(sh "$root/packaging/debian/bash-containment/build-local.sh" --python-operand-version)
bash_node_operand_version=$(sh "$root/packaging/debian/bash-containment/build-local.sh" --node-operand-version)
bash_perl_operand_version=$(sh "$root/packaging/debian/bash-containment/build-local.sh" --perl-operand-version)
bash_ruby_operand_version=$(sh "$root/packaging/debian/bash-containment/build-local.sh" --ruby-operand-version)
bash_zsh_operand_version=$(sh "$root/packaging/debian/bash-containment/build-local.sh" --zsh-operand-version)
bash_zsh_source_version=$(sh "$root/packaging/debian/bash-containment/build-local.sh" --zsh-source-version)
bash_fish_operand_version=$(sh "$root/packaging/debian/bash-containment/build-local.sh" --fish-operand-version)
bash_php_operand_version=$(sh "$root/packaging/debian/bash-containment/build-local.sh" --php-operand-version)
bash_java_operand_version=$(sh "$root/packaging/debian/bash-containment/build-local.sh" --java-operand-version)
bash_zsh_console_version=$(sh "$root/packaging/debian/bash-containment/build-local.sh" --zsh-console-version)
bash_ruby_source_version=$(sh "$root/packaging/debian/bash-containment/build-local.sh" --ruby-source-version)
bash_ruby_console_version=$(sh "$root/packaging/debian/bash-containment/build-local.sh" --ruby-console-version)
bash_perl_source_version=$(sh "$root/packaging/debian/bash-containment/build-local.sh" --perl-source-version)
bash_node_source_version=$(sh "$root/packaging/debian/bash-containment/build-local.sh" --node-source-version)
bash_python_command_version=$(sh "$root/packaging/debian/bash-containment/build-local.sh" --python-command-version)
bash_python_stdin_version=$(sh "$root/packaging/debian/bash-containment/build-local.sh" --python-stdin-version)
bash_python_console_version=$(sh "$root/packaging/debian/bash-containment/build-local.sh" --python-console-version)
bash_python_module_version=$(sh "$root/packaging/debian/bash-containment/build-local.sh" --python-module-version)
bash_shell_command_version=$(sh "$root/packaging/debian/bash-containment/build-local.sh" --shell-command-version)
bash_shell_stdin_version=$(sh "$root/packaging/debian/bash-containment/build-local.sh" --shell-stdin-version)
stock_shell_operand_version=$(sh "$root/packaging/debian/bash-containment/build-local.sh" --stock-shell-operand-version)
login_shell_version=$(sh "$root/packaging/debian/bash-containment/build-local.sh" --login-shell-version)
stage=$(mktemp -d)
trap 'rm -rf -- "$stage"' EXIT
install -d "$stage/DEBIAN" "$stage/etc/apparmor.d/abstractions" "$stage/usr/lib/all-os-openedr/all_os_openedr" \
    "$stage/usr/lib/tmpfiles.d" \
    "$stage/usr/lib/systemd/system" "$stage/usr/share/doc/all-os-openedr" \
    "$stage/usr/bin" "$stage/usr/share/all-os-openedr/wazuh" "$stage/usr/share/all-os-openedr/samba" \
    "$stage/usr/share/all-os-openedr/containment" "$stage/usr/share/all-os-openedr/storage" \
    "$stage/usr/share/all-os-openedr/network" "$stage/usr/share/applications" "$stage/usr/share/nautilus-python/extensions"
install -m 0644 "$root/packaging/debian/all-os-openedr-containment-control.conf" "$stage/usr/lib/tmpfiles.d/"
cat > "$stage/DEBIAN/control" <<EOF
Package: all-os-openedr
Version: $package_version
Section: admin
Priority: optional
Architecture: all
Maintainer: All OS OpenEDR maintainers <all-os-openedr@users.noreply.github.com>
Depends: python3 (>= 3.10), init-system-helpers
Provides: all-os-openedr-graphical-intake-selector (= $selector_version), all-os-openedr-shell-selector (= $bash_selector_version), all-os-openedr-shell-operands (= $bash_operand_version), all-os-openedr-shell-source-policy (= $bash_source_policy_version), all-os-openedr-shell-startup-policy (= $bash_startup_policy_version), all-os-openedr-shell-python-operand (= $bash_python_operand_version), all-os-openedr-shell-node-operand (= $bash_node_operand_version), all-os-openedr-shell-perl-operand (= $bash_perl_operand_version), all-os-openedr-shell-ruby-operand (= $bash_ruby_operand_version), all-os-openedr-shell-zsh-operand (= $bash_zsh_operand_version), all-os-openedr-shell-zsh-source (= $bash_zsh_source_version), all-os-openedr-shell-zsh-console (= $bash_zsh_console_version), all-os-openedr-shell-java-operand (= $bash_java_operand_version), all-os-openedr-shell-fish-operand (= $bash_fish_operand_version), all-os-openedr-shell-php-operand (= $bash_php_operand_version), all-os-openedr-shell-ruby-source (= $bash_ruby_source_version), all-os-openedr-shell-ruby-console (= $bash_ruby_console_version), all-os-openedr-shell-perl-source (= $bash_perl_source_version), all-os-openedr-shell-node-source (= $bash_node_source_version), all-os-openedr-shell-python-command (= $bash_python_command_version), all-os-openedr-shell-python-stdin (= $bash_python_stdin_version), all-os-openedr-shell-python-console (= $bash_python_console_version), all-os-openedr-shell-python-module (= $bash_python_module_version), all-os-openedr-shell-command (= $bash_shell_command_version), all-os-openedr-shell-stdin (= $bash_shell_stdin_version), all-os-openedr-stock-shell-operand (= $stock_shell_operand_version), all-os-openedr-login-shell (= $login_shell_version), all-os-openedr-file-manager-selector (= 3)
Suggests: acl, apparmor, at, auditd, bpftrace, bubblewrap, clang-19, cron, fish, libbpf-dev, libc6-dev, libpam-apparmor, linux-libc-dev, nftables, nodejs, openssh-client, php8.4-cli, python3-nautilus, python3-pyudev, python3-seccomp, rsyslog, samba, samba-vfs-modules, wazuh-agent, weston, xwayland, zenity, zsh
Description: OpenEDR endpoint detection and protection preview for Linux
 The unprivileged collector writes local JSON process observations for Wazuh.
 Optional controls include IMA appraisal and managed executable containment.
EOF
install -m 0644 "$root"/all_os_openedr/*.py "$stage/usr/lib/all-os-openedr/all_os_openedr/"
install -m 0755 "$root/packaging/debian/all-os-openedr-audit-rules" \
    "$root/packaging/debian/all-os-openedr-systemd-config-diff" \
    "$root/packaging/debian/all-os-openedr-containment-evidence" \
    "$root/packaging/debian/all-os-openedr-enroll-intake" \
    "$root/packaging/debian/all-os-openedr-executable-policy" \
    "$root/packaging/debian/all-os-openedr-health" \
    "$root/packaging/debian/all-os-openedr-ima" \
    "$root/packaging/debian/all-os-openedr-launch" \
    "$root/packaging/debian/all-os-openedr-run" \
    "$root/packaging/debian/all-os-openedr-apparmor-policy" \
    "$root/packaging/debian/all-os-openedr-response" \
    "$root/packaging/debian/all-os-openedr-nfs-policy" \
    "$root/packaging/debian/all-os-openedr-samba-policy" "$stage/usr/bin/"
install -m 0750 "$root/integrations/wazuh/all-os-openedr-response" "$stage/usr/share/all-os-openedr/wazuh/"
install -m 0644 "$root/packaging/debian/all-os-openedr-contain-download.desktop" \
    "$root/packaging/debian/all-os-openedr-contain-graphical-download.desktop" \
    "$root/packaging/debian/all-os-openedr-inspect.desktop" \
    "$root/packaging/debian/all-os-openedr-contain-x11-download.desktop" "$stage/usr/share/applications/"
install -m 0644 "$root/packaging/debian/all-os-openedr-nautilus.py" "$stage/usr/share/nautilus-python/extensions/"
install -m 0755 "$root/packaging/debian/all-os-openedr-ima-audit" \
    "$root/packaging/debian/all-os-openedr-containment-audit" \
    "$root/packaging/debian/all-os-openedr-launch-broker" \
    "$root/packaging/debian/all-os-openedr-desktop-download" \
    "$root/packaging/debian/clean-python-cache" "$stage/usr/lib/all-os-openedr/"
install -m 0644 "$root/packaging/debian/containment-decisions.bt" \
    "$stage/usr/share/all-os-openedr/containment/decisions.bt"
install -m 0644 "$root/packaging/debian/containment-openat2.bt" \
    "$stage/usr/lib/all-os-openedr/all_os_openedr/containment-openat2.bt"
install -m 0644 "$root/packaging/debian/removable-copies.bt" "$stage/usr/share/all-os-openedr/storage/"
install -m 0644 "$root/packaging/debian/tcp-observations.bt" "$stage/usr/share/all-os-openedr/network/"
# These hooks have different argument lists with the same skb member.
for hook in ip_send_skb ip6_send_skb; do
    printf 'fentry:%s\n' "$hook"
    cat "$root/packaging/debian/dns-observations.bt.in"
done > "$stage/usr/share/all-os-openedr/network/dns-observations.bt"
chmod 0644 "$stage/usr/share/all-os-openedr/network/dns-observations.bt"
install -m 0644 "$root/packaging/debian/protocol-observations.bpf.c" "$stage/usr/share/all-os-openedr/network/"
install -m 0644 "$root/integrations/wazuh/localfile.xml" \
    "$root/integrations/wazuh/audit-localfile.xml" \
    "$root/integrations/wazuh/health-localfile.xml" \
    "$root/integrations/wazuh/containment-localfile.xml" \
    "$root/integrations/wazuh/containment-audit-localfile.xml" \
    "$root/integrations/wazuh/ima-dispatch.conf" \
    "$root/integrations/wazuh/ima-localfile.xml" \
    "$root/integrations/wazuh/samba-localfile.xml" \
    "$root/integrations/wazuh/lifecycle-localfile.xml" \
    "$root/integrations/wazuh/file-provenance-localfile.xml" \
    "$root/integrations/wazuh/executable-localfile.xml" \
    "$root/integrations/wazuh/policy-localfile.xml" \
    "$root/integrations/wazuh/removable-copies-localfile.xml" \
    "$root/integrations/wazuh/removable-storage-localfile.xml" \
    "$root/integrations/wazuh/tcp-localfile.xml" \
    "$root/integrations/wazuh/dns-localfile.xml" \
    "$root/integrations/wazuh/protocol-localfile.xml" \
    "$root/integrations/wazuh/response-localfile.xml" \
    "$root/integrations/wazuh/openedr-samba_decoders.xml" \
    "$root/integrations/wazuh/110100-openedr_rules.xml" \
    "$root/integrations/wazuh/110114-openedr-samba_rules.xml" \
    "$root/integrations/wazuh/110110-openedr-execution_rules.xml" "$stage/usr/share/all-os-openedr/wazuh/"
install -m 0644 "$root/integrations/samba/rsyslog.conf" "$stage/usr/share/all-os-openedr/samba/"
install -m 0644 "$root/packaging/debian/all-os-openedr.service" \
    "$root/packaging/debian/all-os-openedr-health.service" \
    "$root/packaging/debian/all-os-openedr-workspace-recovery.service" \
    "$root/packaging/debian/all-os-openedr-health.timer" \
    "$root/packaging/debian/all-os-openedr-removable-copies.service" \
    "$root/packaging/debian/all-os-openedr-removable-storage.service" \
    "$root/packaging/debian/all-os-openedr-tcp.service" \
    "$root/packaging/debian/all-os-openedr-dns.service" \
    "$root/packaging/debian/all-os-openedr-protocol.service" \
    "$root/packaging/debian/all-os-openedr-containment-audit.service" \
    "$root/packaging/debian/all-os-openedr-policy-recovery.service" \
    "$root/packaging/debian/all-os-openedr-launch-records.socket" \
    "$root/packaging/debian/all-os-openedr-launch-records.service" \
    "$root/packaging/debian/all-os-openedr-launch.socket" \
    "$root/packaging/debian/all-os-openedr-launch@.service" \
    "$root/packaging/debian/all-os-openedr-intake.socket" \
    "$root/packaging/debian/all-os-openedr-intake@.service" \
    "$root/packaging/debian/system-openedr.slice" \
    "$root/packaging/debian/all-os-openedr-lifecycle.service" \
    "$root/packaging/debian/all-os-openedr-file-provenance.service" \
    "$root/packaging/debian/all-os-openedr-executable.service" "$stage/usr/lib/systemd/system/"
install -m 0644 "$root/packaging/debian/all-os-openedr-bpftrace" "$stage/etc/apparmor.d/abstractions/"
printf '%s\n' /etc/apparmor.d/abstractions/all-os-openedr-bpftrace > "$stage/DEBIAN/conffiles"
for profile in all-os-openedr-tcp-sensor all-os-openedr-dns-sensor all-os-openedr-containment-audit-sensor \
    all-os-openedr-removable-copies-sensor all-os-openedr-executable-sensor all-os-openedr-policy-recovery; do
    install -m 0644 "$root/packaging/debian/$profile" "$stage/etc/apparmor.d/"
    printf '%s\n' "/etc/apparmor.d/$profile" >> "$stage/DEBIAN/conffiles"
done
install -m 0755 "$root/packaging/debian/prerm" "$stage/DEBIAN/prerm"
install -m 0755 "$root/packaging/debian/postinst" "$stage/DEBIAN/postinst"
install -m 0755 "$root/packaging/debian/postrm" "$stage/DEBIAN/postrm"
# Use the old package's file list before unpack replaces it. The new helper
# may not be installed yet when upgrading from an older release.
cat > "$stage/DEBIAN/preinst" <<'SH'
#!/bin/sh
set -eu
if [ "$1" = upgrade ] && [ -x /usr/bin/python3 ]; then
    if ! /usr/bin/python3 -IB - "${DPKG_ROOT:-/}" <<'PY'
SH
cat "$root/packaging/debian/clean-python-cache" >> "$stage/DEBIAN/preinst"
cat >> "$stage/DEBIAN/preinst" <<'SH'
PY
    then
        printf '%s\n' 'OpenEDR could not clean generated Python bytecode before upgrade.' >&2
    fi
fi
SH
chmod 0755 "$stage/DEBIAN/preinst"
install -m 0644 "$root/LICENSE.md" "$stage/usr/share/doc/all-os-openedr/copyright"
install -m 0644 "$root/NOTICE.md" "$stage/usr/share/doc/all-os-openedr/NOTICE.md"
install -m 0644 "$root/packaging/debian/protocol-bpf-license.txt" "$stage/usr/share/doc/all-os-openedr/"
mkdir -p -- "$output"
dpkg-deb --root-owner-group --build "$stage" "$output/all-os-openedr_${version}_all.deb"
