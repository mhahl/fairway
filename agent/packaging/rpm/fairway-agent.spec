%global pkg_name fairway-agent

Name:           %{pkg_name}
Version:        %{?pkg_version}%{!?pkg_version:1.0.1}
Release:        %{?pkg_release}%{!?pkg_release:1}%{?dist}
Summary:        Fairway Linux host security engine (telemetry & firewalld/nftables enforcer)

License:        Apache-2.0
URL:            https://github.com/mhahl/fairway
Source0:        %{name}-%{version}.tar.gz

BuildArch:      noarch

BuildRequires:  python3-devel >= 3.12
BuildRequires:  systemd-rpm-macros

Requires:       python3 >= 3.12
Requires:       systemd
Requires(pre):  shadow-utils
Recommends:     firewalld
Recommends:     python3-firewall
Recommends:     python3-gobject-base
Recommends:     polkit
Suggests:       nftables
%{?systemd_requires}

%description
Fairway Host Security Engine (fairway-agent) streams OpenSSH and declarative
regex-log security telemetry from journald or log files to Fairway Central and
enforces cross-engine IP/CIDR decisions via firewalld D-Bus ipsets or native
atomic nftables sets as an unprivileged service user. Supports hybrid,
enforcer-only, and sensor-only roles.

%prep
%autosetup -n %{name}-%{version}

%build
# Pure Python 3.12+ stdlib package — no build artifacts required.

%install
# Install Python package into system sitelib
install -d -m 0755 %{buildroot}%{python3_sitelib}/fairway_agent
cp -a fairway_agent/* %{buildroot}%{python3_sitelib}/fairway_agent/

# Install PEP 566 dist-info metadata so importlib.metadata works cleanly
install -d -m 0755 %{buildroot}%{python3_sitelib}/fairway_agent-%{version}.dist-info
cat > %{buildroot}%{python3_sitelib}/fairway_agent-%{version}.dist-info/METADATA <<EOF
Metadata-Version: 2.1
Name: fairway-agent
Version: %{version}
Summary: %{summary}
License: %{license}
Requires-Python: >=3.12
EOF

# Install CLI entry point
install -d -m 0755 %{buildroot}%{_bindir}
cat > %{buildroot}%{_bindir}/fairway-agent <<'EOF'
#!/usr/bin/python3
import sys
from fairway_agent.cli import main

if __name__ == "__main__":
    sys.exit(main())
EOF
chmod 0755 %{buildroot}%{_bindir}/fairway-agent

# Config & state directories
install -d -m 0750 %{buildroot}%{_sysconfdir}/fairway
install -d -m 0750 %{buildroot}%{_sharedstatedir}/fairway
install -m 0640 config.example.toml %{buildroot}%{_sysconfdir}/fairway/config.toml

# Systemd unit, sysusers, tmpfiles, and Polkit rule
install -D -m 0644 packaging/systemd/fairway-agent.service %{buildroot}%{_unitdir}/fairway-agent.service
install -D -m 0644 packaging/systemd/fairway-agent.sysusers %{buildroot}%{_sysusersdir}/fairway-agent.conf
install -D -m 0644 packaging/systemd/fairway-agent.tmpfiles %{buildroot}%{_tmpfilesdir}/fairway-agent.conf
install -D -m 0644 packaging/polkit/50-fairway-agent.rules %{buildroot}%{_datadir}/polkit-1/rules.d/50-fairway-agent.rules

%pre
getent group fairway >/dev/null || groupadd -r fairway
getent passwd fairway >/dev/null || useradd -r -g fairway -d %{_sharedstatedir}/fairway -s /usr/sbin/nologin -c "Fairway Host Security Engine" fairway
exit 0

%post
# Installed disabled by default; configure /etc/fairway/config.toml or run `fairway-agent init`,
# then `systemctl enable --now fairway-agent`.
%systemd_post fairway-agent.service

%preun
%systemd_preun fairway-agent.service
# On full package removal ($1 == 0), clean up Fairway firewalld ipsets & zone bindings.
if [ "$1" -eq 0 ] && [ -x %{_bindir}/fairway-agent ] && [ -f %{_sysconfdir}/fairway/config.toml ]; then
    %{_bindir}/fairway-agent flush-enforcer --config %{_sysconfdir}/fairway/config.toml >/dev/null 2>&1 || :
fi

%postun
%systemd_postun_with_restart fairway-agent.service

%files
%license LICENSE
%doc config.example.toml README.md packaging/systemd/10-nftables.conf
%{_bindir}/fairway-agent
%{python3_sitelib}/fairway_agent/
%{python3_sitelib}/fairway_agent-%{version}.dist-info/
%{_unitdir}/fairway-agent.service
%{_sysusersdir}/fairway-agent.conf
%{_tmpfilesdir}/fairway-agent.conf
%{_datadir}/polkit-1/rules.d/50-fairway-agent.rules
%dir %attr(0750, root, fairway) %{_sysconfdir}/fairway
%config(noreplace) %attr(0640, root, fairway) %{_sysconfdir}/fairway/config.toml
%dir %attr(0750, fairway, fairway) %{_sharedstatedir}/fairway

%changelog
* Thu Dec 17 2026 Mark Hahl <448102+mhahl@users.noreply.github.com> - 1.0.1-1
- Add Fedora 44 (fc44) RPM build target alongside EL10 and Fedora latest

* Wed Dec 16 2026 Mark Hahl <448102+mhahl@users.noreply.github.com> - 1.0.0-1
- Fairway v1.0.0 release: multi-role agent (hybrid, enforcer, sensor), firewalld D-Bus & atomic nftables backends with opt-in 10-nftables.conf drop-in, OpenSSH + declarative regex_log parsers, static enforcer api_key support, and engine routing tags

* Tue Dec 15 2026 Mark Hahl <448102+mhahl@users.noreply.github.com> - 0.1.0-1
- Initial RHEL 10 / Fedora noarch RPM release for fairway-agent
