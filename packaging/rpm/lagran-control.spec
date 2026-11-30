Name:           lagran-control
Version:        %{pkg_version}
Release:        %{pkg_release}%{?dist}
Summary:        Lagran CDN control plane with embedded web console
License:        AGPL-3.0-only
URL:            https://github.com/Lagran93/Lagran
BuildArch:      x86_64
Requires:       systemd, openssl, curl, ca-certificates, shadow-utils, postgresql, postgresql-server, redis, iproute

%description
Lagran CDN control plane and its embedded web console.

%prep

%build

%install
install -D -m 0755 %{_sourcedir}/lagran-control %{buildroot}%{_bindir}/lagran-control
install -D -m 0755 %{_sourcedir}/configure %{buildroot}%{_prefix}/lib/lagran-control/configure
install -D -m 0644 %{_sourcedir}/control.env.template %{buildroot}%{_datadir}/lagran-control/control.env.template
install -D -m 0644 %{_sourcedir}/lagran-control.service %{buildroot}%{_prefix}/lib/systemd/system/lagran-control.service
install -D -m 0644 %{_sourcedir}/lagran-update.service %{buildroot}%{_prefix}/lib/systemd/system/lagran-update.service
install -D -m 0644 %{_sourcedir}/lagran-update.path %{buildroot}%{_prefix}/lib/systemd/system/lagran-update.path
install -D -m 0755 %{_sourcedir}/update.sh %{buildroot}%{_bindir}/lagran-update

%pre
getent group lagran-control >/dev/null 2>&1 || groupadd --system lagran-control
if id -u lagran-control >/dev/null 2>&1; then
    usermod --gid lagran-control --home /var/lib/lagran/control --shell /sbin/nologin lagran-control
else
    useradd --system --gid lagran-control --home-dir /var/lib/lagran/control --shell /sbin/nologin lagran-control
fi

%post
/usr/lib/lagran-control/configure

%preun
if [ "$1" -eq 0 ]; then
    systemctl disable --now lagran-update.path lagran-control.service >/dev/null 2>&1 || :
fi

%postun
if [ "$1" -eq 0 ]; then
    systemctl daemon-reload >/dev/null 2>&1 || :
    rm -f /etc/lagran/update.env
fi

%files
%attr(0755,root,root) %{_bindir}/lagran-control
%attr(0755,root,root) %{_prefix}/lib/lagran-control/configure
%attr(0644,root,root) %{_datadir}/lagran-control/control.env.template
%attr(0644,root,root) %{_prefix}/lib/systemd/system/lagran-control.service
%attr(0644,root,root) %{_prefix}/lib/systemd/system/lagran-update.service
%attr(0644,root,root) %{_prefix}/lib/systemd/system/lagran-update.path
%attr(0755,root,root) %{_bindir}/lagran-update
