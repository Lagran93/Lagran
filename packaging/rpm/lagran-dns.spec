Name:           lagran-dns
Version:        %{pkg_version}
Release:        %{pkg_release}%{?dist}
Summary:        Lagran CDN authoritative DNS (GeoDNS)
License:        AGPL-3.0-only
URL:            https://github.com/Lagran93/Lagran
BuildArch:      x86_64

# DNS 只依赖 systemd 与 CA 证书；调度令牌通过 dnf 命令行环境传入。
Requires:       systemd
Requires:       ca-certificates
Requires:       shadow-utils
Requires:       iproute

%description
Lagran CDN authoritative DNS (GeoDNS). DNS_LISTEN, DNS_ZONE, DNS_NS_NAME,
DNS_NS_IP, CONTROL_URL and AGENT_TOKEN are read from the environment on the
dnf command line; remaining settings come from dns.env.template defaults.

%prep

%build

%install
install -D -m 0755 %{_sourcedir}/lagran-dns %{buildroot}%{_bindir}/lagran-dns
install -D -m 0755 %{_sourcedir}/dns-configure %{buildroot}%{_prefix}/lib/lagran-dns/configure
install -D -m 0644 %{_sourcedir}/dns.env.template %{buildroot}%{_datadir}/lagran-dns/dns.env.template
install -D -m 0644 %{_sourcedir}/lagran-dns.service %{buildroot}%{_prefix}/lib/systemd/system/lagran-dns.service

%post
# DNS_ZONE / DNS_NS_IP / CONTROL_URL / AGENT_TOKEN 由 dnf 命令行上的环境变量
# 继承下来（sudo env ... dnf install ...）。配置脚本的输出落到缓存文件，
# 由 %posttrans 统一打印，这样成功时也不会被 dnf 吞掉。
/usr/lib/lagran-dns/configure > /var/cache/lagran-dns-install-info.txt 2>&1

%posttrans
if [ -f /var/cache/lagran-dns-install-info.txt ]; then
    cat /var/cache/lagran-dns-install-info.txt >&1
    rm -f /var/cache/lagran-dns-install-info.txt
fi

%preun
if [ "$1" -eq 0 ]; then
    systemctl disable --now lagran-dns.service >/dev/null 2>&1 || :
fi

%postun
if [ "$1" -eq 0 ]; then
    systemctl daemon-reload >/dev/null 2>&1 || :
    rm -f /var/lib/lagran/dns-install-info.txt
fi

%files
%attr(0755,root,root) %{_bindir}/lagran-dns
%attr(0755,root,root) %{_prefix}/lib/lagran-dns/configure
%attr(0644,root,root) %{_datadir}/lagran-dns/dns.env.template
%attr(0644,root,root) %{_prefix}/lib/systemd/system/lagran-dns.service
