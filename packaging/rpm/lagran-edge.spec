Name:           lagran-edge
Version:        %{pkg_version}
Release:        %{pkg_release}%{?dist}
Summary:        Lagran CDN edge node (data plane)
License:        AGPL-3.0-only
URL:            https://github.com/Lagran93/Lagran
BuildArch:      x86_64

# 边缘节点只需要 systemd/curl/tar 这类基础工具；不依赖 PostgreSQL/Redis。
# 升级助手（lagran-edge-update）用 curl + tar + sha256sum 拉取发布包。
Requires:       systemd
Requires:       curl
Requires:       ca-certificates
Requires:       shadow-utils
Requires:       coreutils
Requires:       tar
Requires:       openssl

%description
Lagran CDN edge node (data plane). NODE_ID, NODE_REGION, CONTROL_URL and
AGENT_TOKEN are read from the environment on the dnf command line; remaining
settings come from edge.env.template defaults.

%prep

%build

%install
install -D -m 0755 %{_sourcedir}/lagran-edge %{buildroot}%{_bindir}/lagran-edge
install -D -m 0755 %{_sourcedir}/edge-configure %{buildroot}%{_prefix}/lib/lagran-edge/configure
install -D -m 0644 %{_sourcedir}/edge.env.template %{buildroot}%{_datadir}/lagran-edge/edge.env.template
install -D -m 0644 %{_sourcedir}/lagran-edge.service %{buildroot}%{_prefix}/lib/systemd/system/lagran-edge.service
install -D -m 0644 %{_sourcedir}/lagran-edge-update.service %{buildroot}%{_prefix}/lib/systemd/system/lagran-edge-update.service
install -D -m 0644 %{_sourcedir}/lagran-edge-update.path %{buildroot}%{_prefix}/lib/systemd/system/lagran-edge-update.path
install -D -m 0755 %{_sourcedir}/edge-update.sh %{buildroot}%{_bindir}/lagran-edge-update
install -D -m 0644 %{_sourcedir}/lagran-edge.logrotate %{buildroot}%{_sysconfdir}/logrotate.d/lagran-edge

%post
# NODE_ID / NODE_REGION / CONTROL_URL / AGENT_TOKEN 由 dnf 命令行上的环境变量
# 继承下来（sudo env ... dnf install ...）。配置脚本的输出落到日志文件，
# 由 %posttrans 统一打印，这样成功时也不会被 dnf 吞掉。
/usr/lib/lagran-edge/configure > /var/cache/lagran-edge-install-info.txt 2>&1

%posttrans
if [ -f /var/cache/lagran-edge-install-info.txt ]; then
    cat /var/cache/lagran-edge-install-info.txt >&1
    rm -f /var/cache/lagran-edge-install-info.txt
fi

%preun
if [ "$1" -eq 0 ]; then
    systemctl disable --now lagran-edge.service lagran-edge-update.path >/dev/null 2>&1 || :
fi

%postun
if [ "$1" -eq 0 ]; then
    systemctl daemon-reload >/dev/null 2>&1 || :
    rm -f /var/lib/lagran/edge-install-info.txt
    rm -f /etc/lagran/edge-update.env
fi

%files
%attr(0755,root,root) %{_bindir}/lagran-edge
%attr(0755,root,root) %{_prefix}/lib/lagran-edge/configure
%attr(0644,root,root) %{_datadir}/lagran-edge/edge.env.template
%attr(0644,root,root) %{_prefix}/lib/systemd/system/lagran-edge.service
%attr(0644,root,root) %{_prefix}/lib/systemd/system/lagran-edge-update.service
%attr(0644,root,root) %{_prefix}/lib/systemd/system/lagran-edge-update.path
%attr(0755,root,root) %{_bindir}/lagran-edge-update
%config(noreplace) %{_sysconfdir}/logrotate.d/lagran-edge
