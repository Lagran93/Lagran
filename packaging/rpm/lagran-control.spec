Name:           lagran-control
Version:        %{pkg_version}
Release:        %{pkg_release}%{?dist}
Summary:        Lagran CDN control plane with embedded web console
License:        AGPL-3.0-only
URL:            https://github.com/Lagran93/Lagran
BuildArch:      x86_64

# 依赖按发行版分支写。历史上有两处问题：
#
#   * 无条件依赖 `redis`：Fedora 41 起该名字的包已经被 valkey 取代，仓库里根本
#     没有 `redis`，dnf 会直接报 “nothing provides redis” 而装不上，连 %post
#     都跑不到。
#   * 无条件依赖 `passwd`：这是 Debian 的包名，RHEL 系里 useradd/groupadd 由
#     shadow-utils 提供，并没有独立的 passwd 包。
#
# RHEL/Fedora 的实际情况：
#   - Fedora >= 41、RHEL >= 10：valkey（valkey-compat-redis 额外提供 redis-cli）
#   - Fedora <= 40、RHEL 8/9：redis
%if 0%{?fedora} >= 41 || 0%{?rhel} >= 10
Requires:       valkey
%else
Requires:       redis
%endif

Requires:       systemd
Requires:       openssl
Requires:       curl
Requires:       ca-certificates
Requires:       shadow-utils
Requires:       gawk
Requires:       postgresql
Requires:       postgresql-server
Requires:       iproute

# 迁移脚本用 gen_random_uuid()，PostgreSQL 13 起才内置。RHEL/CentOS/Oracle
# Linux 8 的默认模块流是 PostgreSQL 10，该函数只存在于 pgcrypto 扩展里，因此
# 必须带上 postgresql-contrib，否则 control 启动时第一个迁移就失败。
Requires:       postgresql-contrib

# valkey 包本身不提供 redis-cli；configure 已能回退到 valkey-cli，因此这里只做
# 弱依赖，避免在不需要 redis-cli 的环境上强行拉包。
Recommends:     %{?fedora:valkey-compat-redis}%{!?fedora:redis}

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
install -D -m 0644 %{_sourcedir}/lagran-control.logrotate %{buildroot}%{_sysconfdir}/logrotate.d/lagran-control

%pre
getent group lagran >/dev/null 2>&1 || groupadd --system lagran
getent group lagran-control >/dev/null 2>&1 || groupadd --system lagran-control
if id -u lagran-control >/dev/null 2>&1; then
    primary_gid=$(id -g lagran-control)
    if [ "$(getent group "$primary_gid" | cut -d: -f1)" = lagran ]; then
        usermod --gid lagran-control lagran-control
    fi
else
    # nologin 在 RHEL/Fedora 上可能位于 /sbin 或 /usr/sbin。
    nologin=/sbin/nologin
    [ -x /usr/sbin/nologin ] && nologin=/usr/sbin/nologin
    useradd --system --gid lagran-control --home-dir /var/lib/lagran --shell "$nologin" lagran-control
fi
id -nG lagran-control | tr ' ' '\n' | grep -qx lagran || usermod -aG lagran lagran-control

%post
# 包刚装完时 postgresql-server 的 unit 是新的，postgresql-setup 会因为没有
# daemon-reload 而拒绝 initdb。configure 内部会先 reload 再初始化。
/usr/lib/lagran-control/configure > /var/cache/lagran-install-info.txt 2>&1 || :

%preun
if [ "$1" -eq 0 ]; then
    systemctl disable --now lagran-update.path lagran-control.service >/dev/null 2>&1 || :
fi

%postun
if [ "$1" -eq 0 ]; then
    systemctl daemon-reload >/dev/null 2>&1 || :
    rm -f /etc/lagran/update.env
    # configure 在运行时生成的安装摘要与查看命令，不属于 rpm payload。
    rm -f /var/lib/lagran/install-info.txt
    rm -f /usr/bin/lagran-control-info
fi

%files
%attr(0755,root,root) %{_bindir}/lagran-control
%attr(0755,root,root) %{_prefix}/lib/lagran-control/configure
%attr(0644,root,root) %{_datadir}/lagran-control/control.env.template
%attr(0644,root,root) %{_prefix}/lib/systemd/system/lagran-control.service
%attr(0644,root,root) %{_prefix}/lib/systemd/system/lagran-update.service
%attr(0644,root,root) %{_prefix}/lib/systemd/system/lagran-update.path
%attr(0755,root,root) %{_bindir}/lagran-update
%config(noreplace) %{_sysconfdir}/logrotate.d/lagran-control

%posttrans
if [ -f /var/cache/lagran-install-info.txt ]; then
    cat /var/cache/lagran-install-info.txt >&1
    rm -f /var/cache/lagran-install-info.txt
fi
