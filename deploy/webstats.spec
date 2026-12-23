%global debug_package %{nil}
%global _build_id_links none
%global __os_install_post %{nil}
%global _bindir /usr/bin
%global _sysconfdir /etc
%global _unitdir /usr/lib/systemd/system
%global _tmpfilesdir /usr/lib/tmpfiles.d
%global _docdir /usr/share/doc
%global _sharedstatedir /var/lib
%undefine source_date_epoch_from_changelog

Name:           webstats
Version:        %{?_pkg_version}%{!?_pkg_version:0.8.0}
Release:        1%{?dist}
Summary:        Apache/httpd traffic, content audit, and posture dashboard server
License:        MIT
URL:            https://github.com/shoemael/webstats
AutoReqProv:    no

Requires(pre):    shadow-utils
Requires(post):   systemd acl
Requires(preun):  systemd
Requires(postun): systemd acl
Requires:         systemd
Requires:         acl

%description
Single-binary Rust HTTP server that parses Apache/httpd access and error logs
alongside live read-only inspection of /etc/httpd and /var/www/html to serve a
self-contained internal traffic and site-health dashboard.

%install
install -D -m 0755 %{_sourcedir}/webstats %{buildroot}%{_bindir}/webstats
install -D -m 0644 %{_sourcedir}/config %{buildroot}%{_sysconfdir}/webstats/config
install -D -m 0644 %{_sourcedir}/webstats.service %{buildroot}%{_unitdir}/webstats.service
install -D -m 0644 %{_sourcedir}/zz-webstats-tmpfiles.conf %{buildroot}%{_tmpfilesdir}/zz-webstats.conf
install -D -m 0644 %{_sourcedir}/httpd-webstats.conf %{buildroot}%{_docdir}/webstats/httpd-webstats.conf
install -D -m 0755 %{_sourcedir}/update-geoip.sh %{buildroot}%{_docdir}/webstats/update-geoip.sh
install -D -m 0644 %{_sourcedir}/README.md %{buildroot}%{_docdir}/webstats/README.md
install -D -m 0644 %{_sourcedir}/LICENSE %{buildroot}%{_docdir}/webstats/LICENSE
install -d -m 0750 %{buildroot}%{_sharedstatedir}/webstats

%pre
getent group webstats >/dev/null || groupadd -r webstats
getent passwd webstats >/dev/null || useradd -r -M -g webstats -d /var/lib/webstats -s /sbin/nologin -c "webstats traffic dashboard service" webstats
exit 0

%post
if [ -d /etc/webstats ]; then
    chgrp webstats /etc/webstats 2>/dev/null || :
    chmod 0770 /etc/webstats 2>/dev/null || :
fi
if [ -f /etc/webstats/config ]; then
    chgrp webstats /etc/webstats/config 2>/dev/null || :
    chmod 0660 /etc/webstats/config 2>/dev/null || :
fi
restorecon -R /var/lib/webstats /usr/bin/webstats /usr/lib/systemd/system/webstats.service /usr/lib/tmpfiles.d/zz-webstats.conf /etc/webstats >/dev/null 2>&1 || :
systemd-tmpfiles --create /usr/lib/tmpfiles.d/zz-webstats.conf >/dev/null 2>&1 || :
if [ -d /var/log/httpd ] && command -v setfacl >/dev/null 2>&1; then
    setfacl -m u:webstats:rx,m::rx /var/log/httpd 2>/dev/null || :
    setfacl -d -m u:webstats:rX,m::rX /var/log/httpd 2>/dev/null || :
    find /var/log/httpd -mindepth 1 -exec setfacl -m u:webstats:rX {} + 2>/dev/null || :
fi
systemctl daemon-reload >/dev/null 2>&1 || :
if [ "$1" -eq 1 ]; then
    systemctl preset webstats.service >/dev/null 2>&1 || :
fi
exit 0

%preun
if [ "$1" -eq 0 ]; then
    systemctl --no-reload disable --now webstats.service >/dev/null 2>&1 || :
fi
exit 0

%postun
systemctl daemon-reload >/dev/null 2>&1 || :
if [ "$1" -eq 0 ] && [ -d /var/log/httpd ] && command -v setfacl >/dev/null 2>&1; then
    setfacl -x u:webstats /var/log/httpd 2>/dev/null || :
    setfacl -d -x u:webstats /var/log/httpd 2>/dev/null || :
    find /var/log/httpd -mindepth 1 -exec setfacl -x u:webstats {} + 2>/dev/null || :
fi
if [ "$1" -ge 1 ]; then
    systemctl try-restart webstats.service >/dev/null 2>&1 || :
fi
exit 0

%files
%{_bindir}/webstats
%attr(0770,root,webstats) %dir %{_sysconfdir}/webstats
%attr(0660,root,webstats) %config(noreplace) %{_sysconfdir}/webstats/config
%{_unitdir}/webstats.service
%{_tmpfilesdir}/zz-webstats.conf
%attr(0750,webstats,webstats) %dir %{_sharedstatedir}/webstats
%doc %{_docdir}/webstats/httpd-webstats.conf
%doc %attr(0755,root,root) %{_docdir}/webstats/update-geoip.sh
%doc %{_docdir}/webstats/README.md
%license %{_docdir}/webstats/LICENSE
