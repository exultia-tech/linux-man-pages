Name:           exultia-linux-man-pages-extra
Version:        7.4.20261230
Release:        1%{?dist}
Summary:        Supplemental BSD-3-Clause Linux 6.13-7.4 and glibc 2.42-2.44 manual pages
License:        BSD-3-Clause
URL:            https://obol.exultia.tech/man
Source0:        https://obol.exultia.tech/man-data/downloads/exultia-linux-man-pages-extra-7.4.20261230.tar.xz
BuildArch:      noarch

%description
Newly authored BSD-3-Clause Linux kernel and glibc manual pages verified via
live QEMU/KVM execution, packaged with zero path conflicts against upstream
man-pages.

%prep
%autosetup

%build
# Documentation only

%install
make DESTDIR=%{buildroot} PREFIX=%{_prefix} install

%files
%license COPYING
%{_mandir}/man*/*

%changelog
* Wed Dec 30 2026 William S. Strika <info@exultia.tech> - 7.4.20261230-1
- Initial supplemental release with zero upstream conflicts
