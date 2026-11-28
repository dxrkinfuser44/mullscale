Name:           burrow
Version:        0.1.0
Release:        1%{?dist}
Summary:        Coordinated Mullvad VPN and Tailscale mesh client
License:        GPL-3.0-only
URL:            https://github.com/mullscale/mullscale
Source0:        %{name}-%{version}.tar.gz

ExclusiveArch:  x86_64 aarch64
BuildRequires:  cargo
BuildRequires:  rust >= 1.88
BuildRequires:  python3
BuildRequires:  systemd-rpm-macros
Requires:       iproute
Requires:       nftables
Requires:       systemd
%{?systemd_requires}

%description
Burrow coordinates a lightly patched Mullvad VPN daemon and an unmodified
tailscaled daemon through a privileged service (burrow-service), keeping
mesh underlay traffic inside the Mullvad tunnel in Shielded mesh mode.

%prep
%autosetup

%build
%ifarch x86_64
RUST_TARGET="x86_64-unknown-linux-gnu"
%endif
%ifarch aarch64
RUST_TARGET="aarch64-unknown-linux-gnu"
%endif

source scripts/ci/repro-env.sh
scripts/ci/verify-checksums.sh --target "${RUST_TARGET}" --dir "target/bundle/${RUST_TARGET}"
cargo build --release --locked --target "${RUST_TARGET}" -p burrow-service -p burrow-cli -p burrow-ui

%install
%ifarch x86_64
RUST_TARGET="x86_64-unknown-linux-gnu"
%endif
%ifarch aarch64
RUST_TARGET="aarch64-unknown-linux-gnu"
%endif

install -Dm755 "target/${RUST_TARGET}/release/burrow-service" "%{buildroot}%{_bindir}/burrow-service"
install -Dm755 "target/${RUST_TARGET}/release/burrow" "%{buildroot}%{_bindir}/burrow"
install -Dm755 "target/${RUST_TARGET}/release/burrow-ui" "%{buildroot}%{_bindir}/burrow-ui"
install -Dm755 "target/bundle/${RUST_TARGET}/tailscaled" "%{buildroot}%{_libexecdir}/burrow/tailscaled"
install -Dm755 "target/bundle/${RUST_TARGET}/burrow-mullvad-daemon" "%{buildroot}%{_libexecdir}/burrow/burrow-mullvad-daemon"
install -Dm644 packaging/systemd/burrow-service.service "%{buildroot}%{_unitdir}/burrow-service.service"

%post
%systemd_post burrow-service.service

%preun
%systemd_preun burrow-service.service

%postun
%systemd_postun_with_restart burrow-service.service

%files
%license LICENSE
%{_bindir}/burrow-service
%{_bindir}/burrow
%{_bindir}/burrow-ui
%dir %{_libexecdir}/burrow
%{_libexecdir}/burrow/tailscaled
%{_libexecdir}/burrow/burrow-mullvad-daemon
%{_unitdir}/burrow-service.service

%changelog
* Fri Nov 20 2026 Burrow Maintainers <maintainers@burrow.example> - 0.1.0-1
- Initial Burrow RPM packaging
