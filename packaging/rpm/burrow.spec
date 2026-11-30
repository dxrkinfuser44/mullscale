Name:           burrow
Version:        0.1.0
Release:        1%{?dist}
Summary:        Coordinated Mullvad VPN and Tailscale mesh client
License:        GPL-3.0-only
URL:            https://github.com/mullscale/mullscale
# Built by scripts/make-source-tarball.sh: includes the pinned submodule.
Source0:        %{url}/releases/download/v%{version}/%{name}-%{version}-full.tar.gz
# Version must match packaging/checksums.toml; the binary inside is verified
# against the digest there.
%global tailscale_version 1.82.0
%ifarch x86_64
%global tailscale_arch amd64
%endif
%ifarch aarch64
%global tailscale_arch arm64
%endif
Source1:        https://pkgs.tailscale.com/stable/tailscale_%{tailscale_version}_%{tailscale_arch}.tgz
# Digest of Source0 for this release. The placeholder fails %%prep.
%global source0_sha256 UNPINNED_REPLACE_WITH_VERIFIED_SHA256

ExclusiveArch:  x86_64 aarch64
# rustup: both Burrow and the daemon name an exact toolchain. The daemon build
# also downloads crates and upstream's static libraries.
BuildRequires:  rustup
BuildRequires:  git
BuildRequires:  protobuf-compiler
BuildRequires:  dbus-devel
BuildRequires:  libmnl-devel
BuildRequires:  libnftnl-devel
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
echo "%{source0_sha256}  %{SOURCE0}" | sha256sum --check --strict -
%autosetup

%build
%ifarch x86_64
RUST_TARGET="x86_64-unknown-linux-gnu"
%endif
%ifarch aarch64
RUST_TARGET="aarch64-unknown-linux-gnu"
%endif

mkdir -p "target/bundle/${RUST_TARGET}"
tar -xzf %{SOURCE1} -C "target/bundle/${RUST_TARGET}" --strip-components=1 \
  "tailscale_%{tailscale_version}_%{tailscale_arch}/tailscaled"
bash scripts/build-mullvad-daemon.sh --target "${RUST_TARGET}"
bash scripts/ci/verify-checksums.sh --target "${RUST_TARGET}" --dir "target/bundle/${RUST_TARGET}"
source scripts/ci/repro-env.sh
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
install -Dm755 "target/bundle/${RUST_TARGET}/tailscaled" "%{buildroot}%{_prefix}/lib/burrow/tailscaled"
install -Dm755 "target/bundle/${RUST_TARGET}/burrow-mullvad-daemon" "%{buildroot}%{_prefix}/lib/burrow/burrow-mullvad-daemon"
install -Dm644 packaging/systemd/burrow-service.service "%{buildroot}%{_unitdir}/burrow-service.service"
install -Dm644 packaging/systemd/burrow-vpnd.service "%{buildroot}%{_unitdir}/burrow-vpnd.service"
install -Dm644 packaging/systemd/burrow-vpnd-early-boot.service "%{buildroot}%{_unitdir}/burrow-vpnd-early-boot.service"
install -Dm644 packaging/systemd/burrow.sysusers "%{buildroot}%{_sysusersdir}/burrow.conf"

%post
systemd-sysusers %{_sysusersdir}/burrow.conf
%systemd_post burrow-service.service burrow-vpnd.service burrow-vpnd-early-boot.service

%preun
%systemd_preun burrow-service.service burrow-vpnd.service burrow-vpnd-early-boot.service

%postun
%systemd_postun_with_restart burrow-service.service burrow-vpnd.service

%files
%license LICENSE
%{_bindir}/burrow-service
%{_bindir}/burrow
%{_bindir}/burrow-ui
%dir %{_prefix}/lib/burrow
%{_prefix}/lib/burrow/tailscaled
%{_prefix}/lib/burrow/burrow-mullvad-daemon
%{_unitdir}/burrow-service.service
%{_unitdir}/burrow-vpnd.service
%{_unitdir}/burrow-vpnd-early-boot.service
%{_sysusersdir}/burrow.conf

%changelog
* Fri Nov 20 2026 Burrow Maintainers <maintainers@burrow.example> - 0.1.0-1
- Initial Burrow RPM packaging
