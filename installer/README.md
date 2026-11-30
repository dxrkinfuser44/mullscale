# Install and uninstall scripts

These install from binaries you have already built. They are for development
and testing; Burrow is not ready to protect a machine you depend on.

## Windows

```powershell
cargo build --release --locked -p burrow-cli -p burrow-ui -p burrow-service
.\installer\install.ps1 -DryRun      # see what it would do
.\installer\install.ps1              # elevated PowerShell
& "$env:ProgramFiles\Burrow\uninstall.ps1"   # add -Purge to delete app settings
```

Installs the app, the `burrow` command, a Start menu shortcut, a PATH entry and
an entry in the Apps list. The script registers no Windows service. Your
existing VPN and mesh apps are not changed by installing.

To control those apps, run this in a normal (not elevated) PowerShell and leave
it open:

```powershell
& "$env:ProgramFiles\Burrow\burrow-service.exe" harness
```

Then use the app or the `burrow` command. Burrow does not verify protection in
this mode (see `docs/design/harness-detect.md`).

To try it without admin rights:

```powershell
.\installer\install.ps1 -NoSystemChanges -InstallDir "$env:LOCALAPPDATA\BurrowTest"
& "$env:LOCALAPPDATA\BurrowTest\uninstall.ps1"
```

## Linux

On Ubuntu the daemon build needs `build-essential pkg-config protobuf-compiler
libprotobuf-dev libmnl-dev libnftnl-dev libdbus-1-dev clang golang-go`.

```bash
cargo build --release --locked -p burrow-cli -p burrow-ui -p burrow-service
bash scripts/ci/fetch-tailscaled.sh
bash scripts/build-mullvad-daemon.sh
sudo bash installer/install.sh --dry-run
sudo bash installer/install.sh            # copies files only
sudo bash installer/uninstall.sh          # add --purge to delete settings and state
```

* `--client-only` installs only the app and the `burrow` command.
* Daemon checksums in `packaging/checksums.toml` are not pinned yet, so a full
  install also needs `--allow-unverified-daemons` after you have checked them.
* No service is enabled unless you pass `--enable-services`.

### Do not use `--enable-services` on a machine you need online

Although `burrow account login [--account-file <PATH|->]` now exists on Linux,
nothing in Burrow's service/daemon stack has been tested end-to-end on a real
machine yet, and the mesh modes have not passed leak tests. Burrow's services
fail closed, so after the next boot all traffic may remain blocked if login or
daemon startup fails.

If you enabled it anyway: `sudo bash installer/uninstall.sh`, then reboot.

`--replace-stock` (with `--enable-services`) disables the official
`mullvad-daemon`, `mullvad-early-boot-blocking` and `tailscaled` units without
stopping them. They stay installed, and `uninstall.sh` enables them again.
Their settings and identities are not copied to Burrow.

## Removing data

`--purge` deletes Burrow's saved VPN device and mesh identity without logging
out. Remove the device from your VPN account first, or it keeps using a slot.
