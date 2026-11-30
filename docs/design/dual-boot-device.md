# Burrow: one Mullvad device per physical machine (dual boot)

Status: design proposal. Source references are to the pinned fork (`tag 2026.6`, `c1d8b33d`, plus the Burrow patches) under `third_party/mullvadvpn-app`. Nothing was built or run.

## 0. Summary of decisions

| Topic | Decision |
|---|---|
| Unit of sharing | One API device (`device.id` plus its current WireGuard key) for the OS installs on one physical computer |
| Drop-in + drop-in | Supported. Enrol once with a passphrase bundle, then sync rotation through a small encrypted vault on a shared ESP or data partition |
| Drop-in without a vault | Supported, degraded. No automatic rotation; a stale key fails closed; recovery is an explicit `takeover` |
| Stock + stock (harness on both) | Not supported. There is no daemon RPC to adopt a device, and writing `device.json` is rejected |
| Stock + drop-in | Limited. The drop-in side can adopt the stock side's device but cannot coordinate the stock daemon's rotation |
| Account number | Never in the bundle or the vault |
| Machine guardrail | SMBIOS identity, optionally TPM. Mismatch means block; never register, never rotate |

Prerequisites that do not exist yet: `burrow.v1` has no account or device RPCs, and `runtime_windows::run` refuses to start (`docs/design/service.md`). No Windows half of this works end to end until both are done.

## 1. How the device works today

### 1.1 On disk

`<settings_dir>/device.json` (`mullvad-daemon/src/device/mod.rs:41`; `mullvad-paths/src/settings.rs`):

| Install | Path |
|---|---|
| Stock, Linux | `/etc/mullvad-vpn/device.json` |
| Stock, Windows | `C:\Windows\System32\config\systemprofile\AppData\Local\Mullvad VPN\device.json` (path used by `test/test-runner/src/app.rs`) |
| Burrow daemon, Linux | `/etc/burrow-vpnd/device.json` |
| Burrow daemon, Windows | same system-profile root, `Burrow VPN Daemon\device.json` |

`MULLVAD_SETTINGS_DIR` overrides the directory.

Contents are `PrivateDeviceState`, serde snake_case: `logged_in(PrivateAccountAndDevice)`, `logged_out`, or `revoked`.

* `PrivateAccountAndDevice { account_number (alias account_token), device }`
* `PrivateDevice { id, name, wg_data, hijack_dns, created }`
* `WireguardData { private_key, addresses { ipv4_address, ipv6_address }, created }` (`mullvad-types/src/wireguard.rs`)

The account number and private key are plaintext. `account-history.json` in the same directory also holds the account number.

`DeviceCacher` behaviour that matters:

* Writes are `set_len(0)`, write, `sync_data`. They are not atomic.
* An empty or unparsable file is silently replaced with `logged_out` (`mod.rs:1236-1262`).
* On Windows the file is held with `share_mode(0)`, so nothing else can open it while the daemon runs. On Unix it is created `0600`.

### 1.2 Validation against the API

There is **no device validation at daemon start**. `AccountManager::spawn` loads the file and trusts it. `validate_device()` has two callers:

1. `TunnelStateChangeHandler`: every third `Connecting` attempt without success (`WG_DEVICE_CHECK_THRESHOLD = 3`).
2. The `UpdateDevice` RPC (`lib.rs` `on_update_device`), which the stock desktop app calls (`desktop/packages/mullvad-vpn/src/main/index.ts:623`).

Validation is `GET accounts/v1/devices/{id}`, authorised by an access token obtained from the account number (`auth/v1/token`). Results (`consume_validation`, `mod.rs:808-872`):

| API answer | Daemon action |
|---|---|
| Same pubkey | Update metadata |
| **Different pubkey** | Logs "Rotating invalid WireGuard key for device", generates a new key and `PUT`s it to the **same device id** |
| `DEVICE_NOT_FOUND`, `INVALID_ACCOUNT` | State becomes `revoked` |
| Network or other error | Keep state, return the error |

The second row is central. An upstream install with a stale key does not register a new device; it silently takes the key back.

### 1.3 Rotation

* Interval: minimum 24 h, maximum and default 30 days (`mullvad-types/src/wireguard.rs`). There is no "off". Mullvad's 2022 blog post says weekly; the pinned source is what applies here.
* Timer: `max(interval - age(wg_data.created), 60 s)` (`key_rotation_timer`). An OS booted after a long absence rotates about a minute after start.
* Call: `PUT accounts/v1/devices/{id}/pubkey {"pubkey": ...}`, returning the tunnel addresses (`mullvad-api/src/device.rs`).
* `rotate_key_with_backoff` retries every 24 h and persists only after success. If the API accepts the key and the process dies before the write, the new private key is lost.

**What the other OS sees after a rotation:** its handshakes stop succeeding (allow for relay propagation delay). After three attempts it validates, finds a different pubkey and rotates again. Two stock installs sharing a device id and account number would therefore heal themselves on each switch, at the cost of a failed-connect delay and a rotation. Two machines doing the same would keep interrupting each other.

### 1.4 Removal and revocation

* `logout()` writes `logged_out`, then **deletes the device on the server** (with backoff).
* `set()` with a different device id **deletes the previous device** (`mod.rs:1106-1110`). This applies to login and to any future import.
* `FactoryReset` logs out.
* Uninstall runs `mullvad-setup remove-device` (`dist-assets/windows/installer.nsh` `RemoveCurrentDevice`, `dist-assets/linux/before-remove.sh`).
* Removal from the website or another client surfaces as `DEVICE_NOT_FOUND` at the next validation, expiry check or rotation that reports it, then `revoked`. If the target state is secured the daemon enters the error (blocking) state. Nothing re-registers without a `LoginAccount`.

For a shared device, logging out or uninstalling on one OS would revoke it for both. The patch must change this.

### 1.5 Simultaneous use

A VM that boots the other OS's partition carries that OS's state and therefore the same key. If host and guest connect:

* On one relay, a WireGuard peer has one endpoint, so traffic follows the most recent handshake and both flap.
* On different relays both may appear to work. Do not count on the server to detect or reject it.
* Either side's rotation invalidates the other.

Mullvad's guidance: "If you want to run WireGuard on multiple devices, then create a new WireGuard key for each device. You will otherwise likely run into connectivity issues."

Hibernation is a related case: OS A hibernates, OS B rotates, A resumes with an old key in memory. A must re-read the vault before validating.

## 2. Public position on device limits

Quotes were retrieved through a summarising fetch tool. Re-check the wording on the pages before relying on it.

* FAQ, https://mullvad.net/en/help/faq: "You can use your account on up to 5 devices." and "We cannot add more devices to an account."
* Terms, https://mullvad.net/en/help/terms-service: "An account can be used on up to 5 devices." Also: "the account number is the only confirmation to prove you have the right to use the service". I found no clause about dual boot, key reuse or account sharing.
* WireGuard help, https://mullvad.net/en/help/wireguard-and-mullvad-vpn: the "new key for each device" sentence quoted above.
* Device names, https://mullvad.net/en/blog/introducing-names-for-easier-device-management: five WireGuard keys is the limit.

**Assessment (an interpretation, not a Mullvad ruling).** A dual-boot computer is one physical device and only one OS runs at a time, so one key for it fits the ordinary meaning of "used on up to 5 devices". The "new key per device" advice addresses concurrent use, which cannot happen between two natively booted OSes. Technically, though, Mullvad counts registered keys, and nothing public approves sharing one between installs. Before shipping, the owner should ask support@mullvad.net and record the answer.

### 2.1 Guardrails

1. Enrolment is bound to hardware identity; a mismatch blocks.
2. A shared install never registers a device. `LoginAccount` is refused while a share record exists, until `leave`.
3. A shared install never rotates in response to a pubkey mismatch. An unexplained mismatch is the concurrent-use or clone signal.
4. No cloud, network or QR transfer feature. Only a local file and a local partition.
5. One share group per machine; documentation states it is for OSes on one computer.

These stop accidents and casual copying. They are not DRM: the code is GPL, root can spoof identifiers or patch out checks, and a copied `device.json` already works anywhere with the unmodified app. The design must not claim more than that.

### 2.2 Hardware identity options

| Factor | Readable from both | Spoofable | Availability and problems | Use |
|---|---|---|---|---|
| SMBIOS type 1 UUID | Linux: raw `/sys/firmware/dmi/tables/DMI` (root). Windows: `GetSystemFirmwareTable('RSMB')` | Root with a VM or firmware tools | Can be all zeros (documented by Microsoft for "not available": https://learn.microsoft.com/en-us/windows/win32/cimwin32prov/win32-computersystemproduct), all FF, or a vendor placeholder | Required when valid |
| SMBIOS system and baseboard serial | Same table | Same | Often "To be filled by O.E.M." on self-built PCs | Required when valid |
| TPM 2.0 | Linux `/dev/tpmrm0`, Windows TBS | Hard to clone a discrete TPM or fTPM | May be absent or disabled; fTPM changes with CPU or board swap; Windows TBS command access needs a spike | Optional, strongest |
| Disk serial or GPT GUID | Yes | Easy; travels with the disk | Identifies a disk, not a machine; dual boot often uses two disks | Reject as identity. GPT PARTUUID only locates the vault |

Rules:

* Parse the **raw SMBIOS bytes** in shared code on both OSes, so UUID byte-order formatting cannot differ.
* Reject placeholders. If there is no valid SMBIOS factor and no TPM, refuse to enrol.
* Store `HMAC-SHA256(K_share, label || value)`, never raw serials.
* All enrolled factors must match on every daemon start, before the first connect.
* **TPM:** do not seal to PCRs. Windows Boot Manager and the Linux boot chain measure differently, so a PCR policy fails across OSes and after updates. Instead derive a PCR-free secret: a deterministic HMAC primary under the endorsement hierarchy with a fixed template, giving `HMAC(salt)`. This is preferable to hashing the EK public key, which is not secret. It must be spiked: identical output on both OSes, TBS permission, endorsement auth state, behaviour after TPM clear and firmware update.

**Concurrent-use and VM handling:**

* An ordinary VM exposes different SMBIOS and TPM identity, so the guest booting the other partition blocks.
* Do not use the CPUID hypervisor bit; Windows with Hyper-V or VBS sets it on bare metal.
* A guest deliberately given the host's SMBIOS data and TPM passthrough is not detectable locally.
* An unexplained server pubkey (neither ours nor the vault's) blocks and tells the user to inspect the account's device list.
* A guest's **stock** daemon may auto-connect before any Burrow check. Burrow cannot prevent that; warn in documentation.

## 3. Transfer and sync

### 3.1 Options

| Option | Unattended at boot | Cross-OS | Verdict |
|---|---|---|---|
| A. Vault on ESP or shared partition, key from passphrase | No | Yes | Reject: the daemon connects before any user is present |
| B. Vault sealed to TPM PCRs | Yes | No (PCR mismatch) | Reject |
| C. Passphrase bundle, one-time import | No | Yes | **Use for enrolment** |
| D. Vault encrypted with a random group key that each OS stores in its own root-only state | Yes | Yes | **Use for ongoing sync** |
| E. Read the other OS's `device.json` | Linux reading NTFS only; Windows has no native ext4, btrfs or LUKS | Asymmetric; BitLocker and LUKS block it | Not primary; optional Linux "follow" import later |
| F. UEFI variable as vault or second key factor | Yes | Yes | Defer: NVRAM wear and firmware bugs; attractive because it does not travel with a disk clone |

**Recommendation: C to enrol, D to stay in sync.**

### 3.2 Enrolment bundle (`*.burrowshare`)

```
header (authenticated, clear): magic "BRWSHR01", version, argon2id params, salt[16], nonce[24]
body (XChaCha20-Poly1305):     share_id, created_at, expires_at,
                               device { id, name, private_key, addresses, hijack_dns, created },
                               key_generation, K_share[32],
                               factor_hashes[], vault_locator { gpt_partuuid, rel_path } | none
```

* `ikm = argon2id(passphrase, salt)`; suggested m = 256 MiB, t = 3, p = 1. The importer caps parameters to prevent memory exhaustion and enforces a floor.
* `key = HKDF(ikm, info = "burrow-share/v1" || H(SMBIOS factors) [|| TPM HMAC])`. A wrong machine and a wrong passphrase are deliberately indistinguishable.
* The service generates a 12-word English BIP-39 passphrase from 128 bits of OS randomness and returns it only with the successful export response. Import accepts only a canonical 12-word English BIP-39 phrase.
* `age` with a scrypt passphrase is a reasonable alternative. argon2id plus XChaCha20 is preferred because the machine factor mixes cleanly into the KDF.
* "One-time" cannot be enforced on a file. Mitigations: 24 h expiry; delete after import; and **when a vault is configured, the importer rotates the key immediately after import**, so the key in the bundle is dead. `K_share` in a leaked bundle stays sensitive, so `leave` plus re-init must create a new one.

### 3.3 Is the account number needed in the bundle? No.

The importer does need it, because the device record has the field and both validation and rotation authenticate with it. But the user can supply it at import, as at login, from their own records (hidden prompt or stdin, never argv). If this OS is already logged in to the same account, the daemon reuses the stored number. The daemon proves the match with `GET devices/{id}`: `DEVICE_NOT_FOUND` aborts. This works when the account is already at five devices, since no device is created.

Including it would turn a leaked bundle from "one revocable tunnel key" into full account control. Excluding it costs one prompt.

### 3.4 Vault

Location: `EFI/Burrow/share-<share_id>.{a,b}` on one chosen ESP, identified by GPT PARTUUID, or the same files on a shared FAT32 or exFAT partition. Avoid NTFS: Fast Startup and hibernation make cross-OS writes unsafe. On Windows the SYSTEM daemon can use the volume GUID path without assigning a drive letter. On Linux the path must be under a mounted ESP.

```
clear, authenticated: magic, version, share_id, sequence, nonce
encrypted (XChaCha20-Poly1305, key = HKDF(K_share [|| TPM HMAC], share_id)):
  state: active | revoked
  generation, current { private_key, addresses, created }
  pending: none | { private_key, started_at }
  device_id, writer (random install id)
```

* No account number and no `K_share` on the shared medium.
* Two slots, written alternately, fsynced, then read back. The reader takes the highest sequence that authenticates.
* Order by `sequence` and `generation`, never timestamps: Windows commonly keeps the hardware clock in local time and Linux in UTC.
* Each install records the highest generation seen and ignores older vaults (rollback).

### 3.5 Rotation protocol

Either OS may rotate, but only while it can write the vault. Write ahead:

1. Re-read the vault and adopt anything newer. `GET` the device and require the server pubkey to equal `current`.
2. Generate the key. Write `pending` and fsync. If this fails, do not call the API.
3. `PUT .../pubkey`.
4. Write `current = new`, `generation + 1`, `pending = none`.
5. Update `device.json` and reconnect.

**The other OS learns** by reading the vault at daemon start and on resume, before connecting. A higher generation is adopted locally with no API call.

**Reconcile** (L = local pubkey, C = vault current, P = vault pending, S = server pubkey):

| Condition | Action |
|---|---|
| C newer than L, no pending | Adopt C |
| S == P | Commit P, adopt it |
| P present and S == C | Discard P, adopt C |
| S == L == C | Healthy |
| S == C, L differs | Adopt C |
| S matches none of L, C, P | **Block `SHARE_STALE`**. No rotate, no register |
| `DEVICE_NOT_FOUND` | Mark vault `revoked`, local `revoked`, block |
| Vault missing or unreadable | May connect with L; rotation disabled; warn. On mismatch with S, block `SHARE_STALE` |
| API unreachable | Keep blocking or retrying; change no keys |

**Takeover** is the explicit recovery from `SHARE_STALE`: after a confirmation naming the device, the daemon checks machine binding and that the device still exists, then rotates the key on the **same device id** and publishes it if possible. It cannot create a device. If the device is gone, the only path is `leave` followed by a normal login.

**No-vault mode:** timed rotation is disabled for the shared device (a privacy cost, displayed in status). A manual rotation warns that the other OS will block until takeover or a fresh export.

## 4. Daemon integration

### 4.1 Fork patch (drop-in)

Put the pure logic (formats, crypto, factor comparison, reconcile table, vault I/O behind a trait) in a new workspace crate in the fork, `mullvad-device-share`, testable without a daemon. Keep secrets inside the daemon: it encrypts and decrypts, and clients only see ciphertext.

```proto
rpc GetDeviceShareStatus(google.protobuf.Empty) returns (DeviceShareStatus) {}
rpc ExportDeviceShare(DeviceShareExportRequest) returns (DeviceShareExport) {}
rpc ImportDeviceShare(DeviceShareImportRequest) returns (DeviceShareStatus) {}
rpc TakeoverDeviceShare(DeviceShareConfirm) returns (DeviceShareStatus) {}
rpc LeaveDeviceShare(DeviceShareLeaveRequest) returns (google.protobuf.Empty) {}

message DeviceShareExportRequest {
  reserved 1;                       // caller-supplied passphrases are not accepted
  VaultLocator vault = 2;           // optional
  google.protobuf.Duration ttl = 3; // capped at 24 h
}
message DeviceShareExport {
  bytes bundle = 1;
  string passphrase = 2;            // generated by the service; never logged
}
message DeviceShareImportRequest {
  bytes bundle = 1;                 // size capped
  string passphrase = 2;
  optional string account_number = 3;
  bool dry_run = 4;
  bool confirm_remove_current_device = 5;
}
message DeviceShareConfirm { string expected_device_id = 1; }
message DeviceShareLeaveRequest { bool remove_device_from_account = 1; string expected_device_id = 2; }
message DeviceShareStatus {
  enum State { NOT_SHARED = 0; HEALTHY = 1; NO_VAULT = 2; VAULT_UNAVAILABLE = 3;
               STALE = 4; WRONG_MACHINE = 5; REVOKED = 6; CORRUPT = 7; }
  State state = 1;
  string device_name = 2;
  string device_id = 3;
  uint64 key_generation = 4;
  repeated string bound_factors = 5;  // names only
}
```

Daemon-side state: `<settings_dir>/device-share.json` (root or SYSTEM only, atomic replace) holding `share_id`, `K_share`, factor hashes, vault locator, highest generation and expected device id. Keep `device.json` in the upstream format.

Daemon-side checks:

| Point | Change when shared |
|---|---|
| `AccountManager::spawn` | Check binding, then read the vault and adopt, before any connect or timer |
| Share record present but unreadable or corrupt | `CORRUPT`, block. Never treat as unshared |
| `device.json` wiped or `logged_out` while a share record exists | Restore only from a valid vault plus a user-supplied account number; never auto-login |
| `consume_validation` mismatch | Run reconcile; do not rotate blindly |
| `spawn_timed_key_rotation`, `RotateKey` | Go through the write-ahead protocol; disabled without a writable vault. `rotate_key*` must accept a pre-generated key |
| `logout`, `set`, `FactoryReset` | Leave locally; **do not** delete the shared device unless explicitly requested |
| `LoginAccount` | Refuse until `leave` |
| `mullvad-setup remove-device` | Skip the server delete if a share record exists |
| `tunnel.rs` parameter generator | Refuse to produce parameters in `STALE`, `WRONG_MACHINE`, `REVOKED`, `CORRUPT`, so the tunnel stays in the blocking error state |

Import order: verify bundle, expiry, machine factors and account/device match; write the share record; then `set()` the device. If this OS already had its own device, upstream `set()` deletes it, which frees the slot. Require `confirm_remove_current_device` and say so in the UI. That deletion is a background task that may not survive a reboot, so `status` should list a leftover device until it is gone.

A crash between the share record and `device.json` must be resumable: the next start sees the mismatch and blocks rather than using the old device.

### 4.2 Stock daemon (harness)

What is possible: `GetDevice` returns the state, device id, pubkey and account number, not the private key. `LoginAccount` always creates a new device. No RPC adopts one.

**Writing `device.json` while the daemon is stopped: reject.**

* It requires stopping the user's live VPN, which Burrow must not do.
* A format mistake or an upstream format change makes the daemon silently wipe the file to `logged_out`.
* The stock daemon enforces no machine binding, rotates and takes keys back on mismatch, and deletes the device on logout or uninstall. None of the guarantees above hold.
* The file is replaced behind the API's back, so a previous device is orphaned and keeps its slot.

**Harness behaviour:** `burrow device share status` reports "unavailable with the stock app" and explains the options: use the drop-in daemon on both OSes, or accept two devices. Burrow must not log or persist the account number `GetDevice` returns.

**Mixed pair (stock on A, drop-in on B).**

* B can enrol from a bundle created from A's state only if A's state is read while A is not running. On Linux-B reading Windows-A this is a read-only NTFS mount, as an explicit, consented import that copies the state into the daemon and keeps the same binding, account match and confirmation checks. Here both OSes are on the same disk set, but provenance is weaker than a bundle.
* A stock export command on Linux-A (read-only, user-initiated, daemon untouched) is possible. Windows-A cannot be read while its daemon runs (`share_mode(0)`).
* Stock A rotates on its own and takes the key back. B blocks as `STALE` and needs `takeover`, potentially on every switch after A has used the device. Document this as limited support, and do not ship it before drop-in pairs work.
* The clean long-term fix is an upstream import-device RPC.

## 5. Threat model

| Threat | Control | Residual |
|---|---|---|
| Bundle stolen | argon2id, generated passphrase, machine factor in KDF, expiry, post-import rotation, no account number | Holder of passphrase and hardware identifiers can recover `K_share`; without a vault the key stays live |
| Vault read from stolen disk or ESP | AEAD; key not on that medium | If OS disks are unencrypted, `device.json` already exposes key and account number |
| Vault tampered, deleted or rolled back | AEAD, generation high-water mark, API as arbiter, block | Denial of service |
| Copied to another computer | Factor check; no register; no auto rotate | Root can spoof or patch; out of scope |
| VM boots other OS | Factor mismatch blocks | Deliberate spoofing; stock guest |
| Concurrent clones | Unexplained pubkey blocks | No reliable detection while both hold the same unrotated key |
| Unprivileged local user | Daemon IPC privileged only (patch 0002); `burrow.v1` `Mutate` class; ESP permissions are not relied on | Administrator or root is out of scope (`docs/security/threat-model.md`) |
| Secrets in logs or diagnostics | `SecretString`, `Redactor`, zeroize; no secrets in argv or env | Memory dumps by root |
| Crash mid-rotation | Write-ahead `pending` plus reconcile | Vault medium dies at the same moment: takeover |
| Malicious bundle or vault input | Size and KDF caps, strict parser, fuzzing; vault path confined to the chosen volume with no symlink following | Parser bugs |
| Recovery path leaks traffic | Every failure state blocks; API calls use the daemon's existing allowed-endpoint path | Must be confirmed in the leak harness |

Linking note: both OSes present the same device to Mullvad, so they are linkable to each other. Show this at enrolment.

## 6. UX

CLI (all mutating commands need operator or elevated rights):

```
burrow device share status [--json]
burrow device share export --out <file> [--vault <partuuid>] [--ttl 24h] # prints generated passphrase once
burrow device share import <file> [--dry-run]     # prompts: passphrase, account number if needed, confirmation
burrow device share takeover                       # confirms the device name
burrow device share leave [--remove-device]        # --remove-device revokes for every OS
```

Example status:

```
Shared device: Happy Seagull (shared between OS installs on this computer)
Sync: vault on ESP, healthy; key generation 7; rotation coordinated
Bound to: SMBIOS UUID, board serial
```

Blocked states, each with one next step:

* `STALE`: "The device key changed outside this share. Traffic stays blocked. Check that no other copy is running, then run takeover."
* `WRONG_MACHINE`: "This installation is enrolled for a different computer (or its board was replaced). Leave the share and log in."
* `REVOKED`: "The shared device was removed from the account. Leave, then log in."
* `VAULT_UNAVAILABLE`: "Rotation paused; the shared partition is not available."

UI: a "Shared device" card in settings with status, a two-step export and import flow (passphrase shown once), and a blocking banner for the states above. Logout on a shared install reads "Stop sharing on this OS", with revocation as a separate destructive action. The tray maps all blocked states to `Blocked`.

## 7. Phased plan

**Phase 0, spikes (no account needed except where noted).**
* Fake-API tests confirming section 1.2 to 1.4 behaviour.
* Raw SMBIOS factor equality across both OSes on real dual-boot hardware.
* SYSTEM and root ESP writes, including BitLocker and Secure Boot machines.
* TPM derivation (can wait for phase 4).
* Ask Mullvad support about the policy.

**Phase 1, pure crate.**
* Fork: new `mullvad-device-share/` (`bundle.rs`, `vault.rs`, `hwid.rs`, `reconcile.rs`), workspace `Cargo.toml`; dependencies `argon2`, `chacha20poly1305`, `hkdf`, `zeroize`; check `deny.toml`.

**Phase 2, daemon patches (`patches/mullvad/0009+`, via `scripts/refresh-patches.*`).**
* 0009: the crate.
* 0010: `mullvad-daemon/src/device/{mod.rs,service.rs}`, new `device/share.rs`, `tunnel.rs`.
* 0011: `lib.rs` (`DaemonCommand`, login and factory-reset guards), `management_interface.rs`, `mullvad-management-interface/proto/management_interface.proto` and conversions.
* 0012: `mullvad-setup/src/main.rs`; check Burrow packaging uninstall hooks.
* Ship bundle enrolment and no-vault fail-closed behaviour first, then the vault.

**Phase 3, Burrow.**
* `crates/burrow-proto/proto/burrow.proto` and `src/convert.rs`.
* `crates/burrow-service/src/mullvad/{mod.rs,grpc.rs}` plus `share_ext.rs` (pattern of `mesh_ext.rs`); `driver.rs`; `server/` handlers with `RpcClass::Mutate` (status as `Read`, without the device id for read-only peers).
* `crates/burrow-core/src/orchestrator.rs`: a `BlockReason` for device share that waits for the user, with tailscaled stopped; `redact.rs` if new secret shapes appear.
* `crates/burrow-cli/src/main.rs`; `crates/burrow-ui/src/{commands.rs,forms.rs,state.rs,views/}`.
* Docs: new `docs/design/device-share.md`; update `service.md`, `cli.md`, `security/threat-model.md`.

**Phase 4, hardening:** TPM factor, Linux "follow" import, mixed-pair support if wanted, UEFI variable option.

## 8. Test plan (no real account)

**Fake API.** A local server (mockito or a small hyper app; `mullvad-api` already uses mockito) implementing `POST auth/v1/token`, `GET accounts/v1/accounts/me`, `GET|POST accounts/v1/devices`, `GET|DELETE accounts/v1/devices/{id}`, `PUT .../{id}/pubkey`. It records every call and injects `MAX_DEVICES_REACHED`, `DEVICE_NOT_FOUND`, `PUBKEY_IN_USE`, timeouts and "applied but response dropped". Point a daemon built with the `api-override` feature at it using `MULLVAD_API_ADDR`, `MULLVAD_API_HOST`, `MULLVAD_API_DISABLE_TLS`, with a temporary `MULLVAD_SETTINGS_DIR`. Run only in an isolated VM or network namespace, never on this host beside the live VPN. Use an obviously fake account number.

**Global invariant asserted in every scenario:** zero `POST /devices` from a shared install, and no `DELETE` of the shared device unless explicitly requested.

| Layer | Cases |
|---|---|
| Unit | Bundle and vault round trip; wrong passphrase, wrong factor, tamper, truncation, expiry, KDF caps; slot selection; rollback; placeholder SMBIOS values; byte-order fixtures; every reconcile row |
| Property and fuzz | Parsers; random crash points in rotation always end in a recoverable or blocked state |
| Daemon with fake API | Two settings directories (A, B) plus a shared vault directory and an injected factor provider: export, import, rotate on A, adopt on B with no API write; clone outside the vault gives `STALE`; takeover; revoke; crash after `PUT`; logout, factory reset and `remove-device` on a shared install; import at the five-device limit; account mismatch; import replacing B's own device; resume after hibernation; clock skew of several hours |
| Service and CLI | ACL for each RPC; no passphrase or account number in logs, errors or diagnostics; orchestrator blocks and stops tailscaled |
| Leak harness | All blocked states in the Linux namespace harness: no traffic on the physical interface beyond permitted endpoints |
| Hardware (manual) | Real dual boot: factor equality, ESP sync both directions, VM boot of the other partition blocks |

The factor-provider override must be compile-time test only, not an environment variable in release builds.

## Owner decisions (2026-11-29)

* OS pair: Windows + Linux.
* Setups to implement: both "drop-in on both OSes" and "stock app on one side".
* Mullvad confirmation: build without asking support. The feature must be documented as not approved by Mullvad; account risk is the owner's. The guardrails in section 2.1 still apply.

Still open: shared medium (which ESP or data partition) and disk encryption (BitLocker / LUKS) on the target machine.

## 9. Device lease (2026-11-30): one slot shared by installs that never run at once

The vault design above keeps one *key* in sync. The lease design keeps one *device id*
and lets each install hold its own key, taking the device over when it becomes active.
It needs no shared medium and no private key ever leaves an install, so it is now the
default; the vault stays as an optional later optimisation (no API call per switch).

### 9.1 Why it works

Mullvad counts devices, not keys. `PUT accounts/v1/devices/{id}/pubkey` replaces the key
of an existing device without using a slot. Upstream daemons already "take the key back"
when they find a different pubkey on their device (§1.2), so a stock install heals itself
after another install has taken the device: it fails three connection attempts, validates,
and rotates back. Burrow does the same thing on purpose and up front.

### 9.2 Cases

| Pair | How each side takes the device | Enrolment |
|---|---|---|
| **Same OS**: installed Mullvad app + burrow-vpnd | burrow-vpnd: lease take before each connect. Stock: its own validation after ~3 failed attempts (seconds) | One consented step: `burrow-service` reads device id and account number from the stock daemon's `GetDevice` (read-only RPC, held as `SecretString`, never logged or stored outside burrow-vpnd's `device.json`) and calls `AdoptDevice` on burrow-vpnd |
| **Dual boot**: burrow-vpnd on both OSes | Each: lease take before each connect | Export a small bundle on OS 1 (device id + machine-factor hashes; **no key, no account number**), import on OS 2 and type the account number |
| **Dual boot**: stock on one OS, burrow-vpnd on the other | burrow-vpnd: lease take. Stock: self-heal as above | As the row above, but the device id comes from the stock side's `mullvad account get` output, typed in |
| Two machines | **Refused**: machine binding (SMBIOS factors, §2.2) must match on every take | — |

The same-OS case also relies on the runtime arbiter
([`side-by-side.md`](side-by-side.md) §3): burrow-vpnd never connects while the installed
app is connecting or connected, so the two never use the device at the same time.

### 9.3 Lease take (burrow-vpnd, `TakeDeviceLease`)

1. Lease record present and machine factors match (checked by `burrow-service`, which
   holds the enrolled factor hashes; mismatch ⇒ `WRONG_MACHINE`, block, no API call).
2. `GET devices/{id}`. `DEVICE_NOT_FOUND` ⇒ `REVOKED`, block.
3. Server pubkey == local pubkey ⇒ nothing to do.
4. Otherwise generate a key, `PUT …/pubkey`, persist, connect. Relays can take a short
   while to learn a new key; the normal connect retries cover it.

### 9.4 Guards (lease mode)

* Never `POST /devices` (no login, no new device), never `DELETE` the device unless the
  user runs `leave --remove-device`.
* Timed key rotation off; every take is a fresh key anyway.
* Logout, factory reset and uninstall leave locally only (patch 0009 guards).
* **Concurrent-use tripwire:** if the device is taken away *while this install is
  connected* (handshakes stop, validation finds a foreign key) more than twice in 24 h,
  stop re-taking and block `STALE`: two installs are fighting, which dual boot cannot
  cause. The stock app's own 30-day rotation causes at most one such event a month.
* `AdoptDevice` replaces this install's own previous device only with
  `confirm_remove_current_device`, which frees that slot.

### 9.5 Costs and limits

* One key rotation per switch of the active install, plus a few seconds of failed
  attempts on the stock side when it comes back.
* Both installs are linkable as one device (as with any sharing).
* Not approved by Mullvad (see the policy notice below); the owner accepted the risk.

## Implementation status & policy notice

> **Policy notice:** Sharing one Mullvad device between OS installs is **not approved by Mullvad**. Account and device risk is the owner's; the guardrails in section 2.1 (hardware binding, no auto-register, no auto-rotate on unexplained mismatch, local-only transfer) are enforced by the core library.

* **Core library (`crates/burrow-core/src/device_share/`, `crates/burrow-winsys/src/smbios.rs`):** implemented in Burrow's core crate rather than a separate fork crate.
* **TPM 2.0:** out of scope for phase 1; `hwid::TpmFactorProvider` (`NoTpmProvider`) and `FactorKind::TpmHmac` provide the typed extension point for phase 4.
* **Device lease (§9) in the daemon:** fork patch `0013` (`mullvad-daemon: device lease`).
  `device-share.json` holds `{version: 1, mode: "lease", device_id, created, takeovers[], state}`
  (no account number, no key; atomic temp+rename; unknown mode/version or corrupt ⇒ `CORRUPT`,
  guards on, tunnel blocked). RPCs: `AdoptDevice`, `TakeDeviceLease`; `GetDeviceShareStatus`,
  `TakeoverDeviceShare` (clears `STALE` for the expected id, then takes) and `LeaveDeviceShare`
  (local leave; server delete only with `remove_device_from_account`) now work in lease mode.
  `DeviceShareStatus` gained `mode = 6`, `recent_takeovers = 7`. Pure logic and tests:
  `mullvad-types/src/device_lease.rs`. Machine-factor checks (§9.3 step 1) stay in `burrow-service`.
* **Pending:** vault-mode daemon support (`Export`/`ImportDeviceShare` still unimplemented),
  `burrow.v1` service RPCs, CLI, and UI integration.
