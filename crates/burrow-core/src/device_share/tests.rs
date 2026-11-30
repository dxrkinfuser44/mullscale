use std::collections::BTreeMap;
use std::fs;
use std::net::{Ipv4Addr, Ipv6Addr};

use ipnet::{Ipv4Net, Ipv6Net};
use tempfile::TempDir;

use super::bundle::{
    Argon2Params, BUNDLE_HEADER_LEN, BundlePayload, MAX_BUNDLE_BYTES, MAX_BUNDLE_TTL_SECS,
    MIN_ARGON2_M_KIB, open_bundle, seal_bundle,
};
use super::hwid::{
    FactorKind, HardwareFactor, HardwareFactorProvider, MAX_SMBIOS_TABLE_BYTES, NoTpmProvider,
    StaticHardwareProvider, TpmFactorProvider, enroll_factors, is_placeholder_serial,
    is_placeholder_uuid, parse_smbios_table, verify_factors,
};
use super::state::{
    BlockReason, LocalDeviceView, ServerDeviceView, ShareAction, ShareEvent, ShareMachine,
    ShareRecord, ShareState,
};
use super::vault::{
    FsVaultStore, MAX_VAULT_BYTES, NoVaultStore, PendingKey, VaultDeviceState, VaultRecord,
    VaultStore, open_vault_slot, seal_vault_slot,
};
use super::{
    DeviceRecord, DeviceShareError, Key32, PublicKey32, ShareId, ShareMode, TunnelAddresses,
    TunnelKeyRecord, VaultLocator, generate_share_passphrase, validate_share_passphrase,
};
use crate::redact::{REDACTED, SecretString};

fn test_params() -> Argon2Params {
    Argon2Params {
        m_kib: MIN_ARGON2_M_KIB,
        t_cost: 2,
        p_cost: 1,
    }
}

#[test]
fn generated_share_passphrase_is_valid_and_secret() {
    let phrase = generate_share_passphrase().expect("secure random source");
    let value = phrase.expose_secret();
    assert_eq!(value.split_whitespace().count(), 12);
    assert!(validate_share_passphrase(value).is_ok());
    assert!(!format!("{phrase:?}").contains(value));
}

#[test]
fn share_passphrase_rejects_noncanonical_or_short_input() {
    for phrase in [
        "secret",
        "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about ",
        "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon",
    ] {
        assert!(validate_share_passphrase(phrase).is_err());
    }
}

fn test_addresses() -> TunnelAddresses {
    TunnelAddresses {
        ipv4: Ipv4Net::new(Ipv4Addr::new(10, 64, 0, 2), 32).expect("valid v4"),
        ipv6: Some(
            Ipv6Net::new(
                Ipv6Addr::new(0xfc00, 0xbbbb, 0xbbbb, 0xbb01, 0, 0, 0, 2),
                128,
            )
            .expect("valid v6"),
        ),
    }
}

fn test_key_record(seed: u8, created_at: i64) -> TunnelKeyRecord {
    TunnelKeyRecord {
        private_key: Key32::from_bytes([seed; 32]),
        public_key: PublicKey32::from_bytes([seed.wrapping_add(100); 32]),
        addresses: test_addresses(),
        created_at,
    }
}

fn test_factors() -> Vec<HardwareFactor> {
    vec![
        HardwareFactor::new(FactorKind::SmbiosSystemUuid, vec![0x11; 16]),
        HardwareFactor::new(FactorKind::SmbiosSystemSerial, b"SYS-998877".to_vec()),
        HardwareFactor::new(FactorKind::SmbiosBaseboardSerial, b"BRD-112233".to_vec()),
    ]
}

fn build_smbios_struct(struct_type: u8, formatted: &[u8], strings: &[&[u8]]) -> Vec<u8> {
    let mut out = Vec::new();
    let total_len = 4 + formatted.len();
    out.push(struct_type);
    out.push(u8::try_from(total_len).expect("len fits u8"));
    out.extend_from_slice(&0x0001u16.to_le_bytes());
    out.extend_from_slice(formatted);
    if strings.is_empty() {
        out.extend_from_slice(&[0, 0]);
    } else {
        for s in strings {
            out.extend_from_slice(s);
            out.push(0);
        }
        out.push(0);
    }
    out
}

fn build_type1(serial_idx: u8, uuid: [u8; 16], strings: &[&[u8]]) -> Vec<u8> {
    let mut formatted = vec![0u8; 20];
    formatted[3] = serial_idx; // offset 7 in full struct (4 + 3)
    formatted[4..20].copy_from_slice(&uuid); // offset 8..24
    build_smbios_struct(1, &formatted, strings)
}

fn build_type2(serial_idx: u8, strings: &[&[u8]]) -> Vec<u8> {
    let mut formatted = vec![0u8; 4];
    formatted[3] = serial_idx; // offset 7 in full struct (4 + 3)
    build_smbios_struct(2, &formatted, strings)
}

fn build_type127() -> Vec<u8> {
    build_smbios_struct(127, &[], &[])
}

#[derive(Default)]
struct InMemoryVault {
    slots: BTreeMap<ShareId, Vec<(u64, Vec<u8>)>>,
    fail_reads: Option<DeviceShareError>,
    fail_writes: bool,
}

impl VaultStore for InMemoryVault {
    fn read_latest(
        &self,
        share_id: ShareId,
        expected_device_id: &str,
        k_share: &Key32,
        tpm_hmac: Option<&[u8]>,
        min_generation: u64,
    ) -> Result<(u64, VaultRecord), DeviceShareError> {
        if let Some(err) = &self.fail_reads {
            return Err(match err {
                DeviceShareError::VaultNotFound => DeviceShareError::VaultNotFound,
                DeviceShareError::VaultCorrupt => DeviceShareError::VaultCorrupt,
                DeviceShareError::VaultRollbackDetected => DeviceShareError::VaultRollbackDetected,
                DeviceShareError::VaultIo(s) => DeviceShareError::VaultIo(s.clone()),
                _ => DeviceShareError::VaultCorrupt,
            });
        }
        let Some(entries) = self.slots.get(&share_id) else {
            return Err(DeviceShareError::VaultNotFound);
        };
        let Some((seq, bytes)) = entries.last() else {
            return Err(DeviceShareError::VaultNotFound);
        };
        let (meta, rec) = open_vault_slot(bytes, share_id, k_share, tpm_hmac)?;
        if rec.device_id != expected_device_id {
            return Err(DeviceShareError::VaultIdentityMismatch);
        }
        if rec.generation < min_generation {
            return Err(DeviceShareError::VaultRollbackDetected);
        }
        assert_eq!(meta.sequence, *seq);
        Ok((meta.sequence, rec))
    }

    fn write_next(
        &mut self,
        share_id: ShareId,
        k_share: &Key32,
        tpm_hmac: Option<&[u8]>,
        record: &VaultRecord,
    ) -> Result<u64, DeviceShareError> {
        if self.fail_writes {
            return Err(DeviceShareError::VaultIo("injected write failure".into()));
        }
        let entries = self.slots.entry(share_id).or_default();
        let next_seq = entries.last().map_or(1, |(s, _)| s + 1);
        let sealed = seal_vault_slot(share_id, next_seq, k_share, tpm_hmac, record)?;
        entries.push((next_seq, sealed));
        Ok(next_seq)
    }
}

#[test]
fn smbios_parses_valid_and_rejects_placeholders() {
    let uuid = [1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16];
    let mut table = Vec::new();
    table.extend_from_slice(&build_type1(1, uuid, &[b"SYS-12345"]));
    table.extend_from_slice(&build_type2(1, &[b"BRD-67890"]));
    table.extend_from_slice(&build_type127());

    let parsed = parse_smbios_table(&table).expect("valid smbios");
    assert_eq!(parsed.system_uuid, Some(uuid));
    assert_eq!(parsed.system_serial.as_deref(), Some("SYS-12345"));
    assert_eq!(parsed.baseboard_serial.as_deref(), Some("BRD-67890"));

    // Placeholders are filtered out.
    let mut ph_table = Vec::new();
    ph_table.extend_from_slice(&build_type1(1, [0u8; 16], &[b"To be filled by O.E.M."]));
    ph_table.extend_from_slice(&build_type2(1, &[b"Default string"]));
    ph_table.extend_from_slice(&build_type127());

    let ph_parsed = parse_smbios_table(&ph_table).expect("placeholder table parses");
    assert_eq!(ph_parsed.system_uuid, None);
    assert_eq!(ph_parsed.system_serial, None);
    assert_eq!(ph_parsed.baseboard_serial, None);
    assert!(ph_parsed.into_factors().is_empty());

    assert!(is_placeholder_uuid(&[0x00; 16]));
    assert!(is_placeholder_uuid(&[0xFF; 16]));
    assert!(!is_placeholder_uuid(&uuid));
    for bad in [
        "",
        "   ",
        "To be filled by O.E.M.",
        "default string",
        "Not Specified",
        "N/A",
        "00000000",
        "FFFFFFFF",
        "123456789",
        "bad\x01serial",
    ] {
        assert!(is_placeholder_serial(bad), "expected placeholder: {bad}");
    }
    assert!(!is_placeholder_serial("5CD1234XYZ"));
}

#[test]
fn smbios_rejects_hostile_and_truncated_tables() {
    // Truncated header
    assert_eq!(
        parse_smbios_table(&[1, 8, 0]),
        Err(DeviceShareError::MalformedSmbios)
    );
    // Formatted length < 4
    assert_eq!(
        parse_smbios_table(&[1, 3, 0, 0, 0, 0]),
        Err(DeviceShareError::MalformedSmbios)
    );
    // Formatted length exceeds buffer
    assert_eq!(
        parse_smbios_table(&[1, 24, 0, 0, 0, 0]),
        Err(DeviceShareError::MalformedSmbios)
    );
    // Unterminated string-set (no double NUL)
    assert_eq!(
        parse_smbios_table(&[1, 4, 0, 0, b'a', b'b', 0]),
        Err(DeviceShareError::MalformedSmbios)
    );
    // Oversized table
    let huge = vec![0u8; MAX_SMBIOS_TABLE_BYTES + 1];
    assert_eq!(
        parse_smbios_table(&huge),
        Err(DeviceShareError::SizeLimitExceeded)
    );
}

#[test]
fn hardware_factor_enrolment_and_verification() {
    let k_share = Key32::from_bytes([0x42; 32]);
    let factors = test_factors();

    assert_eq!(
        enroll_factors(&k_share, &[]),
        Err(DeviceShareError::NoValidHardwareFactor)
    );

    let enrolled = enroll_factors(&k_share, &factors).expect("enrol");
    assert_eq!(enrolled.len(), 3);
    verify_factors(&k_share, &enrolled, &factors).expect("verify");

    // Missing one enrolled factor must fail.
    assert_eq!(
        verify_factors(&k_share, &enrolled, &factors[..2]),
        Err(DeviceShareError::WrongMachine)
    );

    // Altered factor must fail.
    let mut altered = factors.clone();
    altered[1] = HardwareFactor::new(FactorKind::SmbiosSystemSerial, b"OTHER".to_vec());
    assert_eq!(
        verify_factors(&k_share, &enrolled, &altered),
        Err(DeviceShareError::WrongMachine)
    );

    // Wrong key must fail.
    let other_key = Key32::from_bytes([0x99; 32]);
    assert_eq!(
        verify_factors(&other_key, &enrolled, &factors),
        Err(DeviceShareError::WrongMachine)
    );

    // TPM extension point defaults to None; StaticHardwareProvider works.
    assert_eq!(NoTpmProvider.endorsement_hmac(b"salt").expect("ok"), None);
    let provider = StaticHardwareProvider::new(factors);
    assert_eq!(provider.collect_factors().expect("collect").len(), 3);
}

#[test]
fn bundle_round_trip_and_failure_modes() {
    let k_share = Key32::from_bytes([0xAA; 32]);
    let factors = test_factors();
    let enrolled = enroll_factors(&k_share, &factors).expect("enrol");
    let share_id = ShareId::from_bytes([0x12; 16]);
    let passphrase = SecretString::new("correct-horse-battery-staple-six-words".to_owned());

    let payload = BundlePayload {
        share_id,
        created_at: 1_700_000_000,
        expires_at: 1_700_003_600,
        mode: ShareMode::DropInPair,
        device: DeviceRecord {
            id: "dev-123".to_owned(),
            name: "Happy Seagull".to_owned(),
            wg_data: test_key_record(7, 1_700_000_000),
            hijack_dns: true,
            created_at: 1_699_000_000,
        },
        key_generation: 1,
        k_share: k_share.clone(),
        enrolled_factors: enrolled,
        vault_locator: Some(VaultLocator {
            gpt_partuuid: "11111111-2222-3333-4444-555555555555".to_owned(),
            rel_path: "EFI/Burrow".to_owned(),
        }),
    };

    // Debug output must never leak secrets.
    let dbg_str = format!("{payload:?}");
    assert!(dbg_str.contains(REDACTED));
    assert!(!dbg_str.contains(&format!("{:02x}", 0xAA)));

    let sealed = seal_bundle(&payload, &passphrase, &factors, test_params()).expect("seal");
    let opened = open_bundle(&sealed, &passphrase, &factors, 1_700_001_000).expect("open");
    assert_eq!(opened, payload);

    // Wrong passphrase -> BundleAuthFailed.
    let bad_pass = SecretString::new("wrong-passphrase".to_owned());
    assert_eq!(
        open_bundle(&sealed, &bad_pass, &factors, 1_700_001_000),
        Err(DeviceShareError::BundleAuthFailed)
    );

    // Wrong machine -> indistinguishable BundleAuthFailed.
    let mut wrong_factors = factors.clone();
    wrong_factors[0] = HardwareFactor::new(FactorKind::SmbiosSystemUuid, vec![0x22; 16]);
    assert_eq!(
        open_bundle(&sealed, &passphrase, &wrong_factors, 1_700_001_000),
        Err(DeviceShareError::BundleAuthFailed)
    );

    // Tampered header (AAD) -> BundleAuthFailed.
    let mut tampered_header = sealed.clone();
    tampered_header[25] ^= 0x01;
    assert_eq!(
        open_bundle(&tampered_header, &passphrase, &factors, 1_700_001_000),
        Err(DeviceShareError::BundleAuthFailed)
    );

    // Tampered ciphertext -> BundleAuthFailed.
    let mut tampered_ct = sealed.clone();
    let last = tampered_ct.len() - 1;
    tampered_ct[last] ^= 0x80;
    assert_eq!(
        open_bundle(&tampered_ct, &passphrase, &factors, 1_700_001_000),
        Err(DeviceShareError::BundleAuthFailed)
    );

    // Truncated -> InvalidFormat or BundleAuthFailed.
    assert!(
        open_bundle(
            &sealed[..BUNDLE_HEADER_LEN],
            &passphrase,
            &factors,
            1_700_001_000
        )
        .is_err()
    );
    assert!(
        open_bundle(
            &sealed[..sealed.len() - 1],
            &passphrase,
            &factors,
            1_700_001_000
        )
        .is_err()
    );

    // Expired -> BundleExpired.
    assert_eq!(
        open_bundle(&sealed, &passphrase, &factors, 1_700_003_601),
        Err(DeviceShareError::BundleExpired)
    );

    // Oversized -> SizeLimitExceeded.
    let oversized = vec![0u8; MAX_BUNDLE_BYTES + 1];
    assert_eq!(
        open_bundle(&oversized, &passphrase, &factors, 1_700_001_000),
        Err(DeviceShareError::SizeLimitExceeded)
    );

    // KDF params out of bounds.
    let mut bad_params_bundle = sealed.clone();
    bad_params_bundle[10..14].copy_from_slice(&1024u32.to_le_bytes()); // below floor
    assert_eq!(
        open_bundle(&bad_params_bundle, &passphrase, &factors, 1_700_001_000),
        Err(DeviceShareError::KdfParamsOutOfBounds)
    );

    // TTL > 24h refused at seal.
    let mut long_ttl = payload;
    long_ttl.expires_at = long_ttl.created_at + MAX_BUNDLE_TTL_SECS + 1;
    assert_eq!(
        seal_bundle(&long_ttl, &passphrase, &factors, test_params()),
        Err(DeviceShareError::BundleTtlExceeded)
    );
}

#[test]
fn fs_vault_atomic_slots_rollback_and_tamper() {
    let dir = TempDir::new().expect("tempdir");
    let mut store = FsVaultStore::new(dir.path().to_path_buf());
    let share_id = ShareId::from_bytes([0x33; 16]);
    let k_share = Key32::from_bytes([0x55; 32]);

    let rec1 = VaultRecord {
        state: VaultDeviceState::Active,
        generation: 1,
        current: test_key_record(1, 100),
        pending: None,
        device_id: "dev-1".to_owned(),
        writer: [0xA1; 16],
    };
    let seq1 = store
        .write_next(share_id, &k_share, None, &rec1)
        .expect("write1");
    assert_eq!(seq1, 1);

    let rec2 = VaultRecord {
        generation: 2,
        current: test_key_record(2, 200),
        ..rec1.clone()
    };
    let seq2 = store
        .write_next(share_id, &k_share, None, &rec2)
        .expect("write2");
    assert_eq!(seq2, 2);

    let (read_seq, read_rec) = store
        .read_latest(share_id, "dev-1", &k_share, None, 1)
        .expect("read2");
    assert_eq!(read_seq, 2);
    assert_eq!(read_rec.generation, 2);

    // Rollback detection: min_generation = 3 rejects generation 2.
    assert_eq!(
        store.read_latest(share_id, "dev-1", &k_share, None, 3),
        Err(DeviceShareError::VaultRollbackDetected)
    );

    // Corrupting slot B falls back to authentic slot A (generation 1).
    let slot_b = dir.path().join(format!("share-{}.b", share_id.to_hex()));
    fs::write(&slot_b, b"corrupt-slot-b").expect("corrupt b");
    let (fallback_seq, fallback_rec) = store
        .read_latest(share_id, "dev-1", &k_share, None, 1)
        .expect("fallback a");
    assert_eq!(fallback_seq, 1);
    assert_eq!(fallback_rec.generation, 1);

    // Corrupting slot A as well fails closed with VaultCorrupt.
    let slot_a = dir.path().join(format!("share-{}.a", share_id.to_hex()));
    fs::write(&slot_a, vec![0u8; 10]).expect("corrupt a");
    assert_eq!(
        store.read_latest(share_id, "dev-1", &k_share, None, 1),
        Err(DeviceShareError::VaultCorrupt)
    );

    // Oversized vault slot rejected.
    fs::write(&slot_a, vec![0u8; MAX_VAULT_BYTES + 1]).expect("oversize a");
    assert_eq!(
        store.read_latest(share_id, "dev-1", &k_share, None, 1),
        Err(DeviceShareError::SizeLimitExceeded)
    );
}

fn make_share_record(mode: ShareMode, with_vault: bool) -> ShareRecord {
    let k_share = Key32::from_bytes([0x77; 32]);
    let factors = test_factors();
    let enrolled = enroll_factors(&k_share, &factors).expect("enrol");
    ShareRecord {
        share_id: ShareId::from_bytes([0x44; 16]),
        mode,
        device_id: "dev-shared".to_owned(),
        device_name: "Happy Seagull".to_owned(),
        k_share,
        enrolled_factors: enrolled,
        vault_locator: with_vault.then(|| VaultLocator {
            gpt_partuuid: "11111111-2222-3333-4444-555555555555".to_owned(),
            rel_path: "EFI/Burrow".to_owned(),
        }),
        highest_generation: 1,
        writer_id: [0xB2; 16],
    }
}

#[test]
fn state_machine_unshared_and_corrupt_and_wrong_machine() {
    let mut vault = InMemoryVault::default();

    // Unshared allows connect and login.
    let mut unshared = ShareMachine::new_unshared();
    assert_eq!(unshared.state(), ShareState::NotShared);
    assert!(
        unshared
            .handle(ShareEvent::LoginAttempted, &mut vault)
            .is_empty()
    );
    assert_eq!(
        unshared.handle(
            ShareEvent::StartupOrResume {
                factors: test_factors(),
                local: None
            },
            &mut vault
        ),
        vec![ShareAction::AllowConnect]
    );

    // Corrupt record blocks everything and refuses login.
    let mut corrupt = ShareMachine::corrupt();
    assert!(corrupt.state().is_blocked());
    assert!(!corrupt.state().allows_tunnel());
    assert_eq!(
        corrupt.handle(ShareEvent::LoginAttempted, &mut vault),
        vec![ShareAction::RefuseLogin]
    );
    assert!(matches!(
        corrupt.handle(
            ShareEvent::StartupOrResume {
                factors: test_factors(),
                local: None
            },
            &mut vault
        )[0],
        ShareAction::Block {
            reason: BlockReason::Corrupt,
            ..
        }
    ));

    // Wrong machine blocks.
    let rec = make_share_record(ShareMode::DropInPair, true);
    let mut wrong = ShareMachine::from_record(rec);
    let mut bad_factors = test_factors();
    bad_factors[0] = HardwareFactor::new(FactorKind::SmbiosSystemUuid, vec![0x99; 16]);
    let actions = wrong.handle(
        ShareEvent::StartupOrResume {
            factors: bad_factors,
            local: None,
        },
        &mut vault,
    );
    assert_eq!(wrong.state(), ShareState::WrongMachine);
    assert!(!wrong.state().allows_tunnel());
    assert!(matches!(
        actions[0],
        ShareAction::Block {
            reason: BlockReason::WrongMachine,
            ..
        }
    ));
}

#[test]
fn state_machine_drop_in_rotation_reconcile_takeover_and_leave() {
    let rec = make_share_record(ShareMode::DropInPair, true);
    let mut vault = InMemoryVault::default();
    let k1 = test_key_record(1, 100);
    let k2 = test_key_record(2, 200);
    let k3 = test_key_record(3, 300);

    vault
        .write_next(
            rec.share_id,
            &rec.k_share,
            None,
            &VaultRecord {
                state: VaultDeviceState::Active,
                generation: 2,
                current: k2.clone(),
                pending: None,
                device_id: rec.device_id.clone(),
                writer: [0xC1; 16],
            },
        )
        .expect("seed vault");

    let mut sm = ShareMachine::from_record(rec.clone());
    // Startup sees generation 2 in vault while local has generation 1 -> adopts k2 without API call.
    let actions = sm.handle(
        ShareEvent::StartupOrResume {
            factors: test_factors(),
            local: Some(LocalDeviceView {
                device_id: rec.device_id.clone(),
                pubkey: Some(k1.public_key),
                generation: 1,
            }),
        },
        &mut vault,
    );
    assert_eq!(sm.state(), ShareState::Healthy);
    assert_eq!(
        actions,
        vec![
            ShareAction::AdoptKey {
                record: k2.clone(),
                generation: 2
            },
            ShareAction::AllowConnect
        ]
    );

    // Login, logout, remove-device never register or delete shared device.
    assert_eq!(
        sm.handle(ShareEvent::LoginAttempted, &mut vault),
        vec![ShareAction::RefuseLogin]
    );
    assert_eq!(
        sm.handle(ShareEvent::SystemRemoveDevice, &mut vault),
        vec![ShareAction::SkipServerDelete]
    );

    // Write-ahead rotation: if vault write fails, API is not called.
    vault.fail_writes = true;
    let rot_fail = sm.handle(
        ShareEvent::RotateRequested {
            new_key: k3.clone(),
            now_unix_secs: 300,
            timed: true,
        },
        &mut vault,
    );
    assert!(matches!(rot_fail[0], ShareAction::RefuseRotation { .. }));
    vault.fail_writes = false;

    // Successful write-ahead rotation.
    let rot_ok = sm.handle(
        ShareEvent::RotateRequested {
            new_key: k3.clone(),
            now_unix_secs: 300,
            timed: true,
        },
        &mut vault,
    );
    assert_eq!(
        rot_ok,
        vec![ShareAction::ExecuteServerRotation {
            device_id: rec.device_id.clone(),
            public_key: k3.public_key,
        }]
    );
    let done = sm.handle(ShareEvent::RotationApiSucceeded, &mut vault);
    assert_eq!(
        done,
        vec![
            ShareAction::AdoptKey {
                record: k3.clone(),
                generation: 3
            },
            ShareAction::AllowConnect
        ]
    );

    // A second rotation must not replace a write-ahead key whose server
    // outcome is still unknown.
    let k4 = test_key_record(4, 400);
    let (_, mut vrec) = vault
        .read_latest(
            rec.share_id,
            &rec.device_id,
            &rec.k_share,
            None,
            rec.highest_generation,
        )
        .expect("read vault before seeding pending key");
    vrec.pending = Some(PendingKey {
        private_key: k4.private_key.clone(),
        public_key: k4.public_key,
        started_at: 400,
    });
    vault
        .write_next(rec.share_id, &rec.k_share, None, &vrec)
        .expect("seed unresolved pending key");

    let k5 = test_key_record(5, 500);
    assert!(matches!(
        sm.handle(
            ShareEvent::RotateRequested {
                new_key: k5,
                now_unix_secs: 500,
                timed: true,
            },
            &mut vault,
        )
        .as_slice(),
        [ShareAction::RefuseRotation { .. }]
    ));
    let (_, after_refusal) = vault
        .read_latest(
            rec.share_id,
            &rec.device_id,
            &rec.k_share,
            None,
            rec.highest_generation,
        )
        .expect("read vault after refusing second rotation");
    assert_eq!(
        after_refusal
            .pending
            .as_ref()
            .map(|pending| pending.public_key),
        Some(k4.public_key)
    );

    // Unexplained pubkey mismatch on server -> Stale (blocks, never rotates!).
    let stranger = PublicKey32::from_bytes([0xFE; 32]);
    let stale_actions = sm.handle(
        ShareEvent::ValidateAgainstServer {
            local_pubkey: Some(k3.public_key),
            server: ServerDeviceView::Found { pubkey: stranger },
        },
        &mut vault,
    );
    assert_eq!(sm.state(), ShareState::Stale);
    assert!(!sm.state().allows_tunnel());
    assert!(matches!(
        stale_actions[0],
        ShareAction::Block {
            reason: BlockReason::Stale {
                stock_companion: false
            },
            ..
        }
    ));

    // Explicit takeover recovers from Stale on the same device id.
    let k6 = test_key_record(6, 600);
    vault.fail_writes = true;
    assert!(matches!(
        sm.handle(
            ShareEvent::TakeoverConfirmed {
                expected_device_id: rec.device_id.clone(),
                factors: test_factors(),
                new_key: k6.clone(),
                now_unix_secs: 600,
                server: ServerDeviceView::Found { pubkey: stranger },
            },
            &mut vault,
        )
        .as_slice(),
        [ShareAction::RefuseRotation { .. }]
    ));
    vault.fail_writes = false;
    let take_actions = sm.handle(
        ShareEvent::TakeoverConfirmed {
            expected_device_id: rec.device_id.clone(),
            factors: test_factors(),
            new_key: k6.clone(),
            now_unix_secs: 600,
            server: ServerDeviceView::Found { pubkey: stranger },
        },
        &mut vault,
    );
    assert_eq!(
        take_actions,
        vec![ShareAction::ExecuteServerRotation {
            device_id: rec.device_id.clone(),
            public_key: k6.public_key,
        }]
    );
    sm.handle(ShareEvent::RotationApiSucceeded, &mut vault);
    assert_eq!(sm.state(), ShareState::Healthy);

    // Server DEVICE_NOT_FOUND -> Revoked.
    let rev_actions = sm.handle(
        ShareEvent::ValidateAgainstServer {
            local_pubkey: Some(k4.public_key),
            server: ServerDeviceView::NotFound,
        },
        &mut vault,
    );
    assert_eq!(sm.state(), ShareState::Revoked);
    assert!(rev_actions.contains(&ShareAction::MarkLocalRevoked));

    // Explicit leave without server delete.
    let leave_actions = sm.handle(
        ShareEvent::LeaveRequested {
            expected_device_id: rec.device_id,
            remove_device_from_account: false,
        },
        &mut vault,
    );
    assert_eq!(sm.state(), ShareState::NotShared);
    assert_eq!(
        leave_actions,
        vec![
            ShareAction::ClearShareRecord,
            ShareAction::LogoutLocalOnly,
            ShareAction::SkipServerDelete
        ]
    );
}

#[test]
fn state_machine_reconciles_pending_crash_and_stock_companion() {
    let rec = make_share_record(ShareMode::DropInPair, true);
    let mut vault = InMemoryVault::default();
    let k1 = test_key_record(1, 100);
    let k2 = test_key_record(2, 200);

    // Crash after PUT: vault has pending=k2, server has k2 -> commits k2.
    vault
        .write_next(
            rec.share_id,
            &rec.k_share,
            None,
            &VaultRecord {
                state: VaultDeviceState::Active,
                generation: 1,
                current: k1.clone(),
                pending: Some(PendingKey {
                    private_key: k2.private_key.clone(),
                    public_key: k2.public_key,
                    started_at: 200,
                }),
                device_id: rec.device_id.clone(),
                writer: rec.writer_id,
            },
        )
        .expect("seed pending");

    let mut sm = ShareMachine::from_record(rec.clone());
    sm.handle(
        ShareEvent::StartupOrResume {
            factors: test_factors(),
            local: Some(LocalDeviceView {
                device_id: rec.device_id.clone(),
                pubkey: Some(k1.public_key),
                generation: 1,
            }),
        },
        &mut vault,
    );
    let actions = sm.handle(
        ShareEvent::ValidateAgainstServer {
            local_pubkey: Some(k1.public_key),
            server: ServerDeviceView::Found {
                pubkey: k2.public_key,
            },
        },
        &mut vault,
    );
    assert_eq!(sm.state(), ShareState::Healthy);
    assert_eq!(
        actions,
        vec![
            ShareAction::AdoptKey {
                record: k2,
                generation: 2
            },
            ShareAction::AllowConnect
        ]
    );

    // StockCompanion mode: no timed rotation, and stock-side rotation blocks as Stale(stock_companion: true).
    let stock_rec = make_share_record(ShareMode::StockCompanion, false);
    let mut stock_sm = ShareMachine::from_record(stock_rec.clone());
    let mut no_vault = NoVaultStore;
    stock_sm.handle(
        ShareEvent::StartupOrResume {
            factors: test_factors(),
            local: Some(LocalDeviceView {
                device_id: stock_rec.device_id.clone(),
                pubkey: Some(k1.public_key),
                generation: 1,
            }),
        },
        &mut no_vault,
    );
    assert_eq!(stock_sm.state(), ShareState::NoVault);
    assert!(
        !stock_sm
            .state()
            .allows_timed_rotation(ShareMode::StockCompanion)
    );

    let stock_stale = stock_sm.handle(
        ShareEvent::ValidateAgainstServer {
            local_pubkey: Some(k1.public_key),
            server: ServerDeviceView::Found {
                pubkey: PublicKey32::from_bytes([0xDD; 32]),
            },
        },
        &mut no_vault,
    );
    assert_eq!(stock_sm.state(), ShareState::Stale);
    assert!(matches!(
        stock_stale[0],
        ShareAction::Block {
            reason: BlockReason::Stale {
                stock_companion: true
            },
            ..
        }
    ));
}

#[test]
fn a_corrupt_record_refuses_rotation() {
    use super::state::{ShareAction, ShareEvent, ShareMachine};

    let mut machine = ShareMachine::corrupt();
    let actions = machine.handle(
        ShareEvent::RotateRequested {
            new_key: super::TunnelKeyRecord {
                private_key: super::Key32::from_bytes([1; 32]),
                public_key: super::PublicKey32::from_bytes([2; 32]),
                addresses: super::TunnelAddresses {
                    ipv4: ipnet::Ipv4Net::default(),
                    ipv6: None,
                },
                created_at: 0,
            },
            now_unix_secs: 0,
            timed: false,
        },
        &mut super::vault::NoVaultStore,
    );
    assert!(matches!(
        actions.as_slice(),
        [ShareAction::RefuseRotation { .. }]
    ));
}
