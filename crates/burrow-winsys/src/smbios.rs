#![allow(unsafe_code)]

use std::io;
use std::ptr;

/// Provider signature `'RSMB'` (`0x5253_4D42`) for `GetSystemFirmwareTable`.
const RSMB_PROVIDER: u32 = u32::from_be_bytes(*b"RSMB");

/// Size of Windows `RawSMBIOSData` header before `SMBOSTableData`.
const RAW_SMBIOS_HEADER_LEN: usize = 8;

/// Hard upper bound on the raw SMBIOS firmware table (4 MiB).
pub const MAX_RAW_SMBIOS_BYTES: usize = 4 * 1024 * 1024;

#[link(name = "kernel32")]
unsafe extern "system" {
    fn GetSystemFirmwareTable(
        firmware_table_provider_signature: u32,
        firmware_table_id: u32,
        p_firmware_table_buffer: *mut u8,
        buffer_size: u32,
    ) -> u32;
}

/// Raw SMBIOS table bytes and header metadata returned by Windows
/// `GetSystemFirmwareTable('RSMB', 0, ...)`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RawSmbiosData {
    pub major_version: u8,
    pub minor_version: u8,
    pub dmi_revision: u8,
    pub table: Vec<u8>,
}

/// Reads the raw SMBIOS structure table from Windows firmware via
/// `GetSystemFirmwareTable('RSMB', 0, ...)`.
pub fn read_raw_smbios() -> io::Result<RawSmbiosData> {
    // SAFETY: Passing a null buffer with size 0 is the documented query mode
    // for GetSystemFirmwareTable; it writes nothing and returns the required
    // byte count (or 0 on failure).
    let needed = unsafe { GetSystemFirmwareTable(RSMB_PROVIDER, 0, ptr::null_mut(), 0) };
    if needed == 0 {
        return Err(io::Error::last_os_error());
    }
    let needed_usize = usize::try_from(needed)
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "SMBIOS size overflow"))?;
    if !(RAW_SMBIOS_HEADER_LEN..=MAX_RAW_SMBIOS_BYTES).contains(&needed_usize) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "SMBIOS firmware table size out of bounds",
        ));
    }

    let mut buf = vec![0u8; needed_usize];
    // SAFETY: `buf` is a valid, uniquely owned mutable allocation of `needed`
    // bytes (`buf.len() == needed_usize`), alive for the duration of the call.
    let written = unsafe { GetSystemFirmwareTable(RSMB_PROVIDER, 0, buf.as_mut_ptr(), needed) };
    if written == 0 {
        return Err(io::Error::last_os_error());
    }
    let written_usize = usize::try_from(written)
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "SMBIOS written size overflow"))?;
    if written_usize > buf.len() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "SMBIOS firmware table exceeded allocated buffer",
        ));
    }

    parse_raw_smbios_header(&buf[..written_usize])
}

/// Parses a `RawSMBIOSData` buffer with strict bounds checks.
pub fn parse_raw_smbios_header(buf: &[u8]) -> io::Result<RawSmbiosData> {
    if buf.len() < RAW_SMBIOS_HEADER_LEN {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "RawSMBIOSData buffer shorter than 8-byte header",
        ));
    }
    let major_version = buf[1];
    let minor_version = buf[2];
    let dmi_revision = buf[3];
    let table_len = u32::from_le_bytes([buf[4], buf[5], buf[6], buf[7]]) as usize;
    if table_len > MAX_RAW_SMBIOS_BYTES {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "SMBIOS table length exceeds maximum",
        ));
    }
    let end = RAW_SMBIOS_HEADER_LEN
        .checked_add(table_len)
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "SMBIOS length overflow"))?;
    if end > buf.len() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "SMBIOS table length exceeds returned buffer",
        ));
    }
    Ok(RawSmbiosData {
        major_version,
        minor_version,
        dmi_revision,
        table: buf[RAW_SMBIOS_HEADER_LEN..end].to_vec(),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_valid_raw_smbios_header() {
        let mut buf = vec![0u8, 3, 4, 1];
        buf.extend_from_slice(&4u32.to_le_bytes());
        buf.extend_from_slice(&[127, 4, 0, 0]);
        let parsed = parse_raw_smbios_header(&buf).expect("valid header");
        assert_eq!(parsed.major_version, 3);
        assert_eq!(parsed.minor_version, 4);
        assert_eq!(parsed.dmi_revision, 1);
        assert_eq!(parsed.table, vec![127, 4, 0, 0]);
    }

    #[test]
    fn rejects_truncated_or_out_of_bounds_header() {
        assert!(parse_raw_smbios_header(&[0u8; 7]).is_err());

        let mut too_long = vec![0u8, 3, 0, 0];
        too_long.extend_from_slice(&100u32.to_le_bytes());
        too_long.extend_from_slice(&[1, 2, 3]);
        assert!(parse_raw_smbios_header(&too_long).is_err());

        let mut overflow = vec![0u8, 3, 0, 0];
        overflow.extend_from_slice(&u32::MAX.to_le_bytes());
        assert!(parse_raw_smbios_header(&overflow).is_err());
    }
}
