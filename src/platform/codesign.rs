//! Direct Mach-O `LC_CODE_SIGNATURE` embedded entitlements reader.
//!
//! Replaces spawning `codesign -d --entitlements - --xml <app>` for every
//! installed macOS application bundle during App Storage attribution. Parses
//! thin (32/64-bit, little/big-endian) and universal/fat (32/64-bit) Mach-O
//! binaries via targeted `seek`/`read` calls without mapping the binary or
//! spawning a subprocess.

use std::fs::File;
use std::io::{Read, Seek, SeekFrom};
use std::path::{Path, PathBuf};

/// Maximum Mach-O load-commands table size we are willing to read (4 MiB).
const MAX_LOAD_CMDS_BYTES: usize = 4 * 1024 * 1024;
/// Maximum embedded code-signature SuperBlob size we are willing to read (8 MiB).
const MAX_CODESIG_BYTES: usize = 8 * 1024 * 1024;

// Mach-O magics
const MH_MAGIC_32: u32 = 0xfeed_face;
const MH_CIGAM_32: u32 = 0xcefa_edfe;
const MH_MAGIC_64: u32 = 0xfeed_facf;
const MH_CIGAM_64: u32 = 0xcffa_edfe;

// Universal / Fat Mach-O magics (always stored big-endian)
const FAT_MAGIC_32: u32 = 0xcafe_babe;
const FAT_MAGIC_64: u32 = 0xcafe_babf;

// CPU_TYPE_ARM64 = CPU_ARCH_ABI64 (0x0100_0000) | CPU_TYPE_ARM (12)
const CPU_TYPE_ARM64: u32 = 0x0100_000c;

// Load command & CodeSignature constants
const LC_CODE_SIGNATURE: u32 = 0x1d;
const CSMAGIC_EMBEDDED_SIGNATURE: u32 = 0xfade_0cc0;
const CSMAGIC_EMBEDDED_ENTITLEMENTS: u32 = 0xfade_7171;
const CSSLOT_ENTITLEMENTS: u32 = 5;
const CSSLOT_DER_ENTITLEMENTS: u32 = 7;

/// Outcome of reading embedded code-signature entitlements directly from disk.
#[derive(Debug, PartialEq, Eq)]
pub enum EntitlementsRead {
    /// Embedded XML entitlements plist extracted directly from `CSSLOT_ENTITLEMENTS`.
    Xml(Vec<u8>),
    /// Binary parsed cleanly and has no entitlements (unsigned or signed with no
    /// entitlements slots). No need to fall back to `codesign`.
    None,
    /// Executable could not be resolved as a Mach-O binary, or carries DER-only
    /// entitlements (`CSSLOT_DER_ENTITLEMENTS` without XML). Caller should fall
    /// back to the `codesign` subprocess.
    Unsupported,
}

/// Read embedded XML entitlements from either a macOS `.app` bundle directory
/// or a Mach-O executable file directly.
pub fn read_entitlements_xml(path: &Path) -> EntitlementsRead {
    let executable = if path.is_dir() {
        let Some(exec) = resolve_bundle_executable(path) else {
            return EntitlementsRead::Unsupported;
        };
        exec
    } else {
        path.to_path_buf()
    };

    let Ok(mut file) = File::open(&executable) else {
        return EntitlementsRead::Unsupported;
    };
    read_entitlements_from_reader(&mut file)
}

/// Resolve `<bundle>/Contents/Info.plist` → `CFBundleExecutable` →
/// `<bundle>/Contents/MacOS/<executable>`.
fn resolve_bundle_executable(bundle_path: &Path) -> Option<PathBuf> {
    let info_plist = bundle_path.join("Contents/Info.plist");
    let value = plist::Value::from_file(&info_plist).ok()?;
    let exec_name = value
        .as_dictionary()?
        .get("CFBundleExecutable")?
        .as_string()?;
    if exec_name.is_empty() {
        return None;
    }
    let candidate = bundle_path.join("Contents/MacOS").join(exec_name);
    candidate.is_file().then_some(candidate)
}

#[derive(Clone, Copy)]
enum Endian {
    Little,
    Big,
}

impl Endian {
    fn read_u32(self, bytes: &[u8]) -> u32 {
        let arr: [u8; 4] = bytes[..4].try_into().unwrap();
        match self {
            Endian::Little => u32::from_le_bytes(arr),
            Endian::Big => u32::from_be_bytes(arr),
        }
    }
}

fn read_u32_be(bytes: &[u8]) -> u32 {
    u32::from_be_bytes(bytes[..4].try_into().unwrap())
}

fn read_u64_be(bytes: &[u8]) -> u64 {
    u64::from_be_bytes(bytes[..8].try_into().unwrap())
}

/// Parse a Mach-O (thin or universal/fat) stream and extract embedded XML
/// entitlements from its `LC_CODE_SIGNATURE` SuperBlob.
pub fn read_entitlements_from_reader<R: Read + Seek>(reader: &mut R) -> EntitlementsRead {
    let Ok(file_len) = reader.seek(SeekFrom::End(0)) else {
        return EntitlementsRead::Unsupported;
    };
    if file_len < 28 || reader.seek(SeekFrom::Start(0)).is_err() {
        return EntitlementsRead::Unsupported;
    }
    let mut magic_bytes = [0u8; 4];
    if reader.read_exact(&mut magic_bytes).is_err() {
        return EntitlementsRead::Unsupported;
    }
    let magic_be = read_u32_be(&magic_bytes);

    let slice_offset = match magic_be {
        FAT_MAGIC_32 => match pick_fat_slice(reader, false, file_len) {
            Some(off) => off,
            None => return EntitlementsRead::Unsupported,
        },
        FAT_MAGIC_64 => match pick_fat_slice(reader, true, file_len) {
            Some(off) => off,
            None => return EntitlementsRead::Unsupported,
        },
        _ => 0,
    };

    read_thin_slice(reader, slice_offset, file_len)
}

fn pick_fat_slice<R: Read + Seek>(reader: &mut R, is_64: bool, file_len: u64) -> Option<u64> {
    let mut count_bytes = [0u8; 4];
    reader.read_exact(&mut count_bytes).ok()?;
    let nfat = read_u32_be(&count_bytes) as usize;
    if nfat == 0 || nfat > 64 {
        return None;
    }
    let entry_size = if is_64 { 32 } else { 20 };
    let mut buf = vec![0u8; nfat * entry_size];
    reader.read_exact(&mut buf).ok()?;

    let mut chosen: Option<u64> = None;
    for chunk in buf.chunks_exact(entry_size) {
        let cputype = read_u32_be(&chunk[0..4]);
        let offset = if is_64 {
            read_u64_be(&chunk[8..16])
        } else {
            u64::from(read_u32_be(&chunk[8..12]))
        };
        if offset >= file_len {
            continue;
        }
        if chosen.is_none() || cputype == CPU_TYPE_ARM64 {
            chosen = Some(offset);
            if cputype == CPU_TYPE_ARM64 {
                break;
            }
        }
    }
    chosen
}

fn read_thin_slice<R: Read + Seek>(
    reader: &mut R,
    slice_offset: u64,
    file_len: u64,
) -> EntitlementsRead {
    if reader.seek(SeekFrom::Start(slice_offset)).is_err() {
        return EntitlementsRead::Unsupported;
    }
    let mut hdr = [0u8; 28];
    if reader.read_exact(&mut hdr).is_err() {
        return EntitlementsRead::Unsupported;
    }
    let raw_le = u32::from_le_bytes(hdr[0..4].try_into().unwrap());
    let (endian, header_size) = match raw_le {
        MH_MAGIC_64 => (Endian::Little, 32u64),
        MH_MAGIC_32 => (Endian::Little, 28u64),
        MH_CIGAM_64 => (Endian::Big, 32u64),
        MH_CIGAM_32 => (Endian::Big, 28u64),
        _ => return EntitlementsRead::Unsupported,
    };

    let ncmds = endian.read_u32(&hdr[16..20]) as usize;
    let sizeofcmds = endian.read_u32(&hdr[20..24]) as usize;
    if sizeofcmds > MAX_LOAD_CMDS_BYTES {
        return EntitlementsRead::Unsupported;
    }
    let cmds_start = match slice_offset.checked_add(header_size) {
        Some(pos) if pos.saturating_add(sizeofcmds as u64) <= file_len => pos,
        _ => return EntitlementsRead::Unsupported,
    };
    if reader.seek(SeekFrom::Start(cmds_start)).is_err() {
        return EntitlementsRead::Unsupported;
    }

    let mut cmds = vec![0u8; sizeofcmds];
    if reader.read_exact(&mut cmds).is_err() {
        return EntitlementsRead::Unsupported;
    }

    let mut cursor = 0usize;
    let mut sig_loc: Option<(u32, u32)> = None;
    for _ in 0..ncmds {
        if cursor + 8 > cmds.len() {
            return EntitlementsRead::Unsupported;
        }
        let cmd = endian.read_u32(&cmds[cursor..cursor + 4]);
        let cmdsize = endian.read_u32(&cmds[cursor + 4..cursor + 8]) as usize;
        if cmdsize < 8 || cursor + cmdsize > cmds.len() {
            return EntitlementsRead::Unsupported;
        }
        if cmd == LC_CODE_SIGNATURE && cmdsize >= 16 {
            let dataoff = endian.read_u32(&cmds[cursor + 8..cursor + 12]);
            let datasize = endian.read_u32(&cmds[cursor + 12..cursor + 16]);
            sig_loc = Some((dataoff, datasize));
            break;
        }
        cursor += cmdsize;
    }

    let Some((dataoff, datasize)) = sig_loc else {
        // Valid Mach-O with no LC_CODE_SIGNATURE -> unsigned.
        return EntitlementsRead::None;
    };
    if datasize == 0 {
        return EntitlementsRead::None;
    }
    if (datasize as usize) > MAX_CODESIG_BYTES {
        return EntitlementsRead::Unsupported;
    }
    let sig_start = match slice_offset.checked_add(u64::from(dataoff)) {
        Some(pos) if pos.saturating_add(u64::from(datasize)) <= file_len => pos,
        _ => return EntitlementsRead::Unsupported,
    };
    if reader.seek(SeekFrom::Start(sig_start)).is_err() {
        return EntitlementsRead::Unsupported;
    }
    let mut blob = vec![0u8; datasize as usize];
    if reader.read_exact(&mut blob).is_err() {
        return EntitlementsRead::Unsupported;
    }

    parse_superblob(&blob)
}

fn parse_superblob(blob: &[u8]) -> EntitlementsRead {
    if blob.len() < 12 {
        return EntitlementsRead::Unsupported;
    }
    let magic = read_u32_be(&blob[0..4]);
    if magic != CSMAGIC_EMBEDDED_SIGNATURE {
        return EntitlementsRead::Unsupported;
    }
    let count = read_u32_be(&blob[8..12]) as usize;
    let index_end = match 12usize.checked_add(count.saturating_mul(8)) {
        Some(end) if end <= blob.len() => end,
        _ => return EntitlementsRead::Unsupported,
    };

    let mut has_der = false;
    for slot in blob[12..index_end].as_chunks::<8>().0 {
        let slot_type = read_u32_be(&slot[0..4]);
        let offset = read_u32_be(&slot[4..8]) as usize;
        if slot_type == CSSLOT_ENTITLEMENTS {
            if offset + 8 > blob.len() {
                return EntitlementsRead::Unsupported;
            }
            let sub_magic = read_u32_be(&blob[offset..offset + 4]);
            let sub_len = read_u32_be(&blob[offset + 4..offset + 8]) as usize;
            if sub_magic != CSMAGIC_EMBEDDED_ENTITLEMENTS
                || sub_len < 8
                || offset + sub_len > blob.len()
            {
                return EntitlementsRead::Unsupported;
            }
            return EntitlementsRead::Xml(blob[offset + 8..offset + sub_len].to_vec());
        }
        if slot_type == CSSLOT_DER_ENTITLEMENTS {
            has_der = true;
        }
    }

    if has_der {
        // DER-only entitlements without an XML slot: defer to `codesign`.
        EntitlementsRead::Unsupported
    } else {
        EntitlementsRead::None
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Cursor;

    fn build_synthetic_macho(xml: Option<&[u8]>, der_only: bool) -> Vec<u8> {
        let mut out = Vec::new();
        // 32-byte 64-bit little-endian Mach-O header
        out.extend_from_slice(&MH_MAGIC_64.to_le_bytes());
        out.extend_from_slice(&CPU_TYPE_ARM64.to_le_bytes()); // cputype
        out.extend_from_slice(&0u32.to_le_bytes()); // cpusubtype
        out.extend_from_slice(&2u32.to_le_bytes()); // MH_EXECUTE
        let has_sig = xml.is_some() || der_only;
        let ncmds: u32 = if has_sig { 1 } else { 0 };
        let sizeofcmds: u32 = if has_sig { 16 } else { 0 };
        out.extend_from_slice(&ncmds.to_le_bytes());
        out.extend_from_slice(&sizeofcmds.to_le_bytes());
        out.extend_from_slice(&0u32.to_le_bytes()); // flags
        out.extend_from_slice(&0u32.to_le_bytes()); // reserved

        if has_sig {
            let mut superblob = Vec::new();
            let slot_count: u32 = 1;
            let slot_off: u32 = 12 + 8;
            let (slot_type, sub_magic, payload): (u32, u32, &[u8]) = if let Some(xml) = xml {
                (CSSLOT_ENTITLEMENTS, CSMAGIC_EMBEDDED_ENTITLEMENTS, xml)
            } else {
                (CSSLOT_DER_ENTITLEMENTS, 0xfade_7172, b"\x30\x00")
            };
            let sub_len = (8 + payload.len()) as u32;
            let total_len = slot_off + sub_len;
            superblob.extend_from_slice(&CSMAGIC_EMBEDDED_SIGNATURE.to_be_bytes());
            superblob.extend_from_slice(&total_len.to_be_bytes());
            superblob.extend_from_slice(&slot_count.to_be_bytes());
            superblob.extend_from_slice(&slot_type.to_be_bytes());
            superblob.extend_from_slice(&slot_off.to_be_bytes());
            superblob.extend_from_slice(&sub_magic.to_be_bytes());
            superblob.extend_from_slice(&sub_len.to_be_bytes());
            superblob.extend_from_slice(payload);

            let dataoff: u32 = 32 + 16;
            let datasize: u32 = superblob.len() as u32;
            out.extend_from_slice(&LC_CODE_SIGNATURE.to_le_bytes());
            out.extend_from_slice(&16u32.to_le_bytes());
            out.extend_from_slice(&dataoff.to_le_bytes());
            out.extend_from_slice(&datasize.to_le_bytes());
            out.extend_from_slice(&superblob);
        }
        out
    }

    #[test]
    fn extracts_xml_from_synthetic_thin_macho() {
        let xml = b"<?xml version=\"1.0\"?><plist version=\"1.0\"><dict/></plist>";
        let bin = build_synthetic_macho(Some(xml), false);
        assert_eq!(
            read_entitlements_from_reader(&mut Cursor::new(bin)),
            EntitlementsRead::Xml(xml.to_vec())
        );
    }

    #[test]
    fn extracts_xml_from_synthetic_fat_macho() {
        let xml = b"<plist version=\"1.0\"><dict/></plist>";
        let slice = build_synthetic_macho(Some(xml), false);
        let slice_off: u32 = 64;
        let mut fat = Vec::new();
        fat.extend_from_slice(&FAT_MAGIC_32.to_be_bytes());
        fat.extend_from_slice(&1u32.to_be_bytes());
        fat.extend_from_slice(&CPU_TYPE_ARM64.to_be_bytes());
        fat.extend_from_slice(&0u32.to_be_bytes());
        fat.extend_from_slice(&slice_off.to_be_bytes());
        fat.extend_from_slice(&(slice.len() as u32).to_be_bytes());
        fat.extend_from_slice(&14u32.to_be_bytes());
        fat.resize(slice_off as usize, 0);
        fat.extend_from_slice(&slice);
        assert_eq!(
            read_entitlements_from_reader(&mut Cursor::new(fat)),
            EntitlementsRead::Xml(xml.to_vec())
        );
    }

    #[test]
    fn reports_none_for_unsigned_and_unsupported_for_der_only() {
        let unsigned = build_synthetic_macho(None, false);
        assert_eq!(
            read_entitlements_from_reader(&mut Cursor::new(unsigned)),
            EntitlementsRead::None
        );

        let der_only = build_synthetic_macho(None, true);
        assert_eq!(
            read_entitlements_from_reader(&mut Cursor::new(der_only)),
            EntitlementsRead::Unsupported
        );
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn reads_real_macos_system_app_entitlements() {
        let calc = Path::new("/System/Applications/Calculator.app");
        if calc.is_dir() {
            match read_entitlements_xml(calc) {
                EntitlementsRead::Xml(bytes) => {
                    let s = String::from_utf8_lossy(&bytes);
                    assert!(s.contains("<plist"), "unexpected xml: {s}");
                }
                other => panic!("expected Calculator.app XML entitlements, got {other:?}"),
            }
        }
    }
}
