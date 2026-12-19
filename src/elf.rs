use std::fs;
use std::path::Path;

const PT_LOAD: u32 = 1;

#[inline]
fn read_u16(b: &[u8], off: usize) -> u16 {
    u16::from_le_bytes([b[off], b[off + 1]])
}

#[inline]
fn read_u32(b: &[u8], off: usize) -> u32 {
    u32::from_le_bytes([b[off], b[off + 1], b[off + 2], b[off + 3]])
}

#[inline]
fn read_u64(b: &[u8], off: usize) -> u64 {
    u64::from_le_bytes([
        b[off],
        b[off + 1],
        b[off + 2],
        b[off + 3],
        b[off + 4],
        b[off + 5],
        b[off + 6],
        b[off + 7],
    ])
}

pub fn load_elf64_into_ram(
    path: &Path,
    ram: &mut [u8],
    ram_base_ipa: u64,
) -> Result<u64, String> {
    let data = fs::read(path).map_err(|e| format!("read {}: {e}", path.display()))?;
    if data.len() < 64 || &data[0..4] != b"\x7fELF" {
        return Err("invalid ELF magic".to_string());
    }
    if data[4] != 2 || data[5] != 1 {
        return Err("expected ELF64 little-endian".to_string());
    }
    let e_machine = read_u16(&data, 18);
    if e_machine != 183 {
        return Err(format!("expected AArch64 ELF (183), got {e_machine}"));
    }

    let entry = read_u64(&data, 24);
    let phoff = read_u64(&data, 32) as usize;
    let phentsize = read_u16(&data, 54) as usize;
    let phnum = read_u16(&data, 56) as usize;

    for i in 0..phnum {
        let off = phoff + i * phentsize;
        let p_type = read_u32(&data, off);
        if p_type != PT_LOAD {
            continue;
        }
        let p_offset = read_u64(&data, off + 8) as usize;
        let p_vaddr = read_u64(&data, off + 16);
        let p_paddr = read_u64(&data, off + 24);
        let p_filesz = read_u64(&data, off + 32) as usize;
        let p_memsz = read_u64(&data, off + 40) as usize;

        let addr = if p_paddr != 0 { p_paddr } else { p_vaddr };
        if addr < ram_base_ipa {
            return Err(format!("segment addr 0x{addr:x} below RAM base 0x{ram_base_ipa:x}"));
        }
        let guest_off = (addr - ram_base_ipa) as usize;
        if guest_off + p_memsz > ram.len() {
            return Err(format!("segment exceeds guest RAM ({} + {} > {})", guest_off, p_memsz, ram.len()));
        }
        ram[guest_off..guest_off + p_filesz].copy_from_slice(&data[p_offset..p_offset + p_filesz]);
        if p_memsz > p_filesz {
            ram[guest_off + p_filesz..guest_off + p_memsz].fill(0);
        }
    }

    Ok(entry)
}
