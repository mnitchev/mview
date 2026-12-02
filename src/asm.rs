//! Disassembly of the target's code for the host architecture.

use capstone::prelude::*;

#[derive(Clone, Copy, PartialEq, Debug)]
pub enum Kind {
    Plain,
    Jump,
    Call,
    Ret,
    /// Data shown as `.string "..."`.
    Str,
    /// Data or undecodable bytes, shown as `.byte` with an ASCII preview.
    Bytes,
}

/// Longest `.string` item. Longer strings continue on the next row.
const MAX_STR: usize = 48;

/// Data at the start of `b`: a printable run of 4+ chars becomes `.string` (with its NUL terminator).
/// Anything else becomes `.byte` of up to `max` bytes, ending where the next such run starts.
fn data_item(at: u64, b: &[u8], max: usize) -> Insn {
    let printable = |c: &u8| (0x20..0x7f).contains(c) || *c == b'\t' || *c == b'\n';
    let run = |s: &[u8]| s.iter().take_while(|c| printable(c)).count();
    let n = run(b).min(MAX_STR);
    if n >= 4 {
        let len = if b.get(n) == Some(&0) { n + 1 } else { n };
        let text = String::from_utf8_lossy(&b[..n]).escape_default().to_string();
        return Insn { addr: at, bytes: b[..len].to_vec(), mnemonic: ".string".into(), operands: format!("\"{text}\""), kind: Kind::Str };
    }
    let max = max.min(b.len());
    let len = (1..max).find(|&i| run(&b[i..]) >= 4).unwrap_or(max);
    let preview: String = b[..len].iter().map(|c| if printable(c) && *c >= 0x20 { *c as char } else { '.' }).collect();
    Insn { addr: at, bytes: b[..len].to_vec(), mnemonic: ".byte".into(), operands: format!("\"{preview}\""), kind: Kind::Bytes }
}

pub struct Insn {
    pub addr: u64,
    pub bytes: Vec<u8>,
    pub mnemonic: String,
    pub operands: String,
    pub kind: Kind,
}

impl Insn {
    pub fn end(&self) -> u64 {
        self.addr + self.bytes.len() as u64
    }
}

pub struct Disasm {
    cs: Capstone,
    /// Longest instruction, in bytes.
    pub max_len: usize,
    /// Bytes skipped when an instruction cannot be decoded.
    bad_len: usize,
}

impl Disasm {
    pub fn new() -> Self {
        #[cfg(target_arch = "x86_64")]
        let (cs, max_len, bad_len) = (Capstone::new().x86().mode(arch::x86::ArchMode::Mode64).detail(true).build(), 15, 1);
        #[cfg(target_arch = "aarch64")]
        let (cs, max_len, bad_len) = (Capstone::new().arm64().mode(arch::arm64::ArchMode::Arm).detail(true).build(), 4, 4);
        Disasm { cs: cs.expect("capstone supports the host architecture"), max_len, bad_len }
    }

    /// Bytes to read per row: enough for the longest instruction or `.string` item.
    pub fn row_bytes(&self) -> usize {
        self.max_len.max(MAX_STR + 1)
    }

    /// Decodes up to `count` rows from `bytes` (which start at `addr`). Stops at the first unreadable byte.
    /// `data` holds sorted, non-overlapping address ranges known to be data (not code). They show as
    /// `.string` / `.byte`. Elsewhere, bytes that do not decode as an instruction show as data too.
    pub fn decode(&self, bytes: &[Option<u8>], addr: u64, count: usize, data: &[(u64, u64)]) -> Vec<Insn> {
        let code: Vec<u8> = bytes.iter().map_while(|b| *b).collect();
        let mut out = Vec::new();
        let mut off = 0;
        while out.len() < count && off < code.len() {
            let at = addr + off as u64;
            let rest = &code[off..];
            let i = data.partition_point(|(start, _)| *start <= at);
            let insn = match data.get(i.wrapping_sub(1)).filter(|(_, end)| at < *end) {
                Some((_, end)) => data_item(at, &rest[..rest.len().min((end - at) as usize)], 8),
                None => {
                    let decoded = self.cs.disasm_count(rest, at, 1).ok();
                    match decoded.as_ref().and_then(|d| d.iter().next()) {
                        Some(i) => Insn {
                            addr: at,
                            bytes: i.bytes().to_vec(),
                            mnemonic: i.mnemonic().unwrap_or_default().to_string(),
                            operands: i.op_str().unwrap_or_default().to_string(),
                            kind: self.kind(i),
                        },
                        None => data_item(at, rest, self.bad_len),
                    }
                }
            };
            off += insn.bytes.len();
            out.push(insn);
        }
        out
    }

    fn kind(&self, i: &capstone::Insn) -> Kind {
        let Ok(detail) = self.cs.insn_detail(i) else { return Kind::Plain };
        let groups: Vec<String> = detail.groups().iter().filter_map(|g| self.cs.group_name(*g)).collect();
        let has = |name: &str| groups.iter().any(|g| g == name);
        // Capstone's aarch64 tables leave `ret` out of the "ret" group, so check the mnemonic too.
        if has("ret") || i.mnemonic().is_some_and(|m| m.starts_with("ret")) {
            Kind::Ret
        } else if has("call") {
            Kind::Call
        } else if has("jump") || has("branch_relative") {
            Kind::Jump
        } else {
            Kind::Plain
        }
    }

    /// Start of the instruction that ends exactly at `addr`. `before` holds the bytes just below `addr`.
    // ponytail: x86 is variable-length, so stepping back is a guess: the longest decode chain that lands on `addr` wins.
    // It can pick a wrong boundary in data or padding. A symbol table would fix that.
    pub fn prev_start(&self, before: &[Option<u8>], addr: u64, data: &[(u64, u64)]) -> Option<u64> {
        let n = before.len();
        (1..=n).rev().find_map(|back| {
            let insns = self.decode(&before[n - back..], addr - back as u64, usize::MAX, data);
            let last = insns.last()?;
            // In code, a chain that ends in undecodable bytes is not a real boundary.
            let in_data = data.iter().any(|(s, e)| (*s..*e).contains(&last.addr));
            (last.end() == addr && (in_data || last.kind != Kind::Bytes)).then_some(last.addr)
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[cfg(target_arch = "x86_64")]
    const CODE: &[u8] = &[0x55, 0x48, 0x89, 0xe5, 0xe8, 0, 0, 0, 0, 0xeb, 0xfe, 0xc3]; // push rbp; mov rbp, rsp; call; jmp; ret
    #[cfg(target_arch = "aarch64")]
    const CODE: &[u8] = &[
        0xfd, 0x7b, 0xbf, 0xa9, // stp x29, x30, [sp, #-0x10]!
        0xfd, 0x03, 0x00, 0x91, // mov x29, sp
        0x00, 0x00, 0x00, 0x94, // bl
        0x00, 0x00, 0x00, 0x14, // b
        0xc0, 0x03, 0x5f, 0xd6, // ret
    ];

    #[test]
    fn decodes_and_classifies() {
        let d = Disasm::new();
        let bytes: Vec<Option<u8>> = CODE.iter().map(|b| Some(*b)).collect();
        let insns = d.decode(&bytes, 0x1000, 100, &[]);
        let kinds: Vec<Kind> = insns.iter().map(|i| i.kind).collect();
        assert_eq!(kinds, [Kind::Plain, Kind::Plain, Kind::Call, Kind::Jump, Kind::Ret]);
        assert_eq!(insns.last().unwrap().end(), 0x1000 + CODE.len() as u64);

        // Unreadable bytes stop decoding.
        let mut cut = bytes.clone();
        cut[insns[2].addr as usize - 0x1000] = None;
        assert_eq!(d.decode(&cut, 0x1000, 100, &[]).len(), 2);
    }

    #[test]
    fn shows_data_ranges_as_strings_and_bytes() {
        let d = Disasm::new();
        let mut mem = b"\x7fELF\x02\x01\x01\x00\x00\x00Main function call memory.\x00".to_vec();
        mem.extend(CODE);
        let bytes: Vec<Option<u8>> = mem.iter().map(|b| Some(*b)).collect();
        let code_at = 0x1000 + mem.len() as u64 - CODE.len() as u64;
        let rows = d.decode(&bytes, 0x1000, 3, &[(0x1000, code_at)]);
        assert_eq!((rows[0].kind, rows[0].operands.as_str()), (Kind::Bytes, "\".ELF....\""));
        assert_eq!((rows[1].kind, rows[1].bytes.len()), (Kind::Bytes, 2)); // stops where the string starts
        assert_eq!((rows[2].kind, rows[2].operands.as_str()), (Kind::Str, "\"Main function call memory.\""));
        assert_eq!(rows[2].end(), code_at); // includes the NUL
        // Code resumes right after the data range.
        assert_eq!(d.decode(&bytes, 0x1000, 100, &[(0x1000, code_at)]).iter().find(|i| i.addr == code_at).unwrap().kind, Kind::Plain);
    }

    #[test]
    fn steps_back_one_instruction() {
        let d = Disasm::new();
        let bytes: Vec<Option<u8>> = CODE.iter().map(|b| Some(*b)).collect();
        let insns = d.decode(&bytes, 0x1000, 100, &[]);
        let ret = insns.last().unwrap();
        let before = &bytes[..(ret.addr - 0x1000) as usize];
        assert_eq!(d.prev_start(before, ret.addr, &[]), Some(insns[3].addr));
    }
}
