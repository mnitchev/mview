//! Disassembly of the target's code for the host architecture.

use capstone::prelude::*;

#[derive(Clone, Copy, PartialEq, Debug)]
pub enum Kind {
    Plain,
    Jump,
    Call,
    Ret,
    Bad,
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

    /// Decodes up to `count` instructions from `bytes` (which start at `addr`).
    /// Stops at the first unreadable byte. Bytes that do not decode become "(bad)".
    pub fn decode(&self, bytes: &[Option<u8>], addr: u64, count: usize) -> Vec<Insn> {
        let code: Vec<u8> = bytes.iter().map_while(|b| *b).collect();
        let mut out = Vec::new();
        let mut off = 0;
        while out.len() < count && off < code.len() {
            let at = addr + off as u64;
            let decoded = self.cs.disasm_count(&code[off..], at, 1).ok();
            let insn = match decoded.as_ref().and_then(|d| d.iter().next()) {
                Some(i) => Insn {
                    addr: at,
                    bytes: i.bytes().to_vec(),
                    mnemonic: i.mnemonic().unwrap_or_default().to_string(),
                    operands: i.op_str().unwrap_or_default().to_string(),
                    kind: self.kind(i),
                },
                None => Insn {
                    addr: at,
                    bytes: code[off..(off + self.bad_len).min(code.len())].to_vec(),
                    mnemonic: "(bad)".into(),
                    operands: String::new(),
                    kind: Kind::Bad,
                },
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
    pub fn prev_start(&self, before: &[Option<u8>], addr: u64) -> Option<u64> {
        let n = before.len();
        (1..=n).rev().find_map(|back| {
            let insns = self.decode(&before[n - back..], addr - back as u64, usize::MAX);
            let last = insns.last()?;
            (last.end() == addr && last.kind != Kind::Bad).then_some(last.addr)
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
        let insns = d.decode(&bytes, 0x1000, 100);
        let kinds: Vec<Kind> = insns.iter().map(|i| i.kind).collect();
        assert_eq!(kinds, [Kind::Plain, Kind::Plain, Kind::Call, Kind::Jump, Kind::Ret]);
        assert_eq!(insns.last().unwrap().end(), 0x1000 + CODE.len() as u64);

        // Unreadable bytes stop decoding.
        let mut cut = bytes.clone();
        cut[insns[2].addr as usize - 0x1000] = None;
        assert_eq!(d.decode(&cut, 0x1000, 100).len(), 2);
    }

    #[test]
    fn steps_back_one_instruction() {
        let d = Disasm::new();
        let bytes: Vec<Option<u8>> = CODE.iter().map(|b| Some(*b)).collect();
        let insns = d.decode(&bytes, 0x1000, 100);
        let ret = insns.last().unwrap();
        let before = &bytes[..(ret.addr - 0x1000) as usize];
        assert_eq!(d.prev_start(before, ret.addr), Some(insns[3].addr));
    }
}
