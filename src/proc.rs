//! Everything that touches /proc/<pid>.

use std::fs::{self, File};
use std::io;
use std::os::unix::fs::FileExt;

pub struct Region {
    pub start: u64,
    pub end: u64,
    pub perms: String,
    pub offset: u64,
    pub dev: String,
    pub inode: u64,
    pub path: String,
}

impl Region {
    pub fn name(&self) -> &str {
        match self.path.rsplit('/').next() {
            Some("") | None => "[anon]",
            Some(name) => name,
        }
    }
}

pub fn read_maps(pid: i32) -> io::Result<Vec<Region>> {
    Ok(parse_maps(&fs::read_to_string(format!("/proc/{pid}/maps"))?))
}

pub fn parse_maps(text: &str) -> Vec<Region> {
    text.lines().filter_map(parse_maps_line).collect()
}

fn parse_maps_line(line: &str) -> Option<Region> {
    let mut f = line.split_whitespace();
    let (start, end) = f.next()?.split_once('-')?;
    Some(Region {
        start: u64::from_str_radix(start, 16).ok()?,
        end: u64::from_str_radix(end, 16).ok()?,
        perms: f.next()?.to_string(),
        offset: u64::from_str_radix(f.next()?, 16).ok()?,
        dev: f.next()?.to_string(),
        inode: f.next()?.parse().ok()?,
        path: f.collect::<Vec<_>>().join(" "),
    })
}

/// Reads `len` bytes starting at `addr`. Bytes that are unmapped or unreadable are `None`.
pub fn read_window(mem: &File, regions: &[Region], addr: u64, len: usize) -> Vec<Option<u8>> {
    read_with(regions, addr, len, |_, buf, at| mem.read_at(buf, at).unwrap_or(0))
}

/// Copies every readable region, up to `budget` bytes in all. A region that does not fit is left empty.
/// Index i holds region i. Keeps the memory of a process that exits.
pub fn snapshot(mem: &File, regions: &[Region], mut budget: u64) -> Vec<Vec<u8>> {
    regions
        .iter()
        .map(|r| {
            let size = r.end - r.start;
            if !r.perms.starts_with('r') || size > budget {
                return Vec::new();
            }
            budget -= size;
            let mut buf = vec![0; size as usize];
            let n = mem.read_at(&mut buf, r.start).unwrap_or(0);
            buf.truncate(n);
            buf
        })
        .collect()
}

/// `read_window` on a `snapshot` instead of live memory. Bytes the snapshot does not hold are `None`.
pub fn read_snapshot(snap: &[Vec<u8>], regions: &[Region], addr: u64, len: usize) -> Vec<Option<u8>> {
    read_with(regions, addr, len, |i, buf, at| {
        let src = snap.get(i).and_then(|d| d.get((at - regions[i].start) as usize..)).unwrap_or(&[]);
        let n = src.len().min(buf.len());
        buf[..n].copy_from_slice(&src[..n]);
        n
    })
}

/// `read_at(region index, buf, addr)` fills the start of `buf` and returns how many bytes it filled.
fn read_with(regions: &[Region], addr: u64, len: usize, read_at: impl Fn(usize, &mut [u8], u64) -> usize) -> Vec<Option<u8>> {
    let end = addr.saturating_add(len as u64);
    let mut out = vec![None; len];
    for (i, r) in regions.iter().enumerate().filter(|(_, r)| r.start < end && r.end > addr) {
        let (s, e) = (r.start.max(addr), r.end.min(end));
        let mut buf = vec![0; (e - s) as usize];
        let n = read_at(i, &mut buf, s);
        let at = (s - addr) as usize;
        for (o, b) in out[at..at + n].iter_mut().zip(&buf) {
            *o = Some(*b);
        }
    }
    out
}

/// An ELF section that is loaded into memory (SHF_ALLOC), located by its file offset.
pub struct Section {
    pub name: String,
    pub offset: u64,
    pub size: u64,
    pub exec: bool,
}

/// Section table of the file behind a mapping. Reads through /proc/<pid>/root so paths inside containers resolve.
/// Empty when the file is gone, not ELF, or stripped of its section table.
pub fn read_sections(pid: i32, path: &str) -> Vec<Section> {
    fs::read(format!("/proc/{pid}/root{path}")).ok().and_then(|d| parse_sections(&d)).unwrap_or_default()
}

/// Parses the section headers of a 64-bit little-endian ELF file.
pub fn parse_sections(d: &[u8]) -> Option<Vec<Section>> {
    if d.get(..6)? != b"\x7fELF\x02\x01" {
        return None;
    }
    let u16_at = |o: usize| Some(u16::from_le_bytes(d.get(o..o + 2)?.try_into().ok()?) as usize);
    let u32_at = |o: usize| Some(u32::from_le_bytes(d.get(o..o + 4)?.try_into().ok()?) as u64);
    let u64_at = |o: usize| Some(u64::from_le_bytes(d.get(o..o + 8)?.try_into().ok()?));
    let (shoff, shentsize, shnum, shstrndx) = (u64_at(0x28)? as usize, u16_at(0x3a)?, u16_at(0x3c)?, u16_at(0x3e)?);
    let header = |i: usize| shoff + i * shentsize;
    let names = u64_at(header(shstrndx) + 0x18)? as usize;
    let name_at = |o: u64| {
        let s = d.get(names + o as usize..)?;
        Some(String::from_utf8_lossy(&s[..s.iter().position(|&b| b == 0)?]).into_owned())
    };
    const SHT_NOBITS: u64 = 8;
    const SHF_ALLOC: u64 = 2;
    const SHF_EXECINSTR: u64 = 4;
    Some(
        (0..shnum)
            .filter_map(|i| {
                let h = header(i);
                let flags = u64_at(h + 8)?;
                // NOBITS (.bss) has no file bytes, so it cannot be located by file offset.
                if flags & SHF_ALLOC == 0 || u32_at(h + 4)? == SHT_NOBITS {
                    return None;
                }
                Some(Section { name: name_at(u32_at(h)?)?, offset: u64_at(h + 0x18)?, size: u64_at(h + 0x20)?, exec: flags & SHF_EXECINSTR != 0 })
            })
            .collect(),
    )
}

/// Address range of the part of `s` that the mapping `r` covers.
pub fn place(r: &Region, s: &Section) -> Option<(u64, u64)> {
    let lo = s.offset.max(r.offset);
    let hi = (s.offset + s.size).min(r.offset + (r.end - r.start));
    (lo < hi).then(|| (r.start + lo - r.offset, r.start + hi - r.offset))
}

/// Stops (SIGSTOP) or resumes (SIGCONT) the process.
pub fn set_paused(pid: i32, paused: bool) -> nix::Result<()> {
    use nix::sys::signal::{kill, Signal};
    kill(nix::unistd::Pid::from_raw(pid), if paused { Signal::SIGSTOP } else { Signal::SIGCONT })
}

#[derive(Clone, Copy, Debug, PartialEq)]
pub struct Regs {
    pub sp: u64,
    pub pc: u64,
}

/// Thread ids of the process, the main thread (tid == pid) first. Just the pid when the task list is unreadable.
pub fn threads(pid: i32) -> Vec<i32> {
    let mut tids: Vec<i32> = fs::read_dir(format!("/proc/{pid}/task"))
        .into_iter()
        .flatten()
        .flatten()
        .filter_map(|e| e.file_name().to_str()?.parse().ok())
        .collect();
    if tids.is_empty() {
        return vec![pid];
    }
    tids.sort_by_key(|&t| (t != pid, t));
    tids
}

/// Name and state letter (R running, S sleeping, ...) of a thread, from /proc/<pid>/task/<tid>/stat.
pub fn thread_stat(pid: i32, tid: i32) -> Option<(String, char)> {
    parse_stat(&fs::read_to_string(format!("/proc/{pid}/task/{tid}/stat")).ok()?)
}

/// Kernel function a blocked thread waits in, e.g. "futex_do_wait" or "hrtimer_nanosleep". None while it runs.
pub fn thread_wchan(pid: i32, tid: i32) -> Option<String> {
    let w = fs::read_to_string(format!("/proc/{pid}/task/{tid}/wchan")).ok()?;
    let w = w.trim();
    (!w.is_empty() && w != "0").then(|| w.to_string())
}

/// stat is "tid (comm) state ...". The name may itself contain spaces and parentheses, so it ends at the last ')'.
pub fn parse_stat(line: &str) -> Option<(String, char)> {
    let (open, close) = (line.find('(')?, line.rfind(')')?);
    let state = line.get(close + 1..)?.split_whitespace().next()?.chars().next()?;
    Some((line.get(open + 1..close)?.to_string(), state))
}

/// Reads one thread's stack pointer and program counter. Tries ptrace first (if allowed), then /proc/<pid>/task/<tid>/syscall.
pub fn registers(pid: i32, tid: i32, use_ptrace: bool) -> Option<Regs> {
    let via_ptrace = if use_ptrace { ptrace_regs(tid).ok() } else { None };
    via_ptrace.or_else(|| parse_syscall_regs(&fs::read_to_string(format!("/proc/{pid}/task/{tid}/syscall")).ok()?))
}

/// ptrace works per thread: attaching to `tid` stops only that thread.
fn ptrace_regs(tid: i32) -> nix::Result<Regs> {
    use nix::sys::{ptrace, wait::{waitpid, WaitPidFlag}};
    let pid = nix::unistd::Pid::from_raw(tid);
    ptrace::attach(pid)?;
    // __WALL: without it, waitpid does not see a thread other than the main one.
    let _ = waitpid(pid, Some(WaitPidFlag::__WALL));
    let regs = getregset(pid);
    ptrace::detach(pid, None)?;
    let regs = regs?;
    #[cfg(target_arch = "x86_64")]
    return Ok(Regs { sp: regs.rsp, pc: regs.rip });
    #[cfg(target_arch = "aarch64")]
    return Ok(Regs { sp: regs.sp, pc: regs.pc });
}

/// PTRACE_GETREGSET(NT_PRSTATUS). nix's `getregs` is missing on aarch64-musl, and this call works on every target.
fn getregset(pid: nix::unistd::Pid) -> nix::Result<libc::user_regs_struct> {
    const NT_PRSTATUS: libc::c_ulong = 1;
    // SAFETY: the kernel writes at most `iov_len` bytes into `regs`, which is a plain struct of integers.
    let mut regs: libc::user_regs_struct = unsafe { std::mem::zeroed() };
    let mut iov = libc::iovec { iov_base: &mut regs as *mut _ as *mut libc::c_void, iov_len: std::mem::size_of_val(&regs) };
    let res = unsafe { libc::ptrace(libc::PTRACE_GETREGSET, pid.as_raw(), NT_PRSTATUS, &mut iov as *mut libc::iovec) };
    nix::errno::Errno::result(res).map(|_| regs)
}

/// /proc/<pid>/syscall is "nr args... sp pc", or "running" when the process is not in a syscall.
pub fn parse_syscall_regs(line: &str) -> Option<Regs> {
    let f: Vec<&str> = line.split_whitespace().collect();
    let hex = |s: &str| u64::from_str_radix(s.trim_start_matches("0x"), 16).ok();
    match f[..] {
        [_, .., sp, pc] if f.len() >= 3 => Some(Regs { sp: hex(sp)?, pc: hex(pc)? }),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_maps() {
        let r = parse_maps(
            "7fff0137c000-7fff0139d000 rw-p 00025000 00:00 654180     [stack]\n\
             55d0c4a00000-55d0c4a01000 r--p 00000000 08:01 1234       /usr/bin/my prog\n\
             7f0000000000-7f0000001000 ---p 00000000 00:00 0\n\
             garbage\n",
        );
        assert_eq!(r.len(), 3);
        assert_eq!((r[0].start, r[0].end, r[0].offset), (0x7fff0137c000, 0x7fff0139d000, 0x25000));
        assert_eq!((r[0].perms.as_str(), r[0].dev.as_str(), r[0].inode), ("rw-p", "00:00", 654180));
        assert_eq!(r[0].name(), "[stack]");
        assert_eq!(r[1].name(), "my prog");
        assert_eq!(r[2].name(), "[anon]");
    }

    #[test]
    fn finds_text_in_own_binary() {
        let secs = parse_sections(&fs::read("/proc/self/exe").unwrap()).unwrap();
        let text = secs.iter().find(|s| s.name == ".text").expect(".text");
        assert!(text.exec && text.size > 0);
        assert!(secs.iter().any(|s| s.name == ".rodata" && !s.exec));
        assert!(parse_sections(b"not an elf").is_none());
    }

    #[test]
    fn places_sections_by_file_offset() {
        let r = &parse_maps("1000-3000 r-xp 00004000 00:00 1 /lib")[0];
        let sec = |offset, size| Section { name: ".text".into(), offset, size, exec: true };
        assert_eq!(place(r, &sec(0x4100, 0x10)), Some((0x1100, 0x1110)));
        assert_eq!(place(r, &sec(0x3f00, 0x200)), Some((0x1000, 0x1100))); // clipped at the region start
        assert_eq!(place(r, &sec(0x5f00, 0x200)), Some((0x2f00, 0x3000))); // clipped at the region end
        assert_eq!(place(r, &sec(0x6000, 0x10)), None);
    }

    #[test]
    fn parses_stat() {
        assert_eq!(parse_stat("4243 (worker) S 1 4242 ..."), Some(("worker".into(), 'S')));
        assert_eq!(parse_stat("7 (a) b (c)) R 1 7"), Some(("a) b (c)".into(), 'R')));
        assert_eq!(parse_stat("garbage"), None);
    }

    #[test]
    fn lists_threads_main_first() {
        let pid = std::process::id() as i32;
        let (tx, rx) = std::sync::mpsc::channel::<()>();
        let worker = std::thread::spawn(move || rx.recv());
        let tids = threads(pid);
        assert_eq!(tids[0], pid);
        assert!(tids.len() >= 2);
        drop(tx);
        let _ = worker.join();
    }

    #[test]
    fn parses_syscall_regs() {
        let regs = Some(Regs { sp: 0x7ffe1234abc0, pc: 0x7f12345678 });
        assert_eq!(parse_syscall_regs("0 0x3 0x7ffd5e0 0x400 0x0 0x0 0x0 0x7ffe1234abc0 0x7f12345678\n"), regs);
        assert_eq!(parse_syscall_regs("-1 0x7ffe1234abc0 0x7f12345678"), regs);
        assert_eq!(parse_syscall_regs("running\n"), None);
    }

    #[test]
    fn reads_own_memory_with_gaps_as_none() {
        let data = *b"mview!!!";
        let addr = data.as_ptr() as u64;
        let pid = std::process::id() as i32;
        let mem = File::open(format!("/proc/{pid}/mem")).unwrap();
        let regions = read_maps(pid).unwrap();

        let got = read_window(&mem, &regions, addr, 8);
        assert_eq!(got, data.map(Some));

        // Address 0 is never mapped.
        assert_eq!(read_window(&mem, &regions, 0, 4), vec![None; 4]);

        let snap = snapshot(&mem, &regions, u64::MAX);
        assert_eq!(read_snapshot(&snap, &regions, addr, 8), data.map(Some));
        // A region left out of the snapshot reads as None.
        assert_eq!(read_snapshot(&snapshot(&mem, &regions, 0), &regions, addr, 8), vec![None; 8]);
    }
}
