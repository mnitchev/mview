#[cfg(not(target_os = "linux"))]
compile_error!("mview reads /proc and only runs on Linux");

mod asm;
mod proc;

use std::collections::HashMap;
use std::fs::File;
use std::io;
use std::time::{Duration, Instant};

use asm::{Disasm, Kind};
use clap::Parser;
use proc::{Region, Section};
use ratatui::crossterm::event::{
    self, DisableMouseCapture, EnableMouseCapture, Event, KeyCode, KeyEvent, KeyEventKind, KeyModifiers, MouseButton, MouseEvent,
    MouseEventKind,
};
use ratatui::crossterm::execute;
use ratatui::layout::{Constraint, Layout, Position, Rect};
use ratatui::style::{Style, Stylize};
use ratatui::text::{Line, Span};
use ratatui::widgets::{Block, Clear, List, ListItem, ListState, Paragraph};
use ratatui::{DefaultTerminal, Frame};

/// How long a changed byte stays highlighted.
const FLASH: Duration = Duration::from_secs(1);
/// How often the memory maps and stack pointer are re-read.
const REFRESH: Duration = Duration::from_secs(1);
/// Most bytes copied at each refresh, so the memory stays viewable after the process exits.
// ponytail: regions past this budget are lost on exit. Raise it, or snapshot only viewed pages, if that bites.
const SNAPSHOT_MAX: u64 = 256 << 20;

#[derive(Parser)]
#[command(version, about = "Linux process memory visualizer")]
struct Args {
    /// PID of the process to inspect
    #[arg(short, long)]
    pid: i32,
    /// Address to start at (hex). Defaults to the current stack pointer
    #[arg(short, long, value_parser = parse_hex)]
    start_address: Option<u64>,
    /// Read the stack pointer from /proc/<pid>/syscall instead of using ptrace
    #[arg(short, long)]
    no_ptrace: bool,
    /// Follow the stack pointer (hex view) or program counter (asm view): when it leaves the screen, go to it
    #[arg(short, long)]
    follow: bool,
    /// Bytes per row
    #[arg(short, long, default_value_t = 16, value_parser = clap::value_parser!(u16).range(1..=64))]
    width: u16,
    /// Hide the ASCII column
    #[arg(short = 'b', long)]
    print_bytes: bool,
}

/// How a byte shows in the ASCII column.
fn ascii(b: Option<u8>) -> char {
    match b {
        None => ' ',
        Some(c @ 0x20..=0x7e) => c as char,
        Some(_) => '.',
    }
}

/// The searchable text of an instruction, exactly as the asm view prints it.
fn insn_text(i: &asm::Insn) -> String {
    format!("{:<8} {}", i.mnemonic, i.operands)
}

/// Search highlight, same as vim's: black on yellow.
const SEARCH_HIT: Style = Style::new().fg(ratatui::style::Color::Black).bg(ratatui::style::Color::LightYellow);

/// Fuzzy match, case-insensitive. The query splits into terms at spaces and punctuation, and the text into
/// tokens the same way. Each term must match as a subsequence inside one token, and the terms in order.
/// So `ldr sp` matches `ldr w1, [sp, #0x1c]`, while `svc` does not match `sqshlu v18.2d, #0x2c`.
/// Returns the matched char positions.
fn fuzzy(query: &str, text: &str) -> Option<Vec<usize>> {
    let word = |c: char| c.is_alphanumeric() || c == '_';
    let text: Vec<char> = text.chars().map(|c| c.to_ascii_lowercase()).collect();
    let mut hits = Vec::new();
    let mut pos = 0;
    for term in query.to_lowercase().split(|c: char| !word(c)).filter(|t| !t.is_empty()) {
        loop {
            while pos < text.len() && !word(text[pos]) {
                pos += 1;
            }
            if pos == text.len() {
                return None;
            }
            let end = (pos..text.len()).find(|&i| !word(text[i])).unwrap_or(text.len());
            let mut want = term.chars().peekable();
            let found: Vec<usize> = (pos..end).filter(|&i| want.next_if_eq(&text[i]).is_some()).collect();
            pos = end;
            if want.peek().is_none() {
                hits.extend(found);
                break;
            }
        }
    }
    Some(hits)
}

/// Like `fuzzy`, but the terms may match in any order. For the picker, where "libc text" should find
/// ".text  libc.so.6".
fn fuzzy_any_order(query: &str, text: &str) -> Option<Vec<usize>> {
    let mut hits = Vec::new();
    for term in query.split_whitespace() {
        hits.extend(fuzzy(term, text)?);
    }
    Some(hits)
}

#[cfg(test)]
#[test]
fn fuzzy_any_order_matches_terms_anywhere() {
    assert_eq!(fuzzy_any_order("libc tex", ".text  libc.so.6"), Some(vec![7, 8, 9, 10, 1, 2, 3]));
    assert_eq!(fuzzy_any_order("libc zz", ".text  libc.so.6"), None);
    assert_eq!(fuzzy_any_order("", "x"), Some(vec![]));
}

#[cfg(test)]
#[test]
fn fuzzy_matches_terms_within_tokens() {
    assert_eq!(fuzzy("ldr sp", "ldr      w1, [sp, #0x1c]"), Some(vec![0, 1, 2, 14, 15]));
    assert_eq!(fuzzy("LDR x0", "ldr x0, [x1]"), Some(vec![0, 1, 2, 4, 5]));
    assert_eq!(fuzzy("fff", "mov w0, #0x7fffffff"), Some(vec![12, 13, 14]));
    assert_eq!(fuzzy("b.ne", "b.ne #0x794"), Some(vec![0, 2, 3]));
    assert_eq!(fuzzy("sec fun", "Second function"), Some(vec![0, 1, 2, 7, 8, 9]));
    assert_eq!(fuzzy("ldrsp", "ldr      w1, [sp, #0x1c]"), None); // spans two tokens
    assert_eq!(fuzzy("svc", "sqshlu   v18.2d, v19.2d, #0x2c"), None);
    assert_eq!(fuzzy("sp ldr", "ldr w1, [sp]"), None); // terms must be in order
    assert_eq!(fuzzy("", "anything"), Some(vec![]));
}

/// Next (or previous) place start after `addr`, aligned down to the row width `w`. The comparison uses the
/// aligned start. Otherwise a start inside the current row (e.g. `.init` at 0x5d8 on row 0x5d0) is picked
/// again on every press, and `l` gets stuck.
fn step_place(starts: impl DoubleEndedIterator<Item = u64>, addr: u64, forward: bool, w: u64) -> Option<u64> {
    let mut aligned = starts.map(|a| a - a % w);
    if forward { aligned.find(|&a| a > addr) } else { aligned.rev().find(|&a| a < addr) }
}

#[cfg(test)]
#[test]
fn step_place_does_not_stick_on_unaligned_starts() {
    let starts = [0x000, 0x5d8, 0x600, 0x680, 0x83c, 0x1000];
    let walk = |forward: bool, from: u64| {
        let mut out = vec![];
        let mut at = from;
        while let Some(a) = step_place(starts.iter().copied(), at, forward, 16) {
            out.push(a);
            at = a;
        }
        out
    };
    assert_eq!(walk(true, 0), [0x5d0, 0x600, 0x680, 0x830, 0x1000]);
    assert_eq!(walk(false, 0x1000), [0x830, 0x680, 0x600, 0x5d0, 0x000]);
    // Asm view (width 1) uses exact starts.
    assert_eq!(step_place(starts.iter().copied(), 0x5d8, true, 1), Some(0x600));
}

fn parse_hex(s: &str) -> Result<u64, String> {
    let s = s.trim();
    u64::from_str_radix(s.strip_prefix("0x").unwrap_or(s), 16).map_err(|_| format!("invalid hex address: {s}"))
}

/// One memory window. Windows split the screen side by side (`Ctrl-w v`).
#[derive(Clone, Default)]
struct Pane {
    /// Address of the top-left byte (hex view) or first instruction (asm view).
    addr: u64,
    /// Show disassembly instead of hex.
    asm_view: bool,
    /// Visible rows, updated on every draw.
    rows: usize,
    /// Bytes shown at the last draw, to flash the ones that changed.
    prev: (u64, Vec<Option<u8>>),
    /// Width set by dragging the window's right border or `Ctrl-w <` / `>`. None: automatic.
    width: Option<u16>,
    /// Follow mode (`f`): keep the SP (hex view) or PC (asm view) on screen.
    follow: bool,
    /// End of the bytes shown at the last draw, so follow mode knows what is on screen.
    shown_end: u64,
}

/// What a left-button drag is resizing.
#[derive(Clone, Copy)]
enum Drag {
    Sidebar,
    /// The border to the right of window `i`.
    Window(usize),
}

struct Thread {
    tid: i32,
    name: String,
    /// R running, S sleeping, ... as in /proc/<pid>/task/<tid>/stat. '?' when unreadable.
    state: char,
    /// Kernel function the thread is blocked in, if it is. Every thread blocked in a syscall has the same PC (the
    /// libc syscall instruction), so this is what tells them apart.
    wchan: Option<String>,
    regs: Option<proc::Regs>,
}

#[derive(Clone, Copy, PartialEq)]
enum Tab {
    Regions,
    Threads,
}

/// The `Ctrl-p` window: fuzzy find a region or a thread and go there.
struct Picker {
    tab: Tab,
    /// The query of each tab, so switching tabs keeps what was typed.
    queries: [String; 2],
    list: ListState,
    /// List area from the last draw, for mouse hits.
    area: Rect,
}

/// What choosing a picker entry does.
#[derive(Clone, Copy)]
enum Pick {
    Addr(u64),
    Thread(i32),
}

struct Entry {
    text: String,
    style: Style,
    pick: Pick,
}

/// A sidebar entry: a region, or an executable section inside one.
struct Place {
    start: u64,
    end: u64,
    region: usize,
    section: Option<String>,
}

struct App {
    args: Args,
    mem: File,
    regions: Vec<Region>,
    /// Section tables of mapped files, keyed by path. Loaded once per path.
    elf: HashMap<String, Vec<Section>>,
    /// Every thread with its registers, main thread first, from the last refresh.
    threads: Vec<Thread>,
    /// Some while the `Ctrl-p` window is open.
    picker: Option<Picker>,
    /// Thread whose registers `sp` and `pc` show.
    tid: i32,
    sp: Option<u64>,
    pc: Option<u64>,
    /// True while we hold the target stopped with SIGSTOP.
    paused: bool,
    /// Copy of each region's bytes from the last refresh, index for index with `regions`.
    snapshot: Vec<Vec<u8>>,
    /// The process is gone. Regions, threads and memory stay as the last refresh saw them.
    exited: bool,
    dis: Disasm,
    /// The focused window's state. Code reads and writes the current window through this field.
    pane: Pane,
    /// Every window, left to right. The focused window's slot is stale: its live state is in `pane`.
    /// `with_pane` swaps another window in to draw or scroll it.
    panes: Vec<Pane>,
    focus: usize,
    /// Window areas from the last draw, for mouse hits.
    pane_areas: Vec<Rect>,
    changed: HashMap<u64, Instant>,
    refreshed: Instant,
    /// Some while a prompt is open: `:` (jump) or `/` (search), with the text typed so far.
    prompt: Option<(char, String)>,
    /// Active search query. Empty means no search.
    search: String,
    /// Keys typed so far of a multi-key command, e.g. "12" or "g" (vim's showcmd).
    pending: String,
    status: String,
    /// First sidebar entry shown. The wheel over the sidebar moves it, independently of the memory view.
    side_offset: usize,
    /// Sidebar entry that was current at the last draw. When it changes, the list scrolls to show the new one.
    side_current: Option<usize>,
    /// Sidebar width chosen with the mouse or `<` / `>`. None: automatic (hidden when the terminal is narrow).
    side_width: Option<u16>,
    /// Sidebar area from the last draw, for mouse hits.
    side_area: Rect,
    /// The border being dragged, if any.
    dragging: Option<Drag>,
}

fn main() {
    if let Err(e) = run() {
        eprintln!("mview: {e}");
        std::process::exit(1);
    }
}

fn run() -> io::Result<()> {
    let args = Args::parse();
    let pid = args.pid;
    let err = |what: &str, e: io::Error| {
        let hint = if e.kind() == io::ErrorKind::PermissionDenied { " (are you root?)" } else { "" };
        io::Error::new(e.kind(), format!("cannot read /proc/{pid}/{what}: {e}{hint}"))
    };
    let mem = File::open(format!("/proc/{pid}/mem")).map_err(|e| err("mem", e))?;
    let regions = proc::read_maps(pid).map_err(|e| err("maps", e))?;
    let follow = args.follow;

    let mut app = App {
        args,
        mem,
        regions,
        elf: HashMap::new(),
        threads: Vec::new(),
        picker: None,
        tid: pid,
        sp: None,
        pc: None,
        paused: false,
        snapshot: Vec::new(),
        exited: false,
        dis: Disasm::new(),
        pane: Pane { follow, ..Pane::default() },
        panes: vec![Pane::default()],
        focus: 0,
        pane_areas: Vec::new(),
        changed: HashMap::new(),
        refreshed: Instant::now(),
        prompt: None,
        search: String::new(),
        pending: String::new(),
        status: String::new(),
        side_offset: 0,
        side_current: None,
        side_width: None,
        side_area: Rect::default(),
        dragging: None,
    };
    app.load_elf();
    app.read_threads();
    app.snapshot = proc::snapshot(&app.mem, &app.regions, SNAPSHOT_MAX);
    let start = app.args.start_address.or(app.sp).or(app.regions.first().map(|r| r.start)).unwrap_or(0);
    app.goto(start);

    let mut term = ratatui::init();
    execute!(io::stdout(), EnableMouseCapture)?;
    // ratatui's hook restores the terminal on a panic. Turn mouse capture off first, or the shell receives mouse codes.
    let restore = std::panic::take_hook();
    std::panic::set_hook(Box::new(move |info| {
        let _ = execute!(io::stdout(), DisableMouseCapture);
        restore(info);
    }));
    let res = app.run(&mut term);
    let _ = execute!(io::stdout(), DisableMouseCapture);
    ratatui::restore();
    res
}

/// Never leave the target stopped, also when mview exits through a panic.
impl Drop for App {
    fn drop(&mut self) {
        if self.paused && !self.exited {
            let _ = proc::set_paused(self.args.pid, false);
        }
    }
}

impl App {
    fn run(&mut self, term: &mut DefaultTerminal) -> io::Result<()> {
        loop {
            if !self.exited && self.refreshed.elapsed() >= REFRESH {
                self.refresh();
            }
            term.draw(|f| self.draw(f))?;
            if event::poll(Duration::from_millis(100))? {
                match event::read()? {
                    Event::Key(k) if k.kind == KeyEventKind::Press && !self.on_key(k) => return Ok(()),
                    Event::Mouse(m) => self.on_mouse(m),
                    // Resize needs nothing: the next draw uses the new size.
                    _ => {}
                }
            }
        }
    }

    fn refresh(&mut self) {
        match proc::read_maps(self.args.pid) {
            // A zombie has empty maps. A reaped process has no /proc entry.
            Ok(r) if r.is_empty() => return self.exit(),
            Err(e) if e.kind() == io::ErrorKind::NotFound || e.raw_os_error() == Some(libc::ESRCH) => return self.exit(),
            Ok(r) => {
                self.regions = r;
                self.snapshot = proc::snapshot(&self.mem, &self.regions, SNAPSHOT_MAX);
            }
            Err(e) => self.status = format!("cannot read maps: {e}"),
        }
        self.load_elf();
        // Registers cannot change while paused. Skipping them also avoids a ptrace attach on a stopped process.
        // All threads are read, so switching threads while paused still shows registers.
        if !self.paused {
            self.read_threads();
            self.follow();
        }
        self.refreshed = Instant::now();
    }

    /// Freezes the view on the last refresh. Memory then comes from the snapshot.
    fn exit(&mut self) {
        self.exited = true;
        self.paused = false;
    }

    /// The register a window follows: the PC in the asm view, the SP in hex.
    fn followed(&self) -> Option<u64> {
        if self.pane.asm_view { self.pc } else { self.sp }
    }

    /// Follow mode: a window whose register left the screen goes to it. Only then, so a PC looping over a few
    /// instructions does not make the view jump every second.
    fn follow(&mut self) {
        for i in 0..self.panes.len() {
            self.with_pane(i, |app| match app.followed() {
                Some(v) if app.pane.follow && !(app.pane.addr..app.pane.shown_end).contains(&v) => app.center_on(v),
                _ => {}
            });
        }
    }

    /// Puts the row (hex) or instruction (asm) at `v` in the middle of the window.
    fn center_on(&mut self, v: u64) {
        self.goto(v);
        self.scroll(-(self.pane.rows as i64 / 2));
    }

    fn toggle_follow(&mut self) {
        self.pane.follow = !self.pane.follow;
        match self.followed() {
            Some(v) if self.pane.follow => self.center_on(v),
            None if self.pane.follow => self.status = "follow: register unknown".into(),
            _ => {}
        }
    }

    /// Reads the registers of every thread. If the selected thread exited, falls back to the main thread.
    fn read_threads(&mut self) {
        let (pid, use_ptrace) = (self.args.pid, !self.args.no_ptrace);
        self.threads = proc::threads(pid)
            .into_iter()
            .map(|tid| {
                let (name, state) = proc::thread_stat(pid, tid).unwrap_or_else(|| (String::new(), '?'));
                Thread { tid, name, state, wchan: proc::thread_wchan(pid, tid), regs: proc::registers(pid, tid, use_ptrace) }
            })
            .collect();
        if !self.threads.iter().any(|t| t.tid == self.tid) {
            self.tid = pid;
        }
        self.use_thread();
    }

    fn thread_index(&self) -> Option<usize> {
        self.threads.iter().position(|t| t.tid == self.tid)
    }

    /// Points `sp` and `pc` at the selected thread's registers.
    fn use_thread(&mut self) {
        let regs = self.thread_index().and_then(|i| self.threads[i].regs);
        self.sp = regs.map(|r| r.sp);
        self.pc = regs.map(|r| r.pc);
    }

    /// Selects the thread `n` places after the current one (wrapping) and goes to it.
    fn step_thread(&mut self, n: i64) {
        let len = self.threads.len() as i64;
        if len == 0 {
            return;
        }
        let i = self.thread_index().unwrap_or(0) as i64;
        self.select_thread(self.threads[(i + n).rem_euclid(len) as usize].tid);
    }

    /// Makes `tid` the thread whose registers show, and centers on its PC in the asm view or its SP in hex.
    fn select_thread(&mut self, tid: i32) {
        self.tid = tid;
        self.use_thread();
        match if self.pane.asm_view { self.pc } else { self.sp } {
            Some(a) => self.center_on(a),
            None => self.status = format!("registers of thread {tid} unknown"),
        }
    }

    /// Region name and section at `addr`, e.g. "libc.so.6 .text".
    fn describe(&self, addr: u64) -> String {
        let Some(r) = self.regions.iter().find(|r| (r.start..r.end).contains(&addr)) else {
            return "unmapped".into();
        };
        match self.sections(r).find(|(a, b, _)| (*a..*b).contains(&addr)) {
            Some((_, _, s)) => format!("{} {}", r.name(), s.name),
            None => r.name().to_string(),
        }
    }

    fn open_picker(&mut self) {
        let mut p = Picker { tab: Tab::Regions, queries: Default::default(), list: ListState::default(), area: Rect::default() };
        self.picker_home(&mut p);
        self.picker = Some(p);
    }

    /// Every entry of a picker tab, in sidebar order for regions and /proc order for threads.
    fn picker_entries(&self, tab: Tab) -> Vec<Entry> {
        match tab {
            Tab::Regions => self
                .places()
                .into_iter()
                .map(|p| {
                    let r = &self.regions[p.region];
                    let path = if r.path.is_empty() { "[anon]" } else { &r.path };
                    let (text, style) = match &p.section {
                        // The region's name goes after a section, so "libc text" finds libc's .text.
                        Some(name) => (format!("{:012x}   └ {name}  {}", p.start, r.name()), Style::new().green()),
                        None if r.perms.starts_with('r') => (format!("{:012x} {} {path}", r.start, r.perms), Style::new()),
                        None => (format!("{:012x} {} {path}", r.start, r.perms), Style::new().dark_gray()),
                    };
                    Entry { text, style, pick: Pick::Addr(p.start) }
                })
                .collect(),
            Tab::Threads => self
                .threads
                .iter()
                .map(|t| {
                    let hex = |v: Option<u64>| v.map_or("?".into(), |v| format!("{v:x}"));
                    let (sp, pc) = (t.regs.map(|r| r.sp), t.regs.map(|r| r.pc));
                    let mark = if t.tid == self.tid { "▶" } else { " " };
                    let main = if t.tid == self.args.pid { "main" } else { "" };
                    let mut at = pc.map_or(String::new(), |pc| self.describe(pc));
                    if let Some(w) = &t.wchan {
                        at += &format!("  syscall, waiting in {w}");
                    }
                    let text = format!("{mark} {:<7} {} {:<15} {main:<4}  sp {:<12}  pc {:<12}  {at}", t.tid, t.state, t.name, hex(sp), hex(pc));
                    let style = if t.tid == self.tid { Style::new().yellow().bold() } else { Style::new() };
                    Entry { text, style, pick: Pick::Thread(t.tid) }
                })
                .collect(),
        }
    }

    /// Entries of the picker's tab that match its query, with the matched char positions.
    fn picker_matches(&self, p: &Picker) -> Vec<(Entry, Vec<usize>)> {
        let query = &p.queries[p.tab as usize];
        self.picker_entries(p.tab).into_iter().filter_map(|e| fuzzy_any_order(query, &e.text).map(|hits| (e, hits))).collect()
    }

    /// Selects the current region or thread when the query is empty, else the best (first) match.
    fn picker_home(&self, p: &mut Picker) {
        let current = match p.tab {
            _ if !p.queries[p.tab as usize].is_empty() => 0,
            Tab::Regions => self.current_place(&self.places()).unwrap_or(0),
            Tab::Threads => self.thread_index().unwrap_or(0),
        };
        let n = self.picker_matches(p).len();
        p.list.select((n > 0).then(|| current.min(n - 1)));
    }

    fn picker_move(&self, p: &mut Picker, delta: i64) {
        let n = self.picker_matches(p).len() as i64;
        let at = p.list.selected().unwrap_or(0) as i64;
        p.list.select((n > 0).then(|| (at + delta).clamp(0, n - 1) as usize));
    }

    /// Goes to the picker entry at `i` among the matches. False if there is none.
    fn picker_choose(&mut self, p: &Picker, i: usize) -> bool {
        let Some((e, _)) = self.picker_matches(p).into_iter().nth(i) else {
            return false;
        };
        match e.pick {
            Pick::Addr(a) => self.goto(a),
            Pick::Thread(t) => self.select_thread(t),
        }
        true
    }

    /// Keys while the picker is open. Returns false to close it.
    fn picker_key(&mut self, p: &mut Picker, key: KeyEvent) -> bool {
        let ctrl = key.modifiers.contains(KeyModifiers::CONTROL);
        let page = p.area.height.max(1) as i64;
        let tab = p.tab as usize;
        match key.code {
            KeyCode::Esc => return false,
            KeyCode::Char('c') if ctrl => return false,
            KeyCode::Enter => {
                let i = p.list.selected().unwrap_or(0);
                return !self.picker_choose(p, i);
            }
            KeyCode::Tab | KeyCode::BackTab => {
                p.tab = if p.tab == Tab::Regions { Tab::Threads } else { Tab::Regions };
                p.list = ListState::default();
                self.picker_home(p);
            }
            KeyCode::Down => self.picker_move(p, 1),
            KeyCode::Up => self.picker_move(p, -1),
            KeyCode::Char('n' | 'j') if ctrl => self.picker_move(p, 1),
            KeyCode::Char('p' | 'k') if ctrl => self.picker_move(p, -1),
            KeyCode::PageDown => self.picker_move(p, page),
            KeyCode::PageUp => self.picker_move(p, -page),
            KeyCode::Char('u') if ctrl => {
                p.queries[tab].clear();
                self.picker_home(p);
            }
            KeyCode::Backspace => {
                p.queries[tab].pop();
                self.picker_home(p);
            }
            KeyCode::Char(c) if !ctrl => {
                p.queries[tab].push(c);
                self.picker_home(p);
            }
            _ => {}
        }
        true
    }

    /// Mouse while the picker is open: the wheel moves the selection, a click on an entry goes there.
    /// Returns false to close it.
    fn picker_mouse(&mut self, p: &mut Picker, m: MouseEvent) -> bool {
        let (x, y) = (m.column, m.row);
        match m.kind {
            MouseEventKind::ScrollDown => self.picker_move(p, 3),
            MouseEventKind::ScrollUp => self.picker_move(p, -3),
            MouseEventKind::Down(MouseButton::Left) if p.area.contains(Position { x, y }) => {
                return !self.picker_choose(p, p.list.offset() + (y - p.area.y) as usize);
            }
            _ => {}
        }
        true
    }

    fn draw_picker(&self, f: &mut Frame, p: &mut Picker) {
        let screen = f.area();
        let width = (screen.width * 4 / 5).clamp(screen.width.min(40), 140);
        let height = (screen.height * 3 / 5).clamp(screen.height.min(8), screen.height);
        let area = Rect {
            x: screen.x + (screen.width - width) / 2,
            y: screen.y + (screen.height - height) / 2,
            width,
            height,
        };
        let mut tabs: Vec<Span> = vec![" ".into()];
        for (tab, name) in [(Tab::Regions, " Regions "), (Tab::Threads, " Threads ")] {
            tabs.push(if tab == p.tab { name.black().on_cyan().bold() } else { name.dark_gray() });
            tabs.push(" ".into());
        }
        let matches = self.picker_matches(p);
        let total = self.picker_entries(p.tab).len();
        let block = Block::bordered()
            .border_style(Style::new().cyan())
            .title(Line::from(tabs))
            .title_bottom(Line::from(" Tab switch  Enter go  Esc close ".dark_gray()))
            .title_bottom(Line::from(format!(" {}/{total} ", matches.len())).right_aligned());
        let inner = block.inner(area);
        f.render_widget(Clear, area);
        f.render_widget(block, area);

        let [input, list] = Layout::vertical([Constraint::Length(1), Constraint::Fill(1)]).areas(inner);
        let query = p.queries[p.tab as usize].clone();
        f.render_widget(Paragraph::new(Line::from(vec!["> ".cyan().bold(), query.into(), "█".into()])), input);
        let items = matches.iter().map(|(e, hits)| {
            let spans: Vec<Span> =
                e.text.chars().enumerate().map(|(i, c)| Span::styled(c.to_string(), if hits.contains(&i) { SEARCH_HIT } else { e.style })).collect();
            ListItem::new(Line::from(spans))
        });
        f.render_stateful_widget(List::new(items).highlight_style(Style::new().reversed()), list, &mut p.list);
        p.area = list;
    }

    fn load_elf(&mut self) {
        for r in &self.regions {
            if r.path.starts_with('/') && !self.elf.contains_key(&r.path) {
                self.elf.insert(r.path.clone(), proc::read_sections(self.args.pid, &r.path));
            }
        }
    }

    /// Sections of the file behind `r` that `r` maps, with their address ranges.
    fn sections<'a>(&'a self, r: &'a Region) -> impl Iterator<Item = (u64, u64, &'a Section)> {
        self.elf.get(&r.path).into_iter().flatten().filter_map(move |s| proc::place(r, s).map(|(a, b)| (a, b, s)))
    }

    /// Parts of mapped ELF files outside their executable sections: headers, .rodata, symbol tables, padding.
    /// The asm view shows these as data. Sorted. Regions without a known section table are left out.
    fn data_ranges(&self) -> Vec<(u64, u64)> {
        let mut out = Vec::new();
        for r in &self.regions {
            if self.elf.get(&r.path).is_none_or(|s| s.is_empty()) {
                continue;
            }
            let mut code: Vec<(u64, u64)> = self.sections(r).filter(|s| s.2.exec).map(|(a, b, _)| (a, b)).collect();
            code.sort();
            let mut at = r.start;
            for (a, b) in code {
                if a > at {
                    out.push((at, a));
                }
                at = at.max(b);
            }
            if at < r.end {
                out.push((at, r.end));
            }
        }
        out.sort();
        out
    }

    /// Every region, each followed by the executable sections mapped in it.
    fn places(&self) -> Vec<Place> {
        let mut out = Vec::new();
        for (i, r) in self.regions.iter().enumerate() {
            out.push(Place { start: r.start, end: r.end, region: i, section: None });
            for (start, end, s) in self.sections(r).filter(|s| s.2.exec) {
                out.push(Place { start, end, region: i, section: Some(s.name.clone()) });
            }
        }
        out
    }

    /// Index of the innermost place that contains `self.pane.addr`.
    /// The hex view's top row covers `width` bytes, so a place that starts inside that row counts.
    fn current_place(&self, places: &[Place]) -> Option<usize> {
        let row_end = self.pane.addr + if self.pane.asm_view { 1 } else { self.width() };
        places.iter().rposition(|p| p.start < row_end && self.pane.addr < p.end)
    }

    /// `h` / `l`: moves `n` places back or forward.
    fn step_places(&mut self, places: &[Place], forward: bool, n: i64) {
        let w = if self.pane.asm_view { 1 } else { self.width() };
        for _ in 0..n {
            if let Some(a) = step_place(places.iter().map(|p| p.start), self.pane.addr, forward, w) {
                self.pane.addr = a;
            }
        }
    }

    fn width(&self) -> u64 {
        self.args.width as u64
    }

    fn read(&self, addr: u64, len: usize) -> Vec<Option<u8>> {
        if self.exited {
            proc::read_snapshot(&self.snapshot, &self.regions, addr, len)
        } else {
            proc::read_window(&self.mem, &self.regions, addr, len)
        }
    }

    /// Hex view aligns to rows. Asm view keeps the exact address, since it must start on an instruction.
    fn goto(&mut self, addr: u64) {
        self.pane.addr = if self.pane.asm_view { addr } else { addr - addr % self.width() };
    }

    /// Moves by rows (hex view) or instructions (asm view).
    fn scroll(&mut self, rows: i64) {
        if !self.pane.asm_view {
            self.pane.addr = self.pane.addr.saturating_add_signed(rows * self.width() as i64);
            return;
        }
        let data = self.data_ranges();
        // ponytail: one decode per instruction, so huge counts are capped.
        for _ in 0..rows.unsigned_abs().min(10_000) {
            let next = if rows > 0 {
                let insn = self.dis.decode(&self.read(self.pane.addr, self.dis.row_bytes()), self.pane.addr, 1, &data);
                insn.first().map(|i| i.end())
            } else {
                let start = self.pane.addr.saturating_sub(64);
                self.dis.prev_start(&self.read(start, (self.pane.addr - start) as usize), self.pane.addr, &data)
            };
            // Unreadable memory: move by a fixed step so the view still scrolls.
            self.pane.addr = next.unwrap_or(if rows > 0 { self.pane.addr.saturating_add(16) } else { self.pane.addr.saturating_sub(16) });
        }
    }

    /// Runs `f` with window `i` swapped into `self.pane`.
    fn with_pane<R>(&mut self, i: usize, f: impl FnOnce(&mut Self) -> R) -> R {
        if i == self.focus {
            return f(self);
        }
        std::mem::swap(&mut self.pane, &mut self.panes[i]);
        let r = f(self);
        std::mem::swap(&mut self.pane, &mut self.panes[i]);
        r
    }

    fn set_focus(&mut self, i: usize) {
        std::mem::swap(&mut self.pane, &mut self.panes[self.focus]);
        self.focus = i;
        std::mem::swap(&mut self.pane, &mut self.panes[i]);
    }

    /// `Ctrl-w` followed by `key`: vim's window commands.
    fn window_command(&mut self, key: KeyCode) {
        let n = self.panes.len();
        match key {
            KeyCode::Char('v' | 's') => {
                self.panes.insert(self.focus + 1, Pane { width: None, ..self.pane.clone() });
                self.set_focus(self.focus + 1);
            }
            KeyCode::Char(c @ ('<' | '>')) => {
                let w = self.pane.width.unwrap_or(self.pane_areas.get(self.focus).map_or(80, |a| a.width));
                self.pane.width = Some(if c == '>' { w + 4 } else { w.saturating_sub(4).max(10) });
            }
            KeyCode::Char('=') => {
                self.pane.width = None;
                self.panes.iter_mut().for_each(|p| p.width = None);
            }
            KeyCode::Char('c' | 'q') if n > 1 => {
                self.panes.remove(self.focus);
                self.focus = self.focus.min(n - 2);
                std::mem::swap(&mut self.pane, &mut self.panes[self.focus]);
            }
            KeyCode::Char('c' | 'q') => self.status = "cannot close the last window".into(),
            KeyCode::Char('w') => self.set_focus((self.focus + 1) % n),
            KeyCode::Char('h') | KeyCode::Left => self.set_focus(self.focus.saturating_sub(1)),
            KeyCode::Char('l') | KeyCode::Right => self.set_focus((self.focus + 1).min(n - 1)),
            _ => {}
        }
    }

    /// Window `i` whose right border (or the next window's left border) is at `x`. Not the last window.
    fn window_border_at(&self, x: u16, y: u16) -> Option<usize> {
        let areas = &self.pane_areas;
        (0..areas.len().saturating_sub(1)).find(|&i| {
            let border = areas[i].right();
            (x == border || x + 1 == border) && (areas[i].y..areas[i].bottom()).contains(&y)
        })
    }

    fn pane_at(&self, x: u16, y: u16) -> Option<usize> {
        self.pane_areas.iter().position(|a| a.contains(Position { x, y }))
    }

    fn resize_side(&mut self, delta: i64) {
        let w = self.side_width.unwrap_or(self.side_area.width) as i64;
        self.side_width = Some((w + delta).clamp(0, 200) as u16);
    }

    /// Wheel scrolls the view. A click on a sidebar entry goes there. Dragging the sidebar border resizes it.
    fn on_mouse(&mut self, m: MouseEvent) {
        if let Some(mut p) = self.picker.take() {
            if self.picker_mouse(&mut p, m) {
                self.picker = Some(p);
            }
            return;
        }
        let (x, y) = (m.column, m.row);
        // The column where the view's left border starts. The sidebar's right border is just before it.
        let border = self.side_area.right();
        match m.kind {
            // The wheel scrolls whichever pane is under the pointer. The offset is clamped at the next draw.
            MouseEventKind::ScrollDown if self.side_area.contains(Position { x, y }) => self.side_offset += 3,
            MouseEventKind::ScrollUp if self.side_area.contains(Position { x, y }) => self.side_offset = self.side_offset.saturating_sub(3),
            MouseEventKind::ScrollDown | MouseEventKind::ScrollUp => {
                let rows = if m.kind == MouseEventKind::ScrollDown { 3 } else { -3 };
                let i = self.pane_at(x, y).unwrap_or(self.focus);
                self.with_pane(i, |app| app.scroll(rows));
            }
            MouseEventKind::Down(MouseButton::Left) if x == border || x + 1 == border => self.dragging = Some(Drag::Sidebar),
            // Between two windows: the right border of window i, or the left border of window i + 1.
            MouseEventKind::Down(MouseButton::Left) if self.window_border_at(x, y).is_some() => {
                self.dragging = self.window_border_at(x, y).map(Drag::Window);
            }
            MouseEventKind::Down(MouseButton::Left) if self.side_area.contains(Position { x, y }) => {
                // The list starts one row below the sidebar's top border.
                let row = y.checked_sub(self.side_area.y + 1).filter(|r| *r + 2 < self.side_area.height);
                if let Some(p) = row.and_then(|r| self.places().into_iter().nth(self.side_offset + r as usize)) {
                    self.goto(p.start);
                }
            }
            MouseEventKind::Down(MouseButton::Left) => {
                if let Some(i) = self.pane_at(x, y) {
                    self.set_focus(i);
                }
            }
            MouseEventKind::Drag(MouseButton::Left) => match self.dragging {
                Some(Drag::Sidebar) => self.side_width = Some(x + 1),
                Some(Drag::Window(i)) => {
                    let left = self.pane_areas[i].x;
                    self.with_pane(i, |app| app.pane.width = Some((x + 1).saturating_sub(left).max(10)));
                }
                None => {}
            },
            MouseEventKind::Up(MouseButton::Left) => self.dragging = None,
            _ => {}
        }
    }

    /// Returns false to quit.
    fn on_key(&mut self, key: KeyEvent) -> bool {
        self.status.clear();
        if let Some(mut p) = self.picker.take() {
            if self.picker_key(&mut p, key) {
                self.picker = Some(p);
            }
            return true;
        }
        if let Some((kind, text)) = self.prompt.as_mut() {
            let kind = *kind;
            match key.code {
                KeyCode::Char(c) if kind == '/' || c.is_ascii_hexdigit() || c == 'x' => text.push(c),
                KeyCode::Backspace => {
                    text.pop();
                }
                KeyCode::Enter if kind == ':' => {
                    match parse_hex(text) {
                        Ok(a) => self.goto(a),
                        Err(e) => self.status = e,
                    }
                    self.prompt = None;
                }
                KeyCode::Enter => self.prompt = None,
                KeyCode::Esc => {
                    if kind == '/' {
                        self.search.clear();
                    }
                    self.prompt = None;
                }
                _ => {}
            }
            // Search updates live while typing.
            if let Some(('/', text)) = &self.prompt {
                self.search = text.clone();
            }
            return true;
        }

        let ctrl = key.modifiers.contains(KeyModifiers::CONTROL);
        let pending = std::mem::take(&mut self.pending);
        if pending == "^W" {
            self.window_command(key.code);
            return true;
        }
        // Count prefix, e.g. "10j". A leading 0 is not a count, same as vim.
        if let KeyCode::Char(c @ '0'..='9') = key.code {
            if !ctrl && (c != '0' || !pending.is_empty()) && pending.bytes().all(|b| b.is_ascii_digit()) {
                self.pending = pending + &c.to_string();
                return true;
            }
        }
        let n = pending.trim_end_matches('g').parse::<i64>().unwrap_or(1).clamp(1, 1 << 20);
        let page = self.pane.rows.max(1) as i64;
        let places = self.places();
        let here = self.current_place(&places).map(|i| (places[i].start, places[i].end));

        match key.code {
            KeyCode::Char('c') if ctrl => return false,
            KeyCode::Char('w') if ctrl => self.pending = "^W".into(),
            KeyCode::Char('p') if ctrl => self.open_picker(),
            KeyCode::Char('d') if ctrl => self.scroll(n * (page / 2).max(1)),
            KeyCode::Char('u') if ctrl => self.scroll(-n * (page / 2).max(1)),
            KeyCode::Char('f') if ctrl => self.scroll(n * page),
            KeyCode::Char('b') if ctrl => self.scroll(-n * page),
            _ if ctrl => {}
            KeyCode::Char('q') => return false,
            KeyCode::Esc => self.search.clear(),
            KeyCode::Char('j') | KeyCode::Down => self.scroll(n),
            KeyCode::Char('k') | KeyCode::Up => self.scroll(-n),
            KeyCode::PageDown => self.scroll(n * page),
            KeyCode::Char(' ') if self.exited => self.status = "process exited".into(),
            KeyCode::Char(' ') => match proc::set_paused(self.args.pid, !self.paused) {
                Ok(()) => self.paused = !self.paused,
                Err(e) => self.status = format!("cannot pause: {e}"),
            },
            KeyCode::PageUp => self.scroll(-n * page),
            KeyCode::Char('g') if pending.ends_with('g') => {
                if let Some((start, _)) = here {
                    self.goto(start);
                }
            }
            KeyCode::Char('g') => self.pending = pending + "g",
            KeyCode::Char('G') => {
                if let Some((start, end)) = here {
                    self.goto(end);
                    self.scroll(-page);
                    if self.pane.addr < start {
                        self.goto(start);
                    }
                }
            }
            KeyCode::Char(c @ ('h' | 'l')) => self.step_places(&places, c == 'l', n),
            KeyCode::Left => self.step_places(&places, false, n),
            KeyCode::Right => self.step_places(&places, true, n),
            KeyCode::Char('s') => match self.sp {
                Some(sp) => self.center_on(sp),
                None => self.status = "stack pointer unknown".into(),
            },
            KeyCode::Char('p') => match self.pc {
                Some(pc) => {
                    self.pane.asm_view = true;
                    self.center_on(pc);
                }
                None => self.status = "program counter unknown".into(),
            },
            KeyCode::Char('f') => self.toggle_follow(),
            KeyCode::Char('t') => self.step_thread(n),
            KeyCode::Char('T') => self.step_thread(-n),
            KeyCode::Char('<') => self.resize_side(-2 * n),
            KeyCode::Char('>') => self.resize_side(2 * n),
            KeyCode::Char('=') => self.side_width = None,
            KeyCode::Tab => {
                self.pane.asm_view = !self.pane.asm_view;
                self.goto(self.pane.addr);
            }
            KeyCode::Char(':') => self.prompt = Some((':', String::new())),
            KeyCode::Char('/') => self.prompt = Some(('/', String::new())),
            KeyCode::Char('n') => self.find(true),
            KeyCode::Char('N') => self.find(false),
            _ => {}
        }
        true
    }

    /// Marker and address for a row covering `addr..addr + len`: green ▶ for the PC, yellow ▶ for the SP.
    fn row_head(&self, addr: u64, len: u64) -> [Span<'static>; 2] {
        let has = |reg: Option<u64>| reg.is_some_and(|v| (addr..addr + len).contains(&v));
        let (mark, style) = if has(self.pc) {
            ("▶ ", Style::new().green().bold())
        } else if has(self.sp) {
            ("▶ ", Style::new().yellow().bold())
        } else {
            ("  ", Style::new().dark_gray())
        };
        [Span::styled(mark, style), Span::styled(format!("{addr:012x} "), style)]
    }

    /// Rows starting in `lo..hi`, as (start, end, text). Hex rows are aligned to the row width.
    /// Asm rows are decoded from `lo`. The last instruction may run past `hi`.
    fn rows_in(&self, lo: u64, hi: u64) -> Vec<(u64, u64, String)> {
        if self.pane.asm_view {
            let bytes = self.read(lo, (hi - lo) as usize + self.dis.row_bytes());
            let insns = self.dis.decode(&bytes, lo, usize::MAX, &self.data_ranges());
            insns.iter().take_while(|i| i.addr < hi).map(|i| (i.addr, i.end(), insn_text(i))).collect()
        } else {
            let w = self.width();
            let lo = lo - lo % w;
            let bytes = self.read(lo, (hi - lo).div_ceil(w) as usize * w as usize);
            let row = |n: usize, c: &[Option<u8>]| (lo + n as u64 * w, lo + (n as u64 + 1) * w, c.iter().map(|b| ascii(*b)).collect());
            bytes.chunks(w as usize).enumerate().map(|(n, c)| row(n, c)).collect()
        }
    }

    /// `n` / `N`: puts the next (or previous) matching row at the top of the page.
    /// Scans readable regions (only executable ones in the asm view) and skips unmapped gaps.
    // ponytail: scans are capped per keypress. Backward asm scans decode from the chunk start, so
    // x86 can misread the first few instructions of each 64 KB chunk.
    fn find(&mut self, forward: bool) {
        if self.search.is_empty() {
            self.status = "no search, press / first".into();
            return;
        }
        let (chunk, limit) = if self.pane.asm_view { (1 << 16, 4 << 20) } else { (self.width() << 16, 64 << 20) };
        let mut ranges = Vec::new();
        for r in self.regions.iter().filter(|r| r.perms.starts_with('r')) {
            if !self.pane.asm_view {
                ranges.push((r.start, r.end));
            } else if r.perms.contains('x') || self.elf.get(&r.path).is_some_and(|s| !s.is_empty()) {
                // Code, plus mapped files whose data the asm view can show as strings. Anonymous data would only
                // decode as junk instructions.
                ranges.push((r.start, r.end));
            }
        }
        if !forward {
            ranges.reverse();
        }
        let here = self.pane.addr;
        let mut scanned = 0;
        for (start, end) in ranges {
            if forward {
                let mut lo = start.max(here);
                while lo < end && scanned < limit {
                    let hi = (lo + chunk).min(end);
                    let rows = self.rows_in(lo, hi);
                    if let Some((a, _, _)) = rows.iter().find(|(a, _, t)| *a > here && fuzzy(&self.search, t).is_some()) {
                        return self.goto(*a);
                    }
                    scanned += hi - lo;
                    // Continue where the last row ended, so asm decoding stays in sync.
                    lo = rows.last().map_or(hi, |r| r.1);
                }
            } else {
                let mut hi = end.min(here);
                while hi > start && scanned < limit {
                    let lo = hi.saturating_sub(chunk).max(start);
                    let rows = self.rows_in(lo, hi);
                    if let Some((a, _, _)) = rows.iter().rev().find(|(a, _, t)| *a < here && fuzzy(&self.search, t).is_some()) {
                        return self.goto(*a);
                    }
                    scanned += hi - lo;
                    hi = lo;
                }
            }
        }
        let dir = if forward { "below" } else { "above" };
        self.status = if scanned >= limit { format!("no match within {} MB {dir}", limit >> 20) } else { format!("no match {dir}") };
    }

    /// Positions of the search match in `text`. None when a search is active and `text` does not match.
    fn search_hits(&self, text: &str) -> Option<Vec<usize>> {
        if self.search.is_empty() { Some(Vec::new()) } else { fuzzy(&self.search, text) }
    }

    /// Dims rows that do not match the active search.
    fn dim_unless(&self, matched: bool, line: Line<'static>) -> Line<'static> {
        if matched { line } else { line.dim() }
    }

    fn byte_style(&self, addr: u64, b: Option<u8>) -> Style {
        let s = match b {
            None | Some(0) => Style::new().dark_gray(),
            Some(0x20..=0x7e) => Style::new().cyan(),
            Some(_) => Style::new(),
        };
        if self.pc == Some(addr) {
            s.green().bold().underlined()
        } else if self.sp == Some(addr) {
            s.yellow().bold().underlined()
        } else if self.changed.contains_key(&addr) {
            s.white().on_red().bold()
        } else {
            s
        }
    }

    fn draw(&mut self, f: &mut Frame) {
        let [main, status] = Layout::vertical([Constraint::Fill(1), Constraint::Length(1)]).areas(f.area());
        // Hex row: marker, address, 3 chars per byte plus a gap per 8-byte group, optional ASCII column, borders.
        let w = self.args.width as usize;
        let row_width = 15 + 3 * w + w.div_ceil(8) + if self.args.print_bytes { 0 } else { w + 4 } + 2;
        let side_width = match self.side_width {
            // Keep at least a sliver of the view so its border can still be grabbed.
            Some(w) => w.min(main.width.saturating_sub(4)),
            None if (main.width as usize) >= 32 + row_width => 32,
            None => 0,
        };
        let [side, hex] = Layout::horizontal([Constraint::Length(side_width), Constraint::Fill(1)]).areas(main);
        self.side_area = side;
        let places = self.places();
        let current = self.current_place(&places);

        // Region list. It keeps its own scroll position, and follows the view only when the current entry changes.
        let height = side.height.saturating_sub(2) as usize;
        if current != self.side_current {
            if let Some(c) = current {
                if c < self.side_offset {
                    self.side_offset = c;
                } else if c >= self.side_offset + height {
                    self.side_offset = c + 1 - height;
                }
            }
            self.side_current = current;
        }
        self.side_offset = self.side_offset.min(places.len().saturating_sub(height));
        let items = places.iter().enumerate().skip(self.side_offset).map(|(i, p)| {
            let r = &self.regions[p.region];
            let line = match &p.section {
                Some(name) => Line::from(vec![format!("{:012x}   └ ", p.start).dark_gray(), name.clone().green()]),
                None => {
                    let line = Line::from(vec![format!("{:012x} ", r.start).dark_gray(), format!("{} ", r.perms).into(), r.name().to_string().into()]);
                    if r.perms.starts_with('r') { line } else { line.dark_gray() }
                }
            };
            // Item style fills the whole row, like List's highlight did.
            let item = ListItem::new(line);
            if Some(i) == current { item.style(Style::new().reversed()) } else { item }
        });
        f.render_widget(List::new(items).block(Block::bordered().title(" Regions ")), side);

        // Windows, side by side.
        // A resized window keeps its width. Otherwise a hex window needs only its row width, and asm windows share the rest.
        let sizes = (0..self.panes.len()).map(|i| {
            let p = if i == self.focus { &self.pane } else { &self.panes[i] };
            match p.width {
                Some(w) => Constraint::Length(w),
                None if p.asm_view => Constraint::Fill(1),
                None => Constraint::Max(row_width as u16),
            }
        });
        let areas = Layout::horizontal(sizes.collect::<Vec<_>>()).split(hex);
        self.pane_areas = areas.to_vec();
        for (i, area) in areas.iter().enumerate() {
            let focused = i == self.focus && self.panes.len() > 1;
            self.with_pane(i, |app| app.draw_pane(f, *area, &places, focused));
        }

        self.draw_status(f, status);
        if let Some(mut p) = self.picker.take() {
            self.draw_picker(f, &mut p);
            self.picker = Some(p);
        }
    }

    fn draw_pane(&mut self, f: &mut Frame, area: Rect, places: &[Place], focused: bool) {
        let region = self.current_place(places).map(|i| &self.regions[places[i].region]);
        let section = region.and_then(|r| self.sections(r).find(|(a, b, _)| (*a..*b).contains(&self.pane.addr)));
        let section = section.map_or(String::new(), |(_, _, s)| format!("{} ", s.name));
        let title = match region {
            Some(r) => format!(
                " {} {} {:x}-{:x} off {:x} dev {} inode {} ",
                if r.path.is_empty() { "[anon]" } else { &r.path },
                r.perms, r.start, r.end, r.offset, r.dev, r.inode
            ),
            None => " unmapped ".into(),
        };
        let mode = if self.pane.asm_view { " asm " } else { " hex " };
        let mut head = vec![mode.black().on_cyan()];
        if self.pane.follow {
            head.push(if self.pane.asm_view { " follow pc ".black().on_green() } else { " follow sp ".black().on_yellow() });
        }
        head.extend([format!(" {section}").green().bold(), title.into()]);
        let block = Block::bordered().title(Line::from(head));
        // With several windows, the focused one has a cyan border.
        let block = if focused { block.border_style(Style::new().cyan().bold()) } else { block };
        self.pane.rows = block.inner(area).height as usize;
        let lines = if self.pane.asm_view { self.asm_lines() } else { self.hex_lines() };
        f.render_widget(Paragraph::new(lines).block(block), area);
    }

    fn draw_status(&mut self, f: &mut Frame, status: Rect) {
        let line = if let Some((kind, text)) = &self.prompt {
            let help = if *kind == ':' { "  hex address, Enter / Esc" } else { "  fuzzy search on this page, Enter keeps it, Esc clears" };
            Line::from(vec![kind.to_string().bold(), text.clone().into(), "█".into(), help.dark_gray()])
        } else {
            let hex = |v: Option<u64>| v.map_or("?".into(), |v| format!("{v:x}"));
            let mut spans: Vec<Span> = vec![
                format!(" pid {} ", self.args.pid).black().on_cyan(),
            ];
            if self.threads.len() > 1 {
                let i = self.thread_index().map_or(0, |i| i + 1);
                spans.push(format!(" tid {} {i}/{} ", self.tid, self.threads.len()).black().on_light_cyan());
            }
            spans.push(format!(" sp {} ", hex(self.sp)).black().on_yellow());
            spans.push(format!(" pc {} ", hex(self.pc)).black().on_green());
            if self.exited {
                spans.push(" EXITED: showing memory from the last refresh ".white().on_red().bold());
            } else if self.paused {
                spans.push(" PAUSED ".white().on_red().bold());
            }
            if !self.status.is_empty() {
                spans.push(format!(" {} ", self.status).white().on_red());
            }
            if !self.pending.is_empty() {
                spans.push(format!(" {} ", self.pending).bold().reversed());
            }
            if !self.search.is_empty() {
                spans.push(format!(" /{} ", self.search).black().on_light_yellow());
            }
            for (key, what) in [("j/k", "row"), ("^d/^u", "half page"), ("h/l", "region"), ("gg/G", "top/end"), ("s", "sp"), ("p", "pc"), ("t/T", "thread"), ("f", "follow"), ("^p", "find"), ("Space", "pause"), ("Tab", "hex/asm"), ("^w v", "split"), (":", "jump"), ("/", "search"), ("q", "quit")] {
                spans.push(format!("  {key}").bold());
                spans.push(format!(" {what}").dark_gray());
            }
            Line::from(spans)
        };
        f.render_widget(Paragraph::new(line), status);
    }

    fn hex_lines(&mut self) -> Vec<Line<'static>> {
        let w = self.args.width as usize;
        let bytes = self.read(self.pane.addr, self.pane.rows * w);
        self.pane.shown_end = self.pane.addr + bytes.len() as u64;

        let now = Instant::now();
        let (paddr, pbytes) = std::mem::replace(&mut self.pane.prev, (self.pane.addr, bytes.clone()));
        for (i, b) in bytes.iter().enumerate() {
            let a = self.pane.addr + i as u64;
            let old = a.checked_sub(paddr).and_then(|o| pbytes.get(o as usize));
            if let (Some(Some(old)), Some(b)) = (old, b) {
                if old != b {
                    self.changed.insert(a, now);
                }
            }
        }
        self.changed.retain(|_, t| now - *t < FLASH);

        bytes
            .chunks(w)
            .enumerate()
            .map(|(row, chunk)| {
                let base = self.pane.addr + (row * w) as u64;
                let ascii: Vec<char> = chunk.iter().map(|b| ascii(*b)).collect();
                let hits = self.search_hits(&ascii.iter().collect::<String>());
                let style = |i: usize, b: Option<u8>| match &hits {
                    Some(h) if h.contains(&i) => SEARCH_HIT,
                    _ => self.byte_style(base + i as u64, b),
                };
                let mut spans = self.row_head(base, w as u64).to_vec();
                for (i, b) in chunk.iter().enumerate() {
                    spans.push(if i % 8 == 0 { "  ".into() } else { " ".into() });
                    let text = b.map_or("··".into(), |b| format!("{b:02x}"));
                    spans.push(Span::styled(text, style(i, *b)));
                }
                if !self.args.print_bytes {
                    spans.push("  │".dark_gray());
                    for (i, (c, b)) in ascii.iter().zip(chunk).enumerate() {
                        spans.push(Span::styled(c.to_string(), style(i, *b)));
                    }
                    spans.push("│".dark_gray());
                }
                self.dim_unless(hits.is_some(), Line::from(spans))
            })
            .collect()
    }

    fn asm_lines(&mut self) -> Vec<Line<'static>> {
        let bytes = self.read(self.pane.addr, self.pane.rows * self.dis.row_bytes());
        let insns = self.dis.decode(&bytes, self.pane.addr, self.pane.rows, &self.data_ranges());
        self.pane.shown_end = insns.last().map_or(self.pane.addr, |i| i.end());
        if insns.is_empty() {
            return vec![Line::from(format!("{:012x}  unreadable", self.pane.addr)).dark_gray()];
        }
        insns
            .iter()
            .map(|i| {
                let at_pc = self.pc == Some(i.addr);
                // Show up to 8 bytes. Longer x86 instructions end with "+".
                let mut raw: String = i.bytes.iter().take(8).map(|b| format!("{b:02x} ")).collect();
                if i.bytes.len() > 8 {
                    raw.push('+');
                }
                let mnemonic = format!("{:<8} ", i.mnemonic);
                let mnemonic_style = match i.kind {
                    Kind::Jump => Style::new().yellow(),
                    Kind::Call => Style::new().magenta(),
                    Kind::Ret => Style::new().red(),
                    Kind::Str | Kind::Bytes => Style::new().dark_gray(),
                    Kind::Plain => Style::new().cyan(),
                };
                let operands_style = match i.kind {
                    Kind::Str => Style::new().green(),
                    Kind::Bytes => Style::new().dark_gray(),
                    _ if at_pc => Style::new().bold(),
                    _ => Style::new(),
                };
                let text = insn_text(i);
                let hits = self.search_hits(&text);
                let [mark, addr] = self.row_head(i.addr, i.bytes.len() as u64);
                let mut spans = vec![mark, addr, format!(" {raw:<25} ").dark_gray()];
                spans.extend(text.chars().enumerate().map(|(n, c)| {
                    let hit = hits.as_ref().is_some_and(|h| h.contains(&n));
                    let style = if hit { SEARCH_HIT } else if n < mnemonic.len() { mnemonic_style } else { operands_style };
                    Span::styled(c.to_string(), style)
                }));
                self.dim_unless(hits.is_some(), Line::from(spans))
            })
            .collect()
    }
}
