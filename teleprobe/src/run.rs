use std::collections::{BTreeMap, HashSet};
use std::convert::TryInto;
use std::fmt::Write;
use std::io::Cursor;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};

use anyhow::{anyhow, bail};
use defmt_decoder::{DecodeError, Location, StreamDecoder, Table};
use log::{info, warn};
use object::ObjectSymbol;
use object::read::{File as ElfFile, Object as _, ObjectSection as _};
use probe_rs::config::{MemoryRegion, Registry};
use probe_rs::flashing::{DownloadOptions, ElfLoader, ElfOptions, ImageContext};
use probe_rs::{Core, MemoryInterface, RegisterId, Session};
use probe_rs_debug::{DebugInfo, DebugRegisters};

use crate::rtt::RttReader;

pub const LR: RegisterId = RegisterId(14);
pub const PC: RegisterId = RegisterId(15);
pub const SP: RegisterId = RegisterId(13);
pub const XPSR: RegisterId = RegisterId(16);

const THUMB_BIT: u32 = 1;
const TIMEOUT: Duration = Duration::from_secs(1);

const POLL_SLEEP_MILLIS: u64 = 100;

pub struct Options {
    pub do_flash: bool,
    pub deadline: Option<Instant>,
    /// Skip the post-load `reset_and_halt` that normally happens right before
    /// PC/SP/VTOR are written. Some chips (e.g. NXP RT685S, RP23xx) power-cycle
    /// on-chip SRAM during a warm reset, which corrupts the program we just
    /// loaded.
    ///
    /// This is OR-ed with a chip-name auto-detect inside `run`, so RP23xx
    /// always skips regardless of this flag.
    pub skip_reset: bool,
    /// When set, the run halts the core and fails at the next poll.
    pub cancel: Option<Arc<AtomicBool>>,
}

impl Default for Options {
    fn default() -> Self {
        Self {
            do_flash: true,
            deadline: None,
            skip_reset: false,
            cancel: None,
        }
    }
}

pub fn run(sess: &mut Session, elf_bytes: &[u8], opts: Options) -> anyhow::Result<()> {
    let mut r = Runner::new(sess, elf_bytes, opts)?;
    r.run(sess)?;
    Ok(())
}

struct Runner {
    opts: Options,

    _main_addr: u32,
    _vector_table: VectorTable,

    rtt: RttReader,
    defmt_table: Box<Table>,
    defmt_locs: BTreeMap<u64, Location>,
    defmt_stream: Box<dyn StreamDecoder>,

    di: DebugInfo,

    exports: BTreeMap<String, (u32, u64)>,
}

unsafe fn fuck_it<'b, T>(wtf: &T) -> &'b T {
    unsafe { std::mem::transmute(wtf) }
}

impl Runner {
    fn new(sess: &mut Session, elf_bytes: &[u8], opts: Options) -> anyhow::Result<Self> {
        let elf = ElfFile::parse(elf_bytes)?;

        let di = DebugInfo::from_raw(elf_bytes)?;

        let table = get_defmt_table_from(elf_bytes)?;
        let locs = table.get_locations(elf_bytes)?;
        if !table.is_empty() && locs.is_empty() {
            log::warn!("insufficient DWARF info; compile your program with `debug = 2` to enable location info");
        }
        //if !table.indices().all(|idx| locs.contains_key(&(idx as u64))) {
        //    bail!("(BUG) location info is incomplete; it will be omitted from the output");
        //}

        let vector_table = get_vector_table_from(&elf)?;
        log::debug!("vector table: {:x?}", vector_table);

        // Build a map of exported variables, based on addresses found in the
        // '.teleprobe.export' section.
        let export_map = get_exports_from(&elf)?;

        // reset ALL cores other than the main one.
        // This is needed for rp2040 core1.
        for (i, _) in sess.list_cores() {
            if i != 0 {
                sess.core(i)?.reset()?;
            }
        }

        let mut run_from_ram = None;
        for r in &sess.target().memory_map {
            match r {
                MemoryRegion::Ram(r) => {
                    if r.range.contains(&(vector_table.location as u64)) {
                        run_from_ram = Some(true);
                    }
                }
                MemoryRegion::Generic(r) => {
                    if r.range.contains(&(vector_table.location as u64)) {
                        run_from_ram = Some(true);
                    }
                }
                MemoryRegion::Nvm(r) => {
                    if r.range.contains(&(vector_table.location as u64)) {
                        run_from_ram = Some(false);
                    }
                }
            }
        }

        let run_from_ram = match run_from_ram {
            Some(run_from_ram) => run_from_ram,
            None => bail!("vector table not found in known memory region"),
        };

        info!("run_from_ram: {:?}", run_from_ram);

        if !opts.do_flash {
            log::info!("skipped flashing");
        } else {
            sess.core(0)?.reset_and_halt(TIMEOUT)?;

            log::info!("flashing program...");
            let mut dopts = DownloadOptions::new();
            dopts.keep_unwritten_bytes = true;
            dopts.verify = true;

            let mut loader = sess.target().flash_loader();
            let registry = Registry::from_builtin_families();
            loader.load_image(
                &mut ImageContext::new(sess, &registry),
                &mut Cursor::new(&elf_bytes),
                ElfLoader(ElfOptions::default()),
                None,
            )?;
            loader.commit(sess, dopts)?;

            //flashing::download_file_with_options(sess, &opts.elf, Format::Elf, dopts)?;
            log::info!("flashing done!");
        }

        let (rtt_addr, main_addr) = get_rtt_main_from(&elf)?;
        let rtt_addr = rtt_addr.ok_or_else(|| anyhow!("RTT is missing"))?;

        let is_rp23 = sess.target().name.to_ascii_uppercase().starts_with("RP23");
        let skip_reset = opts.skip_reset || is_rp23;

        {
            let mut core = sess.core(0)?;

            // When running from RAM the image was loaded into a core that was already reset and
            // halted, and nothing has run since, so a second reset only does harm: on STM32
            // parts with ECC SRAM the last word written to each bank is still in the bank's
            // read-modify-write buffer and is lost by the reset, and on the STM32U5 a system
            // reset erases SRAM2 unless an option byte says otherwise. Both corrupt whatever
            // part of the image landed there.
            let loaded_into_ram = run_from_ram && opts.do_flash;
            if !skip_reset && !loaded_into_ram {
                core.reset_and_halt(TIMEOUT)?;
            }

            log::debug!("starting device");
            if core.available_breakpoint_units()? == 0 {
                bail!("RTT not supported on device without HW breakpoints");
            }

            if run_from_ram {
                core.write_core_reg(PC, vector_table.reset)?;
                core.write_core_reg(SP, vector_table.initial_sp)?;

                // Write VTOR
                // NOTE this DOES NOT play nice with the softdevice.
                core.write_word_32(0xE000ED08, vector_table.location)?;
                let got_vtor = core.read_word_32(0xE000ED08)?;
                if got_vtor != vector_table.location {
                    panic!(
                        "failed to set VTOR! got {:08x} want {:08x}",
                        got_vtor, vector_table.location
                    )
                }

                // Hacks to get the softdevice to think we're doing a cold boot here.
                //core.write_32(0x2000_005c, &[0]).unwrap();
                //core.write_32(0x2000_0000, &[0x1000, vector_table.location]).unwrap();
            }

            if !run_from_ram {
                // Corrupt the rtt control block so that it's setup fresh again
                // Only do this when running from flash, because when running from RAM the
                // "fake-flashing to RAM" is what initializes it.
                core.write_word_32(rtt_addr as _, 0xdeadc0de)?;

                // RTT control block is initialized pre-main. Run until main before
                // changing to BlockIfFull.
                core.set_hw_breakpoint(main_addr as _)?;
                core.run()?;
                core.wait_for_core_halted(Duration::from_secs(5))?;
                core.clear_hw_breakpoint(main_addr as _)?;
            }

            const OFFSET: u32 = 44;
            const FLAG: u32 = 2; // BLOCK_IF_FULL
            core.write_word_32((rtt_addr + OFFSET) as _, FLAG)?;

            if run_from_ram {
                core.write_8((vector_table.hard_fault & !THUMB_BIT) as _, &[0x00, 0xbe])?;
            } else {
                core.set_hw_breakpoint((vector_table.hard_fault & !THUMB_BIT) as _)?;
            }

            core.run()?;
        }

        let defmt_stream = unsafe { fuck_it(&table) }.new_stream_decoder();

        Ok(Self {
            opts,
            _main_addr: main_addr,
            _vector_table: vector_table,
            defmt_table: table,
            defmt_locs: locs,
            rtt: RttReader::new(rtt_addr),
            defmt_stream,
            di,
            exports: export_map,
        })
    }

    fn poll(&mut self, sess: &mut Session) -> anyhow::Result<()> {
        let current_dir = std::env::current_dir()?;

        let mut data = Vec::new();
        let n = self.rtt.read(&mut sess.core(0)?, &mut data)?;
        if n == 0 {
            // Sleep to reduce CPU usage when defmt didn't return any data.
            std::thread::sleep(Duration::from_millis(POLL_SLEEP_MILLIS));
            return Ok(());
        }
        self.defmt_stream.received(&data);

        loop {
            match self.defmt_stream.decode() {
                Ok(frame) => {
                    let loc = self.defmt_locs.get(&frame.index());

                    let (mut file, mut line) = (None, None);
                    if let Some(loc) = loc {
                        let relpath = if let Ok(relpath) = loc.file.strip_prefix(&current_dir) {
                            relpath
                        } else {
                            // not relative; use full path
                            &loc.file
                        };
                        file = Some(relpath.display().to_string());
                        line = Some(loc.line as u32);
                    };

                    let mut timestamp = String::new();
                    if let Some(ts) = frame.display_timestamp() {
                        timestamp = format!("{} ", ts);
                    }

                    log::logger().log(
                        &log::Record::builder()
                            .level(match frame.level() {
                                Some(level) => match level.as_str() {
                                    "trace" => log::Level::Trace,
                                    "debug" => log::Level::Debug,
                                    "info" => log::Level::Info,
                                    "warn" => log::Level::Warn,
                                    "error" => log::Level::Error,
                                    _ => log::Level::Error,
                                },
                                None => log::Level::Info,
                            })
                            .file(file.as_deref())
                            .line(line)
                            .target("device")
                            //.args(format_args!("{} {:?} {:?}", frame.display_message(), file, line))
                            .args(format_args!("{}{}", timestamp, frame.display_message()))
                            .build(),
                    );
                }
                Err(DecodeError::UnexpectedEof) => break,
                Err(DecodeError::Malformed) => match self.defmt_table.encoding().can_recover() {
                    // if recovery is impossible, abort
                    false => bail!("failed to decode defmt data"),
                    // if recovery is possible, skip the current frame and continue with new data
                    true => log::warn!("failed to decode defmt data"),
                },
            }
        }

        Ok(())
    }

    fn run(&mut self, sess: &mut Session) -> anyhow::Result<()> {
        let mut was_halted = false;

        loop {
            if let Some(deadline) = self.opts.deadline
                && Instant::now() > deadline
            {
                warn!("Deadline exceeded!");
                let mut core = sess.core(0)?;
                self.dump_state(&mut core, true)?;
                bail!("Deadline exceeded")
            }

            if let Some(cancel) = &self.opts.cancel
                && cancel.load(Ordering::Relaxed)
            {
                warn!("Run cancelled!");
                let mut core = sess.core(0)?;
                self.dump_state(&mut core, true)?;
                bail!("Cancelled")
            }

            self.poll(sess)?;

            let mut core = sess.core(0)?;
            let is_halted = core.core_halted()?;

            if is_halted && was_halted {
                break;
            }
            was_halted = is_halted;
        }

        let mut core = sess.core(0)?;

        let is_hardfault = self.dump_state(&mut core, false)?;
        if is_hardfault {
            bail!("Firmware crashed");
        }

        // Look up exported symbols
        for (symbol, (addr, size)) in &self.exports {
            // Symbol size 0 means unknown; fall back to a fixed buffer.
            let len = if *size > 0 { *size as usize } else { 64 };
            let mut buf = vec![0; len];
            /*
            // XXX: Ideally we should use demangling information to
            // either handle references ie bytestrings are stored as
            // pointers to data. But for now, we only support hardcoded
            // byte arrays of length 64.
            let ptr = core.read_word_32(*addr as u64).unwrap();
            let _ = core.read(ptr as u64, &mut buf).unwrap();
            */
            if let Err(e) = core.read(*addr as u64, &mut buf) {
                warn!("Failed to read {symbol}: {e:#}");
                continue;
            }
            match String::from_utf8(buf) {
                Ok(s) => {
                    info!("Found: {} -> {}", symbol, s);
                }
                Err(_) => {
                    warn!("Data for {} not found!", symbol);
                }
            }
        }
        // TODO: Export our wanted symbols?

        Ok(())
    }

    fn traceback(&mut self, core: &mut Core) -> anyhow::Result<()> {
        let mut r = [0; 17];
        for (i, val) in r.iter_mut().enumerate() {
            *val = core.read_core_reg::<u32>(i as u16)?;
        }
        info!(
            "  R0: {:08x}   R1: {:08x}   R2: {:08x}   R3: {:08x}",
            r[0], r[1], r[2], r[3],
        );
        info!(
            "  R4: {:08x}   R5: {:08x}   R6: {:08x}   R7: {:08x}",
            r[4], r[5], r[6], r[7],
        );
        info!(
            "  R8: {:08x}   R9: {:08x}  R10: {:08x}  R11: {:08x}",
            r[8], r[9], r[10], r[11],
        );
        info!(
            " R12: {:08x}   SP: {:08x}   LR: {:08x}   PC: {:08x}",
            r[12], r[13], r[14], r[15],
        );
        info!("XPSR: {:08x}", r[16]);

        info!("");
        info!("Stack:");
        let mut stack = [0u32; 32];
        core.read_32(r[13] as _, &mut stack)?;
        for i in 0..(stack.len() / 4) {
            info!(
                "{:08x}: {:08x} {:08x} {:08x} {:08x}",
                r[13] + i as u32 * 16,
                stack[i * 4],
                stack[i * 4 + 1],
                stack[i * 4 + 2],
                stack[i * 4 + 3],
            );
        }

        info!("");
        info!("Backtrace:");
        let di = &self.di;
        let initial_registers = DebugRegisters::from_core(core);
        let exception_handler = probe_rs_debug::exception_handler_for_core(core.core_type());
        let instruction_set = core.instruction_set().ok();
        let stack_frames = di.unwind(core, initial_registers, exception_handler.as_ref(), instruction_set, 32)?;

        for (i, frame) in stack_frames.iter().enumerate() {
            let mut s = String::new();
            write!(&mut s, "Frame {}: {} @ {}", i, frame.function_name, frame.pc).unwrap();

            if frame.is_inlined {
                write!(&mut s, " inline").unwrap();
            }

            if let Some(location) = &frame.source_location {
                write!(&mut s, "\n       ").unwrap();
                write!(&mut s, "{}", location.path.to_string_lossy()).unwrap();

                if let Some(line) = location.line {
                    write!(&mut s, ":{line}").unwrap();

                    if let Some(col) = location.column {
                        match col {
                            probe_rs_debug::ColumnType::LeftEdge => {
                                write!(&mut s, ":1").unwrap();
                            }
                            probe_rs_debug::ColumnType::Column(c) => {
                                write!(&mut s, ":{c}").unwrap();
                            }
                        }
                    }
                }
            }

            info!("{}", s);
        }

        Ok(())
    }

    fn dump_state(&mut self, core: &mut Core, force: bool) -> anyhow::Result<bool> {
        core.halt(TIMEOUT)?;

        // determine if the target is handling an interrupt
        let xpsr: u32 = core.read_core_reg(XPSR)?;
        let exception_number = xpsr & 0xff;
        match exception_number {
            0 => {
                //info!("No exception!");
                if force {
                    self.traceback(core)?;
                }
                Ok(false)
            }
            3 => {
                self.traceback(core)?;
                info!("Hard Fault!");

                // Get reason for hard fault
                let hfsr = core.read_word_32(0xE000_ED2C)?;

                if hfsr & (1 << 30) != 0 {
                    info!("-> configurable priority exception has been escalated to hard fault!");

                    // read cfsr
                    let cfsr = core.read_word_32(0xE000_ED28)?;

                    let ufsr = (cfsr >> 16) & 0xffff;
                    let bfsr = (cfsr >> 8) & 0xff;
                    let mmfsr = (cfsr) & 0xff;

                    if ufsr != 0 {
                        info!("\tUsage Fault     - UFSR: {:#06x}", ufsr);
                    }

                    if bfsr != 0 {
                        info!("\tBus Fault       - BFSR: {:#04x}", bfsr);

                        if bfsr & (1 << 7) != 0 {
                            // Read address from BFAR
                            let bfar = core.read_word_32(0xE000_ED38)?;
                            info!("\t Location       - BFAR: {:#010x}", bfar);
                        }
                    }

                    if mmfsr != 0 {
                        info!("\tMemManage Fault - BFSR: {:04x}", bfsr);
                    }
                }
                Ok(true)
            }
            // Ignore other exceptions for now
            _ => {
                self.traceback(core)?;
                info!("Exception {}", exception_number);
                Ok(false)
            }
        }
    }
}

fn get_defmt_table_from(elf_bytes: &[u8]) -> anyhow::Result<Box<Table>> {
    let table = Table::parse(elf_bytes)?.ok_or_else(|| anyhow!("defmt table is missing"))?;
    Ok(Box::new(table))
}

fn get_vector_table_from(elf: &ElfFile) -> anyhow::Result<VectorTable> {
    // Sections used in cortex-m-rt. `.uninit` is not loaded, and the app zeros `.bss`.
    let candidates = [".vector_table", ".text", ".rodata", ".data"];
    let mut vector_table = None;
    for sect in elf.sections() {
        if let Ok(name) = sect.name() {
            let size = sect.size();
            if candidates.contains(&name) && size != 0 {
                let start = sect.address();
                if size % 4 != 0 || start % 4 != 0 {
                    bail!("section `{}` is not 4-byte aligned", name);
                }

                let start = start.try_into()?;
                let data = sect
                    .data()?
                    .chunks_exact(4)
                    .map(|chunk| u32::from_le_bytes(chunk.try_into().unwrap()))
                    .collect::<Vec<_>>();

                if name == ".vector_table" {
                    if data.len() < 4 {
                        bail!("`.vector_table` section must contain at least four entries");
                    }
                    vector_table = Some(VectorTable {
                        location: start,
                        initial_sp: data[0],
                        reset: data[1],
                        hard_fault: data[3],
                    });
                }
            }
        }
    }

    vector_table.ok_or_else(|| anyhow!("`.vector_table` section is missing"))
}

fn get_rtt_main_from(elf: &ElfFile) -> anyhow::Result<(Option<u32>, u32)> {
    let mut rtt = None;
    let mut main = None;

    for symbol in elf.symbols() {
        let name = match symbol.name() {
            Ok(name) => name,
            Err(_) => continue,
        };

        match name {
            "main" => main = Some(symbol.address() as u32 & !THUMB_BIT),
            "_SEGGER_RTT" => rtt = Some(symbol.address() as u32),
            _ => {}
        }
    }

    Ok((rtt, main.ok_or_else(|| anyhow!("`main` symbol not found"))?))
}

/// Build a map of exported variable names to their address and size, using
/// the addresses listed in the `.teleprobe.export` section.
///
/// Each address in the section is matched against the ELF symbol table to
/// recover the variable's name and size.
fn get_exports_from(elf: &ElfFile) -> anyhow::Result<BTreeMap<String, (u32, u64)>> {
    let mut exports = BTreeMap::new();

    let Some(section) = elf.section_by_name(".teleprobe.export") else {
        return Ok(exports);
    };

    let addrs = section
        .data()?
        .chunks_exact(4)
        .map(|chunk| u32::from_le_bytes(chunk.try_into().unwrap()))
        .collect::<Vec<_>>();

    if addrs.is_empty() {
        return Ok(exports);
    }

    info!("Found {} exported variables: {:#0x?}", addrs.len(), addrs);

    let wanted = addrs.into_iter().collect::<HashSet<_>>();

    for symbol in elf.symbols() {
        let addr = symbol.address() as u32;
        if !wanted.contains(&addr) {
            continue;
        }

        let name = symbol.name().unwrap();
        // Filter out private symbols, otherwise we get some false-positives.
        if name.starts_with("__") {
            continue;
        }

        exports.insert(name.to_string(), (addr, symbol.size()));
        info!("Found match for addr {addr:?} -> {name:?}");
    }

    Ok(exports)
}

/// The contents of the vector table
#[derive(Debug)]
struct VectorTable {
    location: u32,
    // entry 0
    initial_sp: u32,
    // entry 1: Reset handler
    reset: u32,
    // entry 3: HardFault handler
    hard_fault: u32,
}

#[cfg(test)]
mod tests {
    use object::write::{Object, Symbol, SymbolSection};
    use object::{Architecture, BinaryFormat, Endianness, SectionKind, SymbolFlags, SymbolKind, SymbolScope};

    use super::{ElfFile, get_defmt_table_from, get_vector_table_from};

    fn elf(sections: &[(&str, &[u8])], symbols: &[&str]) -> Vec<u8> {
        let mut elf = Object::new(BinaryFormat::Elf, Architecture::Arm, Endianness::Little);
        for (name, data) in sections {
            let section = elf.add_section(Vec::new(), name.as_bytes().to_vec(), SectionKind::ReadOnlyData);
            elf.section_mut(section).set_data(data.to_vec(), 4);
        }
        for name in symbols {
            elf.add_symbol(Symbol {
                name: name.as_bytes().to_vec(),
                value: 0,
                size: 0,
                kind: SymbolKind::Data,
                scope: SymbolScope::Linkage,
                weak: false,
                section: SymbolSection::Absolute,
                flags: SymbolFlags::None,
            });
        }
        elf.write().unwrap()
    }

    #[test]
    fn missing_defmt_table_returns_error() {
        let bytes = elf(&[], &[]);
        assert!(get_defmt_table_from(&bytes).is_err());
    }

    #[test]
    fn malformed_elf_returns_error() {
        assert!(get_defmt_table_from(b"not an ELF").is_err());
    }

    #[test]
    fn supported_defmt_metadata_is_accepted() {
        let bytes = elf(&[(".defmt", &[0])], &["_defmt_version_ = 4", "_defmt_encoding_ = raw"]);
        let table = get_defmt_table_from(&bytes).unwrap();
        assert_eq!(table.encoding(), defmt_decoder::Encoding::Raw);
    }

    #[test]
    fn short_vector_tables_return_error() {
        for length in [0, 4, 8, 12] {
            let bytes = elf(&[(".vector_table", &vec![0; length])], &[]);
            let elf = ElfFile::parse(bytes.as_slice()).unwrap();
            assert!(
                get_vector_table_from(&elf).is_err(),
                "accepted {length}-byte vector table"
            );
        }
    }

    #[test]
    fn missing_vector_table_returns_error() {
        let bytes = elf(&[(".text", &[0; 16])], &[]);
        let elf = ElfFile::parse(bytes.as_slice()).unwrap();
        assert!(get_vector_table_from(&elf).is_err());
    }

    #[test]
    fn unaligned_vector_table_returns_error() {
        let bytes = elf(&[(".vector_table", &[0; 17])], &[]);
        let elf = ElfFile::parse(bytes.as_slice()).unwrap();
        assert!(get_vector_table_from(&elf).is_err());
    }

    #[test]
    fn vector_table_decodes_required_entries() {
        // SP, Reset, NMI, HardFault, followed by an unused entry.
        let data = [
            0x00, 0x00, 0x02, 0x20, 0x01, 0x01, 0x00, 0x20, 0x01, 0x02, 0x00, 0x20, 0x01, 0x03, 0x00, 0x20, 0x01, 0x04,
            0x00, 0x20,
        ];
        for length in [16, 20] {
            let bytes = elf(&[(".vector_table", &data[..length])], &[]);
            let elf = ElfFile::parse(bytes.as_slice()).unwrap();
            let table = get_vector_table_from(&elf).unwrap();
            assert_eq!(table.location, 0);
            assert_eq!(table.initial_sp, 0x2002_0000);
            assert_eq!(table.reset, 0x2000_0101);
            assert_eq!(table.hard_fault, 0x2000_0301);
        }
    }
}
