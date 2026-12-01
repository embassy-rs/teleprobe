use std::time::Instant;

use anyhow::{Result, bail};
use clap::Parser;
use probe_rs::config::{MemoryRegion, Registry};
use probe_rs::probe::list::Lister;
use probe_rs::probe::{DebugProbeSelector, Probe, WireProtocol};
use probe_rs::{MemoryInterface, Permissions, Session};

const SETTLE_REPROBE_INTERVAL: std::time::Duration = std::time::Duration::from_millis(250);
const ATTACH_ATTEMPTS: u32 = 3;
const ATTACH_RETRY_DELAY: std::time::Duration = std::time::Duration::from_millis(500);

#[derive(Clone, Parser)]
pub struct Opts {
    /// The probe to use (specified by eg. `VID:PID`, `VID:PID:Serial`, or just `Serial`).
    #[clap(long, env = "PROBE_RUN_PROBE")]
    pub probe: Option<DebugProbeSelector>,

    /// The probe clock frequency in kHz
    #[clap(long)]
    pub speed: Option<u32>,

    /// Chip name
    #[clap(long)]
    pub chip: String,

    /// Index of the core to run the image on (0 = main core).
    ///
    /// On multi-core chips (e.g. STM32H745/H755) this allows running an image
    /// on a secondary core.
    #[clap(long, default_value = "0")]
    pub core: usize,

    /// Connect to device when NRST is pressed.
    #[clap(long)]
    pub connect_under_reset: bool,

    // If the target should be tried to be power cycled via USB
    #[clap(long)]
    pub power_reset: bool,

    #[clap(long, default_value = "1")]
    pub cycle_delay_seconds: f64,

    #[clap(long, default_value = "2000")]
    pub max_settle_time_millis: u64,

    /// Protocol to use for communication to probe.
    #[clap(long)]
    pub protocol: Option<WireProtocol>,
}

pub fn list() -> Result<()> {
    let lister = Lister::new();
    let probes = lister.list_all();

    if probes.is_empty() {
        println!("No probe found!");
        return Ok(());
    }
    for probe in probes {
        let probe_type = probe.probe_type();
        let usb = match &probe.transport {
            probe_rs::probe::ProbeTransport::Usb(usb) => usb,
            probe_rs::probe::ProbeTransport::Tcp(addr) => {
                println!("{addr} -- {probe_type} {}", probe.identifier);
                continue;
            }
        };
        println!(
            "{:04x}:{:04x}:{} -- {} {}",
            usb.vendor_id,
            usb.product_id,
            usb.serial_number
                .clone()
                .unwrap_or_else(|| "SN unspecified".to_string()),
            probe_type,
            probe.identifier,
        );
    }

    Ok(())
}

pub fn connect(opts: &Opts) -> Result<Session> {
    let registry = Registry::from_builtin_families();

    if opts.power_reset {
        let Some(probe_rs::probe::DebugProbeSelector::Usb(selector)) = &opts.probe else {
            bail!("power reset requires a serial number");
        };
        let Some(serial) = &selector.serial_number else {
            bail!("power reset requires a serial number");
        };

        log::debug!("probe power reset");
        if let Err(err) = power_reset(serial, 1.0) {
            log::warn!("power reset failed for: {}", err);
        }
    }

    let end: Instant = Instant::now() + std::time::Duration::from_millis(opts.max_settle_time_millis);
    let mut probe = loop {
        if Instant::now() > end {
            bail!("Probe did not appear after the max settle time.")
        }
        std::thread::sleep(SETTLE_REPROBE_INTERVAL);
        match open_probe(opts) {
            Ok(probe) => break probe,
            Err(e) => log::debug!("failed to open probe, will retry: {:?}", e),
        }
    };

    // GIANT HACK to reset both cores in rp2040.
    // Ideally this would be a custom sequence in probe-rs:
    // https://github.com/probe-rs/probe-rs/pull/1603
    if opts.chip.to_ascii_uppercase().starts_with("RP2040") {
        log::debug!("opened probe for rp2040 reset");

        if let Some(speed) = opts.speed {
            probe.set_speed(speed)?;
        }

        let perms = Permissions::new().allow_erase_all();
        let target = registry.get_target_by_name(&opts.chip)?;
        let mut sess = probe.attach(target, perms)?;
        let mut core = sess.core(0)?;

        const _PSM_FRCE_ON: u64 = 0x40010000;
        const _PSM_FRCE_OFF: u64 = 0x40010004;
        const PSM_WDSEL: u64 = 0x40010008;

        const PSM_SEL_SIO: u32 = 1 << 14;
        const PSM_SEL_PROC0: u32 = 1 << 15;
        const PSM_SEL_PROC1: u32 = 1 << 16;

        const WATCHDOG_CTRL: u64 = 0x40058000;
        const WATCHDOG_CTRL_TRIGGER: u32 = 1 << 31;
        const WATCHDOG_CTRL_ENABLE: u32 = 1 << 30;

        log::debug!("rp2040: resetting SIO and processors");
        core.write_word_32(PSM_WDSEL, PSM_SEL_SIO | PSM_SEL_PROC0 | PSM_SEL_PROC1)?;
        core.write_word_32(WATCHDOG_CTRL, WATCHDOG_CTRL_ENABLE)?;
        // The chip resets while this write is in flight, so the DP never acknowledges it.
        if let Err(e) = core.write_word_32(WATCHDOG_CTRL, WATCHDOG_CTRL_ENABLE | WATCHDOG_CTRL_TRIGGER) {
            log::debug!("rp2040: watchdog trigger write not acknowledged (expected): {e:?}");
        }
        log::debug!("rp2040: reset done, reattaching");

        // reopen probe.
        drop(core);
        drop(sess);
        probe = open_probe(opts)?;
    }

    log::debug!("opened probe");

    // The firmware left on the target from the previous run boots on power up and runs while we
    // attach. If it resets itself or stalls the bus (eg. flash erases), attach can time out.
    // Retry without power cycling again, which would boot it again.
    let mut attempt = 1;
    loop {
        match attach(probe, opts, &registry) {
            Ok(sess) => return Ok(sess),
            Err(e) if attempt < ATTACH_ATTEMPTS => {
                log::warn!("attach failed (attempt {attempt}/{ATTACH_ATTEMPTS}), retrying: {e:#}");
                std::thread::sleep(ATTACH_RETRY_DELAY);
                probe = open_probe(opts)?;
                attempt += 1;
            }
            Err(e) => return Err(e),
        }
    }
}

fn attach(mut probe: Probe, opts: &Opts, registry: &Registry) -> Result<Session> {
    if let Some(speed) = opts.speed {
        probe.set_speed(speed)?;
    }

    if let Some(protocol) = opts.protocol {
        probe.select_protocol(protocol)?;
    }

    let perms = Permissions::new().allow_erase_all();

    let mut target = registry.get_target_by_name(&opts.chip)?;

    // On multi-core chips, RAM regions are typically listed as belonging to every core. When
    // loading an image whose vector table is in RAM, probe-rs's flash loader then does
    // `reset_and_halt` on *each* of those cores, after we already reset+halted the main core.
    // On the STM32H745/H755 the secondary core's SYSRESETREQ is a chip-wide system reset that
    // restarts the main core without its vector catch taking effect, so it runs whatever is in
    // flash (or locks up on an erased flash) until the loader halts it again before writing RAM.
    // The image then starts with stale NVIC/peripheral state, or inside the HardFault handler
    // with all interrupts masked.
    //
    // We only ever run images on one core at a time, so restrict RAM regions to it.
    //
    // Note: when the run core is a secondary core (e.g. STM32H745/H755 CM4), the
    // loader's `reset_and_halt` of it is a chip-wide system reset on those parts.
    // `run` re-halts and manually starts the secondary core afterwards.
    let run_core = match target.cores.get(opts.core) {
        Some(core) => core.name.clone(),
        None => bail!("core index {} out of range for chip {}", opts.core, opts.chip),
    };
    for region in &mut target.memory_map {
        if let MemoryRegion::Ram(ram) = region {
            ram.cores.retain(|c| *c == run_core);
        }
    }

    let sess = if opts.connect_under_reset {
        probe.attach_under_reset(target, perms)?
    } else {
        probe.attach(target, perms)?
    };
    log::debug!("started session");

    Ok(sess)
}

fn open_probe(opts: &Opts) -> Result<Probe> {
    let lister = Lister::new();

    match opts.probe.clone() {
        None => {
            let probes = lister.list_all();
            if probes.is_empty() {
                bail!("no probe was found")
            }
            if probes.len() > 1 {
                bail!("more than one probe found; use --probe to specify which one to use");
            }

            Ok(probes[0].open()?)
        }
        Some(selector) => Ok(lister.open(selector)?),
    }
}

#[cfg(not(target_os = "linux"))]
fn power_reset(_probe_serial: &str, _cycle_delay_seconds: f64) -> Result<()> {
    anyhow::bail!("USB power reset is only supported on linux")
}

#[cfg(not(target_os = "linux"))]
#[allow(unused)]
pub(crate) async fn power_enable() -> Result<()> {
    anyhow::bail!("USB power reset is only supported on linux")
}

#[cfg(target_os = "linux")]
fn power_reset(probe_serial: &str, cycle_delay_seconds: f64) -> Result<()> {
    use std::fs::File;
    use std::io::Write;
    use std::thread::sleep;
    use std::time::Duration;

    use anyhow::anyhow;
    use nusb::MaybeFuture;
    use rustix::fd::OwnedFd;
    use rustix::fs::{Mode, OFlags};

    fn to_hex(s: &str) -> String {
        use std::fmt::Write;
        s.as_bytes().iter().fold(String::new(), |mut s, b| {
            let _ = write!(s, "{b:02X}"); // Writing a String never fails
            s
        })
    }

    fn disable_f(port_fd: &OwnedFd) -> rustix::io::Result<File> {
        Ok(rustix::fs::openat(port_fd, "disable", OFlags::WRONLY | OFlags::TRUNC, Mode::empty())?.into())
    }

    let dev = nusb::list_devices()
        .wait()?
        .find(|d| {
            let serial = d.serial_number().unwrap_or_default();

            serial == probe_serial || to_hex(serial) == probe_serial
        })
        .ok_or_else(|| anyhow!("device with serial {} not found", probe_serial))?;

    let port_path = dev.sysfs_path().join("port");

    // The USB device goes away when we disable power to it.
    // If we open the port dir we can keep a "handle" to it even if the device goes away, so
    // we can write `disable=0` with openat() to reenable it.
    let port_fd = rustix::fs::open(port_path, OFlags::DIRECTORY | OFlags::CLOEXEC, Mode::empty())?;

    // disable port power
    disable_f(&port_fd)?.write_all(b"1")?;

    // sleep
    sleep(Duration::from_secs_f64(cycle_delay_seconds));

    // enable port power
    disable_f(&port_fd)?.write_all(b"0")?;

    Ok(())
}

#[allow(unused)]
fn to_hex(s: &str) -> String {
    use std::fmt::Write;
    s.as_bytes().iter().fold(String::new(), |mut s, b| {
        let _ = write!(s, "{b:02X}"); // Writing a String never fails
        s
    })
}

#[cfg(target_os = "linux")]
pub(crate) async fn power_enable() -> Result<()> {
    use std::fs;
    use std::time::Duration;

    use log::{info, warn};
    use tokio::time::sleep;

    const USB_CLASS_HUB: u8 = 0x09;
    const MAX_ITERATIONS: usize = 5;

    info!("enabling power to all hubs!");

    for iteration in 1..=MAX_ITERATIONS {
        info!("Hub power enable iteration {}/{}", iteration, MAX_ITERATIONS);
        let mut any_enabled = false;

        for dev in nusb::list_devices().await? {
            // If the device is not a usb hub, continue

            use std::ffi::{OsStr, OsString};
            if dev.class() != USB_CLASS_HUB {
                continue;
            }

            let dev_path = dev.sysfs_path();
            info!("Enabling power for hub at: {dev_path:?}");

            let mut iface_name = OsString::from(dev_path.components().last().unwrap().as_os_str());
            iface_name.push(OsStr::new(":1.0"));

            let iface_path = dev_path.join(iface_name);
            info!("iface_path: {iface_path:?}");

            // Scan for port directories matching pattern {busdev}-port{number}
            let entries = match fs::read_dir(&iface_path) {
                Ok(entries) => entries,
                Err(e) => {
                    warn!("Failed to read hub directory {iface_path:?}: {e}");
                    continue;
                }
            };

            for entry in entries {
                let entry = match entry {
                    Ok(e) => e,
                    Err(_) => continue,
                };

                let file_name = entry.file_name();
                let name = file_name.to_string_lossy();

                // Match directories like "1-1.4-port1", "2-3-port5", etc.
                if name.contains("-port") && entry.path().is_dir() {
                    let disable_path = entry.path().join("disable");

                    // Read current state
                    let current_state = match fs::read_to_string(&disable_path) {
                        Ok(s) => s.trim().to_string(),
                        Err(e) => {
                            warn!("Failed to read disable file for port {name}: {e}");
                            continue;
                        }
                    };

                    if current_state == "0" {
                        // Already enabled, nothing to do
                        continue;
                    }

                    info!("Enabling port: {name} (current state: {current_state})");

                    match fs::write(&disable_path, b"0") {
                        Err(e) => {
                            warn!("Failed to enable port {name}: {e}");
                        }
                        Ok(_) => {
                            info!("Successfully enabled port {name}");
                            any_enabled = true;
                        }
                    }
                }
            }
        }

        if !any_enabled {
            info!("No more ports to enable, done");
            break;
        }

        if iteration < MAX_ITERATIONS {
            info!("Waiting 20s for new hubs to appear...");
            sleep(Duration::from_secs(20)).await;
        }
    }

    Ok(())
}
