use std::collections::hash_map::Entry;
use std::collections::{BTreeSet, HashMap, HashSet};
use std::fs::File;
use std::ops::Add;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::{Duration, Instant};

use anyhow::{Context, bail};
use blake3::Hasher;
use futures::{StreamExt, stream};
use log::{error, info, warn};
use object::{Object, ObjectSection};
use parking_lot::Mutex;
use reqwest::{Client, StatusCode};
use serde::{Deserialize, Serialize};
use walkdir::WalkDir;

use crate::api;

#[derive(clap::Parser)]
pub struct Command {
    #[clap(flatten)]
    credentials: Credentials,

    #[clap(subcommand)]
    cmd: Subcommand,
}

#[derive(clap::Parser)]
struct Credentials {
    #[clap(long, env = "TELEPROBE_TOKEN", hide_env_values = true)]
    token: String,

    #[clap(long, env = "TELEPROBE_HOST")]
    host: String,
}

#[derive(clap::Parser)]
enum Subcommand {
    ListTargets,
    Run(RunCommand),
}

#[derive(clap::Parser)]
pub struct RunCommand {
    /// Teleprobe target to run the ELFs in.
    /// If not specified, it will be autodetected based on the value of the `.teleprobe.target` section from the ELF.
    #[clap(long)]
    target: Option<String>,

    /// Cache file to avoid re-running binaries.
    /// If not specified, all binaries will be run.
    /// If specified, only the binaries that have changed will be run.
    #[clap(long, env = "TELEPROBE_CACHE")]
    cache: Option<String>,

    /// ELF files to flash+run
    files: Vec<String>,

    /// Number of times to retry a failure
    #[clap(long)]
    retries: Option<u8>,

    /// Recursively run all files under the given directories
    #[clap(short)]
    recursive: bool,

    /// Show output logs for successes, not just failures.
    #[clap(short)]
    show_output: bool,

    /// Override job timeout
    #[clap(short)]
    timeout: Option<u64>,
}

pub async fn main(cmd: Command) -> anyhow::Result<()> {
    if !cmd.credentials.host.starts_with("http") {
        anyhow::bail!("Host must start with `http`.");
    }

    match cmd.cmd {
        Subcommand::ListTargets => list_targets(&cmd.credentials).await,
        Subcommand::Run(scmd) => run(&cmd.credentials, scmd).await,
    }
}

#[derive(Serialize, Deserialize, Default)]
struct Cache {
    /// A map of file checksums that have passed the test.
    files: HashSet<String>,
}

impl Cache {
    pub fn contains(&self, hash: &String) -> bool {
        self.files.contains(hash)
    }

    pub fn insert(&mut self, hash: String) -> bool {
        self.files.insert(hash)
    }
}

#[derive(Clone, Debug)]
struct ElfMetadata {
    target: Option<String>,
    timeout: Option<u64>,
    group: Option<String>,
}

impl ElfMetadata {
    fn from_elf(elf: &[u8]) -> anyhow::Result<(Self, Hasher)> {
        let mut target = None;
        let mut timeout = None;
        let mut group = None;

        let obj_file = object::File::parse(elf)?;

        if let Some(section) = obj_file.section_by_name(".teleprobe.target") {
            let data = section.data()?;
            if !data.is_empty() {
                match String::from_utf8(data.to_vec()) {
                    Ok(s) => target = Some(s),
                    Err(_) => warn!(".teleprobe.target contents are not a valid utf8 string."),
                }
            }
        }

        if let Some(section) = obj_file.section_by_name(".teleprobe.timeout") {
            let data = section.data()?;
            if data.len() == 4 {
                timeout = Some(u32::from_le_bytes(data.try_into().unwrap()) as u64)
            } else {
                warn!(".teleprobe.timeout contents are not a valid u32.")
            }
        }

        if let Some(section) = obj_file.section_by_name(".teleprobe.group") {
            let data = section.data()?;
            if !data.is_empty() {
                match String::from_utf8(data.to_vec()) {
                    Ok(s) => group = Some(s),
                    Err(_) => warn!(".teleprobe.group contents are not a valid utf8 string."),
                }
            }
        }

        let mut hasher = Hasher::new();
        for section in &mut obj_file.sections() {
            let section_name = match section.name() {
                Ok(name) => name,
                _ => continue,
            };

            if section_name.is_empty() || section_name.starts_with(".debug_") {
                continue;
            }

            let section_data = match section.data() {
                Ok(data) => data,
                _ => continue,
            };

            let section_address = section.address();

            hasher
                .update(section_name.as_bytes())
                .update(section_data)
                .update(&section_address.to_le_bytes());
        }

        Ok((Self { target, timeout, group }, hasher))
    }
}

struct Member {
    path: PathBuf,
    target: String,
    elf: Vec<u8>,
    hash: String,
}

/// One run request: a single ELF, or all the ELFs of a group.
struct Job {
    group: Option<String>,
    members: Vec<Member>,
    /// Cache key. For a single ELF it's the ELF's hash, for a group it covers all members.
    hash: String,
    timeout: Option<u64>,
}

impl Job {
    fn log_name(&self, m: &Member) -> String {
        match &self.group {
            Some(group) => format!("{} {} (group {})", m.target, m.path.display(), group),
            None => format!("{} {}", m.target, m.path.display()),
        }
    }

    /// Names the job in retry warnings: the group, or the single ELF.
    fn label(&self) -> String {
        match (&self.group, &self.members[..]) {
            (_, [m]) => self.log_name(m),
            (Some(group), _) => format!("group {}", group),
            (None, _) => unreachable!("ungrouped job must have one member"),
        }
    }

    /// Sorted, so jobs on the same targets get the same key.
    fn targets(&self) -> Vec<String> {
        let targets: BTreeSet<_> = self.members.iter().map(|m| m.target.clone()).collect();
        targets.into_iter().collect()
    }
}

/// Turns ELFs into jobs. ELFs with the same group become one job, the others get one job each.
fn plan_jobs(
    files: Vec<(PathBuf, Vec<u8>)>,
    target_override: Option<&str>,
    timeout_override: Option<u64>,
) -> anyhow::Result<Vec<Job>> {
    let mut jobs: Vec<Job> = Vec::new();
    let mut groups: HashMap<String, usize> = HashMap::new();

    for (path, elf) in files {
        let (meta, mut hasher) = ElfMetadata::from_elf(&elf).with_context(|| format!("{}", path.display()))?;

        let target = target_override.map(str::to_string).or(meta.target).with_context(|| {
            format!(
                "{}: You have to either set --target, or embed it in the ELF using the `teleprobe-meta` crate.",
                path.display()
            )
        })?;

        hasher
            .update(target.as_bytes())
            .update(&meta.timeout.unwrap_or_default().to_le_bytes());
        let hash = hasher.finalize().to_string();

        let member = Member {
            path,
            target,
            elf,
            hash,
        };
        let new_job = |group| Job {
            group,
            members: Vec::new(),
            hash: String::new(),
            timeout: None,
        };
        let job = match meta.group {
            None => {
                jobs.push(new_job(None));
                jobs.last_mut().unwrap()
            }
            Some(group) => match groups.entry(group) {
                Entry::Occupied(e) => &mut jobs[*e.get()],
                Entry::Vacant(e) => {
                    jobs.push(new_job(Some(e.key().clone())));
                    e.insert(jobs.len() - 1);
                    jobs.last_mut().unwrap()
                }
            },
        };
        // The group gets the longest timeout of its members.
        job.timeout = job.timeout.max(meta.timeout);
        job.members.push(member);
    }

    for job in &mut jobs {
        if let Some(group) = &job.group {
            let mut seen: HashMap<&str, &PathBuf> = HashMap::new();
            for m in &job.members {
                if let Some(other) = seen.insert(&m.target, &m.path) {
                    bail!(
                        "Group {} has more than one ELF for target {}: {} and {}{}",
                        group,
                        m.target,
                        other.display(),
                        m.path.display(),
                        if target_override.is_some() {
                            ". Note that --target sets the target of every ELF."
                        } else {
                            ""
                        }
                    );
                }
            }
            if job.members.len() == 1 {
                warn!(
                    "Group {} has only one ELF: {}. Is the rest of the group missing?",
                    group,
                    job.members[0].path.display()
                );
            }
        }

        job.hash = match (&job.group, &job.members[..]) {
            (None, [m]) => m.hash.clone(),
            _ => {
                let mut hashes: Vec<&str> = job.members.iter().map(|m| m.hash.as_str()).collect();
                hashes.sort();
                let mut hasher = Hasher::new();
                for h in hashes {
                    hasher.update(h.as_bytes());
                }
                hasher.finalize().to_string()
            }
        };

        if timeout_override.is_some() {
            job.timeout = timeout_override;
        }
    }

    Ok(jobs)
}

#[derive(Deserialize, Serialize)]
struct RunArgs {
    #[serde(default)]
    timeout: Option<u64>,
}

async fn run_job(
    client: &Client,
    creds: &Credentials,
    job: Job,
    show_output: bool,
    retries: Option<u8>,
    cooldown: &Cooldown,
) -> Result<Job, Job> {
    for _ in 0..retries.unwrap_or_default().add(1) {
        match run_job_inner(client, creds, &job, show_output, cooldown).await {
            Ok(_) => return Ok(job),
            _ => {}
        }
    }

    Err(job)
}

/// How many times a job is sent when communicating with the server fails (DNS, connect,
/// connection reset, proxy errors...), as opposed to the test failing. Independent of `--retries`.
const COMMUNICATION_ATTEMPTS: u32 = 5;

/// First retry happens after this long, doubled on every subsequent attempt,
/// capped at [`MAX_RETRY_DELAY`].
const BASE_RETRY_DELAY: Duration = Duration::from_secs(1);
const MAX_RETRY_DELAY: Duration = Duration::from_secs(30);

fn retry_delay(attempt: u32) -> Duration {
    let shift = attempt.saturating_sub(1).min(16);
    BASE_RETRY_DELAY.saturating_mul(1u32 << shift).min(MAX_RETRY_DELAY)
}

/// Statuses that can only come from a proxy or other middlebox between the client and the
/// teleprobe server: the server itself never returns them. They mean the request never
/// reached the runner (or its reply never made it back), so re-sending is safe.
///
/// Note what is deliberately *not* here: `400` is the server telling us the test ran and
/// failed (a chip failure must not be "recovered" by re-sending), and `500` is warp's
/// unhandled rejection (e.g. a bad auth token) — also not a communication problem.
fn is_communication_error(status: StatusCode) -> bool {
    matches!(status.as_u16(), 408 | 429 | 502 | 503 | 504)
}

/// Shared by all jobs: the earliest time at which the next request may be sent.
///
/// When communication with the server fails, every failing job pushes this deadline
/// forward (taking the maximum, so all jobs agree on a single deadline), and every
/// job — including ones that have not failed yet — waits for it. This turns what would
/// be a thundering herd of independent retries against a struggling server into a
/// single trickle of requests. On top of that, each job waits its own jitter past the
/// deadline so the trickle does not re-synchronize into a new storm.
#[derive(Clone, Default)]
struct Cooldown {
    next: Arc<Mutex<Option<Instant>>>,
}

impl Cooldown {
    /// Push the shared deadline forward to at least `now + delay`.
    fn push(&self, delay: Duration) {
        let until = Instant::now() + delay;
        let mut next = self.next.lock();
        let current = *next;
        *next = Some(current.unwrap_or(until).max(until));
    }

    /// Wait until the shared deadline has passed, plus `jitter` on top, so that jobs
    /// released by the same deadline wake up spread out instead of all at once.
    async fn wait(&self, jitter: Duration) {
        loop {
            let next = *self.next.lock();
            let Some(until) = next else { return };
            let now = Instant::now();
            if now >= until + jitter {
                return;
            }
            tokio::time::sleep(until + jitter - now).await;
        }
    }
}

/// Deterministic jitter in `[0, span)` derived from the job's content hash and attempt
/// number: different jobs (and different attempts of the same job) get different values
/// without needing an RNG, so retries spread out instead of synchronizing.
fn job_jitter(hash: &str, attempt: u32, span: Duration) -> Duration {
    let mut hasher = Hasher::new();
    hasher.update(hash.as_bytes());
    hasher.update(&attempt.to_le_bytes());
    let value = u64::from_le_bytes(hasher.finalize().as_bytes()[..8].try_into().unwrap());
    let span_ns = span.as_nanos() as u64;
    if span_ns == 0 {
        Duration::ZERO
    } else {
        Duration::from_nanos(value % span_ns)
    }
}

async fn send_job(client: &Client, creds: &Credentials, job: &Job) -> Result<(StatusCode, String), reqwest::Error> {
    let res = match &job.members[..] {
        // Send single-ELF jobs to the legacy endpoint so this client still works with older servers.
        [m] => {
            client
                .post(format!("{}/targets/{}/run", creds.host, m.target))
                .query(&RunArgs { timeout: job.timeout })
                .body(m.elf.clone())
                .bearer_auth(&creds.token)
                .send()
                .await?
        }
        members => {
            let req = api::RunRequest {
                members: members
                    .iter()
                    .map(|m| api::RunMember {
                        target: m.target.clone(),
                        elf: m.elf.clone(),
                    })
                    .collect(),
            };
            client
                .post(format!("{}/targets/run", creds.host))
                .query(&RunArgs { timeout: job.timeout })
                .json(&req)
                .bearer_auth(&creds.token)
                .send()
                .await?
        }
    };
    let status = res.status();
    let body = res.text().await?;
    Ok((status, body))
}

async fn run_job_inner(
    client: &Client,
    creds: &Credentials,
    job: &Job,
    show_output: bool,
    cooldown: &Cooldown,
) -> Result<(), ()> {
    let label = job.label();
    let mut attempt = 1;
    let res = loop {
        // While the server (or the network) is failing, hold off — and spread jobs out
        // on wake-up so that recovering does not turn into a request storm.
        cooldown
            .wait(job_jitter(&job.hash, attempt, retry_delay(attempt)))
            .await;

        match send_job(client, creds, job).await {
            Ok((status, body)) if status.is_success() => break Ok((status, body)),
            Ok((status, _body)) if is_communication_error(status) && attempt < COMMUNICATION_ATTEMPTS => {
                let delay = retry_delay(attempt);
                warn!(
                    "=== {}: HTTP {}, retrying in {}s (attempt {}/{}): {}",
                    label,
                    status.as_u16(),
                    delay.as_secs(),
                    attempt + 1,
                    COMMUNICATION_ATTEMPTS,
                    status.canonical_reason().unwrap_or("unknown")
                );
                cooldown.push(delay);
                attempt += 1;
            }
            Ok(res) => break Ok(res),
            Err(e) if attempt < COMMUNICATION_ATTEMPTS => {
                let delay = retry_delay(attempt);
                warn!(
                    "=== {}: HTTP request failed, retrying in {}s (attempt {}/{}): {:#}",
                    label,
                    delay.as_secs(),
                    attempt + 1,
                    COMMUNICATION_ATTEMPTS,
                    anyhow::Error::from(e)
                );
                cooldown.push(delay);
                attempt += 1;
            }
            Err(e) => break Err(anyhow::Error::from(e).context("HTTP request failed")),
        }
    };

    if let [m] = &job.members[..] {
        let (result, logs) = match res {
            Ok((status, logs)) if status.is_success() => (Ok(()), logs),
            Ok((status, logs)) => (
                Err(anyhow::anyhow!(
                    "HTTP request failed with status code: {}: {}",
                    status.as_u16(),
                    status.canonical_reason().unwrap_or("unknown")
                )),
                logs,
            ),
            Err(e) => (Err(e), String::new()),
        };

        return match result {
            Ok(()) => {
                info!("=== {}: OK", job.log_name(m));
                if show_output {
                    info!("{}", logs);
                }
                Ok(())
            }
            Err(e) => {
                error!("=== {}: FAILED: {:#}", job.log_name(m), e);
                error!("{}", logs);
                Err(())
            }
        };
    }

    let parsed = match res {
        Ok((status, body)) => match serde_json::from_str::<api::RunResponse>(&body) {
            Ok(run_res) if run_res.members.len() != job.members.len() => Err((
                anyhow::anyhow!(
                    "server returned {} results for {} members",
                    run_res.members.len(),
                    job.members.len()
                ),
                body,
            )),
            Ok(run_res) if run_res.ok != status.is_success() => Err((
                anyhow::anyhow!(
                    "server returned status {} for {} run",
                    status.as_u16(),
                    if run_res.ok { "a passing" } else { "a failing" }
                ),
                body,
            )),
            Ok(run_res) => Ok(run_res),
            Err(_) => Err((
                anyhow::anyhow!(
                    "HTTP request failed with status code: {}: {}",
                    status.as_u16(),
                    status.canonical_reason().unwrap_or("unknown")
                ),
                body,
            )),
        },
        Err(e) => Err((e, String::new())),
    };

    match parsed {
        Ok(run_res) => {
            // The server answers in request order.
            for (m, r) in job.members.iter().zip(&run_res.members) {
                if r.ok {
                    info!("=== {}: OK", job.log_name(m));
                    if show_output {
                        info!("{}", r.logs);
                    }
                } else {
                    let reason = r.reason.as_deref().unwrap_or("unknown");
                    error!("=== {}: FAILED: {}", job.log_name(m), reason);
                    error!("{}", r.logs);
                }
            }
            if run_res.ok { Ok(()) } else { Err(()) }
        }
        Err((e, body)) => {
            for m in &job.members {
                error!("=== {}: FAILED: {:#}", job.log_name(m), e);
            }
            if !body.is_empty() {
                error!("{}", body);
            }
            Err(())
        }
    }
}

fn load_cache(cache: Option<String>) -> Cache {
    let cache = match cache {
        Some(cache) => cache,
        _ => return Cache::default(),
    };

    let cache_file = match File::open(cache) {
        Ok(cache_file) => cache_file,
        _ => return Cache::default(),
    };

    match serde_json::from_reader(&cache_file) {
        Ok(cache) => cache,
        _ => Cache::default(),
    }
}

async fn run(creds: &Credentials, cmd: RunCommand) -> anyhow::Result<()> {
    let files = if cmd.recursive {
        let mut files = Vec::new();

        for f in cmd.files {
            for entry in WalkDir::new(f).follow_links(true) {
                let entry = entry?;
                if entry.file_type().is_file() {
                    files.push(entry.path().to_owned())
                }
            }
        }

        files
    } else {
        cmd.files.iter().map(|f| f.into()).collect()
    };

    let files = files
        .into_iter()
        .map(|path| {
            let elf = std::fs::read(&path).with_context(|| format!("{}", path.display()))?;
            Ok((path, elf))
        })
        .collect::<anyhow::Result<_>>()?;
    let jobs = plan_jobs(files, cmd.target.as_deref(), cmd.timeout)?;

    let cache = load_cache(cmd.cache.clone());
    let job_count = jobs.len();
    // Keyed by the job's targets, so at most 2 requests are in flight per set of targets.
    let mut jobs_by_targets: HashMap<Vec<String>, Vec<Job>> = HashMap::new();
    let mut skipped_jobs: Vec<Job> = Vec::new();

    for job in jobs {
        if cache.contains(&job.hash) {
            skipped_jobs.push(job);
        } else {
            jobs_by_targets.entry(job.targets()).or_default().push(job);
        }
    }

    let target_count = jobs_by_targets.keys().flatten().collect::<HashSet<_>>().len();
    info!("Running {} jobs across {} targets...", job_count, target_count);

    for job in &skipped_jobs {
        for m in &job.members {
            info!("=== {}: OK (cached)", job.log_name(m));
        }
    }

    let client = reqwest::Client::new();
    let cooldown = Cooldown::default();

    let results: Vec<_> = stream::iter(jobs_by_targets)
        .flat_map_unordered(None, |(_, jobs)| {
            let client = &client;
            let cooldown = &cooldown;
            stream::iter(jobs)
                .map(move |job| run_job(client, creds, job, cmd.show_output, cmd.retries, cooldown))
                .buffer_unordered(2)
        })
        .collect()
        .await;

    let mut succeeded = skipped_jobs.len();
    let mut failed = 0usize;
    let mut cache = Cache {
        files: skipped_jobs.into_iter().map(|job| job.hash).collect(),
    };

    for r in results {
        match r {
            Ok(job) => {
                cache.insert(job.hash.clone());

                succeeded += 1
            }
            Err(_) => failed += 1,
        }
    }

    cmd.cache.map(|cache_path| {
        let cache_file = match File::create(&cache_path) {
            Ok(cache_file) => cache_file,
            _ => return,
        };

        match serde_json::to_writer(cache_file, &cache) {
            Ok(_) => println!("saved cache to {}", &cache_path),
            Err(_) => println!("failed to saved cache to {}", &cache_path),
        };

        // I assume the file is closed when it's dropped here
    });

    if failed != 0 {
        log::error!("{} succeeded, {} failed :(", succeeded, failed);
        bail!("test failed")
    } else {
        log::info!("all {} succeeded!", succeeded);
        Ok(())
    }
}

async fn list_targets(creds: &Credentials) -> anyhow::Result<()> {
    let client = reqwest::Client::new();
    let res = client
        .get(format!("{}/targets", creds.host))
        .bearer_auth(&creds.token)
        .send()
        .await?;

    if res.status().is_success() {
        println!("Teleprobe server supports the following targets:");
        println!("{:20} {:14} {:6}", "name", "chip", "up");

        let text = res.text().await?;
        let targets: api::TargetList = serde_json::from_str(&text)?;
        let targets: Vec<String> = targets
            .targets
            .iter()
            .map(|target| format!("{:20} {:14} {:6}", target.name, target.chip, target.up))
            .collect();
        println!("{}", targets.join("\n"));
        Ok(())
    } else {
        println!("Error getting list of Teleprobe server targets");
        println!(
            "status code: {}: {}",
            res.status().as_u16(),
            res.status().canonical_reason().unwrap_or("unknown")
        );
        println!(
            "response body: {}",
            res.text().await.unwrap_or_else(|_| "empty".to_string())
        );
        bail!("Running failed!");
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_proxy_statuses_are_communication_errors() {
        // statuses a middlebox can produce: retry these.
        for code in [408, 429, 502, 503, 504] {
            assert!(is_communication_error(StatusCode::from_u16(code).unwrap()), "{code}");
        }

        // 200: test passed. 400: the server ran the test and the chip failed - never
        // "recover" by re-sending. 401/404/500: config or server bugs, not the network.
        for code in [200, 400, 401, 404, 500] {
            assert!(!is_communication_error(StatusCode::from_u16(code).unwrap()), "{code}");
        }
    }

    #[test]
    fn retry_delay_grows_and_is_capped() {
        assert_eq!(retry_delay(1), Duration::from_secs(1));
        assert_eq!(retry_delay(2), Duration::from_secs(2));
        assert_eq!(retry_delay(3), Duration::from_secs(4));
        assert_eq!(retry_delay(4), Duration::from_secs(8));
        assert_eq!(retry_delay(5), Duration::from_secs(16));
        assert_eq!(retry_delay(6), MAX_RETRY_DELAY);
        assert_eq!(retry_delay(u32::MAX), MAX_RETRY_DELAY);
    }

    #[test]
    fn job_jitter_is_deterministic_and_in_bounds() {
        let span = Duration::from_secs(8);
        let a = job_jitter("hash-a", 1, span);
        assert_eq!(a, job_jitter("hash-a", 1, span));
        assert!(a < span);
        assert_eq!(job_jitter("hash-a", 1, Duration::ZERO), Duration::ZERO);

        // different jobs and different attempts spread out over the span.
        let mut seen = HashSet::new();
        for i in 0..16 {
            let j = job_jitter(&format!("hash-{i}"), 1, span);
            assert!(j < span);
            seen.insert(j);
        }
        assert!(seen.len() > 1, "jitter should differ between jobs");
    }

    #[test]
    fn cooldown_takes_the_latest_deadline() {
        let cooldown = Cooldown::default();
        assert!(cooldown.next.lock().is_none());

        cooldown.push(Duration::from_secs(10));
        let first = *cooldown.next.lock();
        assert!(first.is_some());

        // a shorter delay must not pull the deadline back...
        cooldown.push(Duration::from_millis(1));
        assert_eq!(*cooldown.next.lock(), first);

        // ...but a longer one pushes it forward.
        cooldown.push(Duration::from_secs(60));
        assert!(*cooldown.next.lock() > first);
    }

    fn elf(code: &[u8], target: Option<&str>, timeout: Option<u32>, group: Option<&str>) -> Vec<u8> {
        let mut obj = object::write::Object::new(
            object::BinaryFormat::Elf,
            object::Architecture::Arm,
            object::Endianness::Little,
        );
        let text = obj.add_section(Vec::new(), b".text".to_vec(), object::SectionKind::Text);
        obj.set_section_data(text, code.to_vec(), 4);
        if let Some(target) = target {
            let s = obj.add_section(Vec::new(), b".teleprobe.target".to_vec(), object::SectionKind::Note);
            obj.set_section_data(s, target.as_bytes().to_vec(), 1);
        }
        if let Some(timeout) = timeout {
            let s = obj.add_section(Vec::new(), b".teleprobe.timeout".to_vec(), object::SectionKind::Note);
            obj.set_section_data(s, timeout.to_le_bytes().to_vec(), 4);
        }
        if let Some(group) = group {
            let s = obj.add_section(Vec::new(), b".teleprobe.group".to_vec(), object::SectionKind::Note);
            obj.set_section_data(s, group.as_bytes().to_vec(), 1);
        }
        obj.write().unwrap()
    }

    fn file(name: &str, elf: Vec<u8>) -> (PathBuf, Vec<u8>) {
        (PathBuf::from(name), elf)
    }

    fn paths(job: &Job) -> Vec<String> {
        job.members.iter().map(|m| m.path.display().to_string()).collect()
    }

    #[test]
    fn metadata_is_read() {
        let (meta, _) = ElfMetadata::from_elf(&elf(b"code", Some("a"), Some(30), Some("pair"))).unwrap();
        assert_eq!(meta.target.as_deref(), Some("a"));
        assert_eq!(meta.timeout, Some(30));
        assert_eq!(meta.group.as_deref(), Some("pair"));

        let (meta, _) = ElfMetadata::from_elf(&elf(b"code", None, None, None)).unwrap();
        assert_eq!((meta.target, meta.timeout, meta.group), (None, None, None));
    }

    /// ELFs without a group run alone, and keep the cache key they had before groups existed.
    #[test]
    fn ungrouped_elfs_run_alone() {
        let one = elf(b"one", Some("a"), Some(30), None);
        let jobs = plan_jobs(
            vec![
                file("one", one.clone()),
                file("two", elf(b"two", Some("a"), None, None)),
            ],
            None,
            None,
        )
        .unwrap();
        assert_eq!(jobs.iter().map(paths).collect::<Vec<_>>(), [["one"], ["two"]]);
        assert_eq!(jobs[0].timeout, Some(30));
        assert_eq!(jobs[1].timeout, None);

        let (_, mut hasher) = ElfMetadata::from_elf(&one).unwrap();
        hasher.update(b"a").update(&30u64.to_le_bytes());
        assert_eq!(jobs[0].hash, hasher.finalize().to_string());
    }

    #[test]
    fn group_members_run_together() {
        let jobs = plan_jobs(
            vec![
                file("host", elf(b"host", Some("a"), Some(60), Some("pair"))),
                file("alone", elf(b"alone", Some("a"), None, None)),
                file("device", elf(b"device", Some("b"), Some(10), Some("pair"))),
            ],
            None,
            None,
        )
        .unwrap();
        assert_eq!(jobs.len(), 2);
        assert_eq!(jobs[0].group.as_deref(), Some("pair"));
        assert_eq!(paths(&jobs[0]), ["host", "device"]);
        assert_eq!(jobs[0].targets(), ["a", "b"]);
        // The group gets its members' longest timeout.
        assert_eq!(jobs[0].timeout, Some(60));
        assert_eq!(paths(&jobs[1]), ["alone"]);
    }

    #[test]
    fn group_hash() {
        let host = || file("host", elf(b"host", Some("a"), None, Some("pair")));
        let device = |code: &[u8]| file("device", elf(code, Some("b"), None, Some("pair")));
        let hash = |files| plan_jobs(files, None, None).unwrap().remove(0).hash;

        let h = hash(vec![host(), device(b"device")]);
        assert_eq!(h, hash(vec![device(b"device"), host()]), "depends on file order");
        assert_ne!(h, hash(vec![host(), device(b"changed")]), "ignores a member's change");
        assert_ne!(h, hash(vec![host()]), "ignores a missing member");
    }

    #[test]
    fn group_rejects_duplicate_targets() {
        let files = || {
            vec![
                file("host", elf(b"host", Some("a"), None, Some("pair"))),
                file("device", elf(b"device", Some("a"), None, Some("pair"))),
            ]
        };
        let err = plan_jobs(files(), None, None).err().unwrap().to_string();
        assert_eq!(err, "Group pair has more than one ELF for target a: host and device");

        let err = plan_jobs(files(), Some("a"), None).err().unwrap().to_string();
        assert!(
            err.ends_with("Note that --target sets the target of every ELF."),
            "{}",
            err
        );
    }

    #[test]
    fn group_of_one_is_allowed() {
        let jobs = plan_jobs(
            vec![file("host", elf(b"host", Some("a"), None, Some("pair")))],
            None,
            None,
        )
        .unwrap();
        assert_eq!(paths(&jobs[0]), ["host"]);
    }

    #[test]
    fn overrides() {
        let jobs = plan_jobs(
            vec![
                file("host", elf(b"host", Some("a"), Some(10), Some("pair"))),
                file("device", elf(b"device", Some("b"), Some(60), Some("pair"))),
            ],
            None,
            Some(5),
        )
        .unwrap();
        assert_eq!(jobs[0].timeout, Some(5));

        let jobs = plan_jobs(vec![file("one", elf(b"one", None, Some(10), None))], Some("x"), Some(5)).unwrap();
        assert_eq!(jobs[0].targets(), ["x"]);
        assert_eq!(jobs[0].timeout, Some(5));
    }

    #[test]
    fn missing_target() {
        let err = plan_jobs(vec![file("one", elf(b"one", None, None, None))], None, None)
            .err()
            .unwrap()
            .to_string();
        assert!(err.starts_with("one: You have to either set --target"), "{}", err);
    }
}
