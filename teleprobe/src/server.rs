use std::collections::{HashMap, HashSet};
use std::fmt::Write;
use std::fs;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

use anyhow::bail;
use bytes::Bytes;
use futures::future::join_all;
use log::{error, info};
use parking_lot::Mutex;
use probe_rs::probe::list::Lister;
use serde::{Deserialize, Serialize};
use tokio::task::spawn_blocking;
use warp::http::StatusCode;
use warp::reply::{Response, html, json, with_status};
use warp::{Filter, Rejection, Reply};

use crate::auth::oidc;
use crate::auth::oidc::Client;
use crate::config::{Auth, Config, OidcAuthRule, Target};
#[cfg(target_os = "linux")]
use crate::probe::power_enable;
use crate::run::StartBarrier;
use crate::scheduler::{Grant, Scheduler};
use crate::util::ondrop::OnDrop;
use crate::{api, probe, run};

fn run_firmware_on_device(
    elf: Bytes,
    probe: probe::Opts,
    timeout: Duration,
    cancel: Arc<AtomicBool>,
    start_barrier: Option<Arc<StartBarrier>>,
) -> anyhow::Result<()> {
    // Don't bother connecting and flashing if another member already failed or the client disconnected.
    if cancel.load(Ordering::Relaxed) {
        bail!("Cancelled");
    }

    let mut sess = probe::connect(&probe)?;

    let opts = run::Options {
        timeout: Some(timeout),
        cancel: Some(cancel),
        start_barrier,
        ..Default::default()
    };
    run::run(&mut sess, &elf, opts)?;

    Ok(())
}

async fn spawn_captured_run(
    grant: Arc<Grant>,
    cancel: Arc<AtomicBool>,
    barrier: Option<Arc<StartBarrier>>,
    run: impl FnOnce(Arc<AtomicBool>) -> anyhow::Result<()> + Send + 'static,
) -> (Result<(), String>, String) {
    let (res, entries) = spawn_blocking(move || {
        // A disconnected HTTP waiter must not release a running worker's target.
        let _grant = grant;
        crate::logutil::with_capture(|| match crate::logutil::catch_panic(|| run(cancel.clone())) {
            Ok(Ok(())) => Ok(()),
            Ok(Err(e)) => {
                error!("Run failed: {:?}", e);
                cancel.store(true, Ordering::Relaxed);
                if let Some(barrier) = &barrier {
                    barrier.abort();
                }
                Err(format!("{:#}", e))
            }
            // The panic hook has already logged the message and backtrace into the capture.
            Err(_) => {
                error!("Run failed: panicked");
                cancel.store(true, Ordering::Relaxed);
                if let Some(barrier) = &barrier {
                    barrier.abort();
                }
                Err("panicked".to_string())
            }
        })
    })
    .await
    .unwrap();

    let mut logs = String::new();
    for entry in entries {
        writeln!(&mut logs, "{} - {}", entry.level, entry.message).unwrap();
    }

    (res, logs)
}

async fn run_with_log_capture(
    scheduler: Arc<Scheduler>,
    target: String,
    run: impl FnOnce(Arc<AtomicBool>) -> anyhow::Result<()> + Send + 'static,
) -> (bool, Vec<u8>) {
    let grant = Arc::new(scheduler.acquire(vec![target]).await);

    // If the client disconnects, this future is dropped, and nobody is waiting for the result.
    // Cancel the run so the target is freed early. After a normal finish, this does nothing.
    let cancel = Arc::new(AtomicBool::new(false));
    let _cancel_on_drop = OnDrop::new({
        let cancel = cancel.clone();
        move || cancel.store(true, Ordering::Relaxed)
    });

    let (res, logs) = spawn_captured_run(grant, cancel, None, run).await;

    (res.is_ok(), logs.into_bytes())
}

async fn run_group_with_log_capture<F>(scheduler: Arc<Scheduler>, members: Vec<(String, F)>) -> api::RunResponse
where
    F: FnOnce(Arc<AtomicBool>, Option<Arc<StartBarrier>>) -> anyhow::Result<()> + Send + 'static,
{
    let targets = members.iter().map(|(name, _)| name.clone()).collect();
    let grant = Arc::new(scheduler.acquire(targets).await);
    let barrier = (members.len() > 1).then(|| StartBarrier::new(members.len()));

    // If the client disconnects, this future is dropped; cancel every member and abort
    // the start barrier so waiting members wake up and the targets are freed early.
    let cancel = Arc::new(AtomicBool::new(false));
    let _cancel_on_drop = OnDrop::new({
        let cancel = cancel.clone();
        let barrier = barrier.clone();
        move || {
            cancel.store(true, Ordering::Relaxed);
            if let Some(barrier) = &barrier {
                barrier.abort();
            }
        }
    });

    let runs = members.into_iter().map(|(target, run)| {
        let member_barrier = barrier.clone();
        let run = spawn_captured_run(grant.clone(), cancel.clone(), barrier.clone(), move |cancel| {
            run(cancel, member_barrier)
        });
        async move {
            let (res, logs) = run.await;
            api::MemberResult {
                target,
                ok: res.is_ok(),
                reason: res.err(),
                logs,
            }
        }
    });

    let members = join_all(runs).await;
    let ok = members.iter().all(|m| m.ok);

    api::RunResponse { ok, members }
}

macro_rules! reject {
    (StatusCode::$code:ident, $($x:tt)*) => {
        return Ok(with_status(
            format!($($x)*).as_bytes().to_vec(),
            StatusCode::$code,
        )
        .into_response())
    };
    ($($x:tt)*) => {
        reject!(StatusCode::BAD_REQUEST, $($x)*)
    };
}

fn check_auth_token(oidc_client: Option<&Client>, token: &str, auth: &Auth) -> Result<(), anyhow::Error> {
    match auth {
        Auth::Token(auth) => {
            if token != auth.token {
                bail!("Incorrect token")
            }
            Ok(())
        }
        Auth::Oidc(auth) => {
            if let Some(client) = &oidc_client {
                let claims: HashMap<String, serde_json::Value> = match client.validate_token(token) {
                    Ok(x) => x,
                    Err(e) => bail!("Bad token: {}", e),
                };

                let claims: HashMap<String, String> = claims
                    .into_iter()
                    .filter_map(|(k, v)| match v {
                        serde_json::Value::String(s) => Some((k, s)),
                        _ => None,
                    })
                    .collect();

                if !auth
                    .rules
                    .iter()
                    .any(|r: &OidcAuthRule| r.claims.iter().all(|(k, v)| claims.get(k) == Some(v)))
                {
                    bail!("No oidc claims rule matched");
                }

                Ok(())
            } else {
                bail!("Attempted to use OIDC auth when OIDC was not configured.")
            }
        }
    }
}

// Warp doesn't support UNAUTHORIZED in rejects yet
#[derive(Debug)]
struct BadAuthHeaderFormat;

impl warp::reject::Reject for BadAuthHeaderFormat {}

#[derive(Debug)]
struct Unauthorized;

impl warp::reject::Reject for Unauthorized {}

async fn check_auth(auth_header: String, cx: Arc<Mutex<Context>>) -> Result<(), Rejection> {
    let token = match auth_header.strip_prefix("Bearer ") {
        Some(t) => t,
        None => return Err(warp::reject::custom(BadAuthHeaderFormat)),
    };

    let mut found = false;

    let context = cx.lock();
    for (i, auth) in context.config.auths.iter().enumerate() {
        match check_auth_token(context.oidc_client.as_ref(), token, auth) {
            Ok(()) => {
                found = true;
                info!("Auth method {} #{} succeeded.", auth.to_string(), i);
                break;
            }
            Err(e) => {
                info!("Auth method {} #{} failed: {}", auth.to_string(), i, e)
            }
        }
    }

    if !found {
        return Err(warp::reject::custom(Unauthorized));
    }

    Ok(())
}

fn check_auth_filter(cx: Arc<Mutex<Context>>) -> impl Filter<Extract = (), Error = Rejection> + Clone {
    let with_context = warp::any().map(move || cx.clone());
    warp::header("Authorization")
        .and(with_context)
        .and_then(check_auth)
        .untuple_one()
}

#[derive(Deserialize, Serialize)]
struct RunArgs {
    #[serde(default)]
    timeout: Option<u64>,
}

fn probe_opts(target: &Target) -> probe::Opts {
    probe::Opts {
        chip: target.chip.clone(),
        connect_under_reset: target.connect_under_reset,
        probe: Some(target.probe.clone()),
        speed: target.speed,
        power_reset: target.power_reset,
        cycle_delay_seconds: target.cycle_delay_seconds,
        max_settle_time_millis: target.max_settle_time_millis,
        protocol: None,
    }
}

async fn handle_run(name: String, args: RunArgs, elf: Bytes, cx: Arc<Mutex<Context>>) -> Result<Response, Rejection> {
    let target = {
        let context = cx.lock();
        match context.config.targets.iter().find(|t| t.name == name) {
            Some(x) => x.clone(),
            None => reject!(StatusCode::NOT_FOUND, "Target not found: {}", name),
        }
    };

    let scheduler = cx.lock().scheduler.clone();
    let probe = probe_opts(&target);

    let timeout = {
        let config = &mut cx.lock().config;
        Duration::from_secs(args.timeout.unwrap_or(config.default_timeout).min(config.max_timeout))
    };

    let (ok, logs) = run_with_log_capture(scheduler, target.name, move |cancel| {
        run_firmware_on_device(elf, probe, timeout, cancel, None)
    })
    .await;
    let status = if ok { StatusCode::OK } else { StatusCode::BAD_REQUEST };

    Ok(with_status(logs, status).into_response())
}

async fn handle_run_group(args: RunArgs, body: Bytes, cx: Arc<Mutex<Context>>) -> Result<Response, Rejection> {
    let req: api::RunRequest = match serde_json::from_slice(&body) {
        Ok(x) => x,
        Err(e) => reject!("Invalid request: {}", e),
    };
    if req.members.is_empty() {
        reject!("Request has no members");
    }

    let (members, timeout, scheduler) = {
        let context = cx.lock();
        let config = &context.config;

        let mut seen = HashSet::new();
        let mut members = Vec::new();
        for m in req.members {
            if !seen.insert(m.target.clone()) {
                reject!("Duplicate target: {}", m.target);
            }
            match config.targets.iter().find(|t| t.name == m.target) {
                Some(target) => members.push((target.clone(), m.elf)),
                None => reject!(StatusCode::NOT_FOUND, "Target not found: {}", m.target),
            }
        }

        let timeout = Duration::from_secs(args.timeout.unwrap_or(config.default_timeout).min(config.max_timeout));
        (members, timeout, context.scheduler.clone())
    };

    let jobs = members
        .into_iter()
        .map(|(target, elf)| {
            let probe = probe_opts(&target);
            let elf = Bytes::from(elf);
            let run = move |cancel, start_barrier| run_firmware_on_device(elf, probe, timeout, cancel, start_barrier);
            (target.name, run)
        })
        .collect();

    let res = run_group_with_log_capture(scheduler, jobs).await;
    let status = if res.ok {
        StatusCode::OK
    } else {
        StatusCode::BAD_REQUEST
    };

    Ok(with_status(json(&res), status).into_response())
}

fn targets(cx: Arc<Mutex<Context>>) -> api::TargetList {
    let targets = cx.lock().config.targets.clone();
    let mut res = Vec::new();
    let up_probes = Lister::new().list_all();

    for target in targets {
        let is_up = up_probes.iter().any(|probe| target.probe.matches_probe(probe));
        res.push(api::Target {
            name: target.name,
            chip: target.chip,
            probe: target.probe,
            connect_under_reset: target.connect_under_reset,
            speed: target.speed,
            up: is_up,
            power_reset: target.power_reset,
            cycle_delay_seconds: target.cycle_delay_seconds,
            max_settle_time_millis: target.max_settle_time_millis,
        });
    }

    api::TargetList { targets: res }
}

async fn handle_list_targets(cx: Arc<Mutex<Context>>) -> Result<impl Reply, Rejection> {
    let targets = targets(cx);

    Ok(with_status(
        // NOTE (unwrap): error in this call is caused by programmer error and should never be caused by the user data
        serde_json::to_vec_pretty(&targets).unwrap(),
        StatusCode::OK,
    ))
}

async fn handle_home(cx: Arc<Mutex<Context>>) -> Result<impl Reply, Rejection> {
    let targets = targets(cx);

    let mut res = String::new();

    write!(&mut res, "<html>").unwrap();
    write!(&mut res, "<head><title>Teleprobe Status</title></head>").unwrap();
    write!(&mut res, "<body>").unwrap();
    write!(&mut res, "<h1>Teleprobe Status</h1>").unwrap();
    write!(&mut res, "<table>").unwrap();
    write!(&mut res, "<tr>").unwrap();
    write!(&mut res, "<th>Name</th>").unwrap();
    write!(&mut res, "<th>Chip</th>").unwrap();
    write!(&mut res, "<th>Up</th>").unwrap();
    write!(&mut res, "</tr>").unwrap();

    for target in targets.targets {
        write!(&mut res, "<tr>").unwrap();
        write!(&mut res, "<td>{}</td>", target.name).unwrap();
        write!(&mut res, "<td>{}</td>", target.chip).unwrap();
        write!(&mut res, "<td>{}</td>", target.up).unwrap();
        write!(&mut res, "</tr>").unwrap();
    }
    write!(&mut res, "</table>").unwrap();
    write!(
        &mut res,
        "<br><br> -- <a href=\"https://github.com/embassy-rs/teleprobe\">Teleprobe</a> version {}",
        crate::meta::LONG_VERSION
    )
    .unwrap();
    write!(&mut res, "</body></html>").unwrap();

    Ok(html(res))
}

#[derive(Clone)]
struct Context {
    oidc_client: Option<oidc::Client>,
    config: Config,
    scheduler: Arc<Scheduler>,
}

pub async fn serve(port: u16) -> anyhow::Result<()> {
    let config = fs::read("config.yaml")?;
    let config: Config = serde_yaml::from_slice(&config)?;

    #[cfg(target_os = "linux")]
    if let Err(e) = power_enable().await {
        log::warn!("failed to enable power to all hubs: {:?}", e);
    }

    // TODO support none or multiple oidc issuers.
    let oidc_client = match config.auths.iter().find_map(|a| match a {
        Auth::Oidc(o) => Some(o),
        _ => None,
    }) {
        Some(auth) => Some(oidc::Client::new_autodiscover(&auth.issuer).await.unwrap()),
        None => None,
    };

    let context: Arc<Mutex<Context>> = Arc::new(Mutex::new(Context {
        oidc_client,
        config,
        scheduler: Scheduler::new(),
    }));

    let target_run = warp::path!("targets" / String / "run")
        .and(warp::post())
        .and(check_auth_filter(context.clone()))
        .and(warp::query())
        .and(warp::body::bytes())
        .and(with_val(context.clone()))
        .and_then(handle_run);

    let targets_run = warp::path!("targets" / "run")
        .and(warp::post())
        .and(check_auth_filter(context.clone()))
        .and(warp::query())
        .and(warp::body::bytes())
        .and(with_val(context.clone()))
        .and_then(handle_run_group);

    let list_targets = warp::path!("targets")
        .and(warp::get())
        .and(check_auth_filter(context.clone()))
        .and(with_val(context.clone()))
        .and_then(handle_list_targets);

    let home = warp::path!()
        .and(warp::get())
        .and(with_val(context.clone()))
        .and_then(handle_home);

    info!("Listening on :{}", port);
    let routes = target_run.or(targets_run).or(list_targets).or(home);
    warp::serve(routes).run(([0, 0, 0, 0], port)).await;

    Ok(())
}

fn with_val<T: Clone + Send>(val: T) -> impl Filter<Extract = (T,), Error = std::convert::Infallible> + Clone {
    warp::any().map(move || val.clone())
}

#[cfg(test)]
mod tests {
    use std::sync::atomic::Ordering;
    use std::sync::{Arc, Barrier, mpsc};
    use std::time::Duration;

    use bytes::Bytes;
    use parking_lot::Mutex;
    use tokio::runtime::Builder;
    use tokio::sync::oneshot;
    use tokio::time::timeout;
    use warp::http::StatusCode;

    use super::{Context, RunArgs, handle_run_group, run_group_with_log_capture, run_with_log_capture};
    use crate::api;
    use crate::config::Config;
    use crate::scheduler::Scheduler;

    const TEST_TIMEOUT: Duration = Duration::from_secs(5);

    #[test]
    fn cancelling_running_request_keeps_target_locked_until_worker_finishes() {
        let runtime = Builder::new_current_thread().enable_all().build().unwrap();
        runtime.block_on(async {
            let scheduler = Scheduler::new();
            let (started_tx, started_rx) = oneshot::channel();
            let (release_tx, release_rx) = mpsc::channel();
            let request = tokio::spawn(run_with_log_capture(scheduler.clone(), "a".into(), move |_| {
                started_tx.send(()).unwrap();
                release_rx.recv_timeout(TEST_TIMEOUT)?;
                Ok(())
            }));

            timeout(TEST_TIMEOUT, started_rx).await.unwrap().unwrap();
            request.abort();
            let cancelled = request.await.unwrap_err().is_cancelled();
            let still_locked = scheduler.is_in_use("a");

            // Let the worker exit before asserting, including on the broken path.
            release_tx.send(()).unwrap();
            let grant = timeout(TEST_TIMEOUT, scheduler.acquire(vec!["a".into()]))
                .await
                .unwrap();
            drop(grant);

            assert!(cancelled);
            assert!(still_locked, "cancellation released a running worker's target");
        });
    }

    #[test]
    fn cancelling_running_request_signals_worker_cancel() {
        let runtime = Builder::new_current_thread().enable_all().build().unwrap();
        runtime.block_on(async {
            let scheduler = Scheduler::new();
            let (started_tx, started_rx) = oneshot::channel();
            let (release_tx, release_rx) = mpsc::channel();
            let (observed_tx, observed_rx) = oneshot::channel();
            let request = tokio::spawn(run_with_log_capture(scheduler.clone(), "a".into(), move |cancel| {
                let before_abort = cancel.load(Ordering::Relaxed);
                started_tx.send(()).unwrap();
                release_rx.recv_timeout(TEST_TIMEOUT)?;
                observed_tx
                    .send((before_abort, cancel.load(Ordering::Relaxed)))
                    .unwrap();
                Ok(())
            }));

            timeout(TEST_TIMEOUT, started_rx).await.unwrap().unwrap();
            request.abort();
            assert!(request.await.unwrap_err().is_cancelled());

            release_tx.send(()).unwrap();
            let (before_abort, after_abort) = timeout(TEST_TIMEOUT, observed_rx).await.unwrap().unwrap();
            let grant = timeout(TEST_TIMEOUT, scheduler.acquire(vec!["a".into()]))
                .await
                .unwrap();
            drop(grant);

            assert!(!before_abort);
            assert!(after_abort, "cancellation did not signal the running worker");
        });
    }

    #[test]
    fn cancelling_queued_request_does_not_start_worker() {
        struct InvocationWitness {
            invoked: bool,
            dropped: Option<oneshot::Sender<bool>>,
        }

        impl Drop for InvocationWitness {
            fn drop(&mut self) {
                if let Some(dropped) = self.dropped.take() {
                    let _ = dropped.send(self.invoked);
                }
            }
        }

        let runtime = Builder::new_current_thread().enable_all().build().unwrap();
        runtime.block_on(async {
            let scheduler = Scheduler::new();
            let grant = scheduler.acquire(vec!["a".into()]).await;
            let (dropped_tx, dropped_rx) = oneshot::channel();
            let mut witness = InvocationWitness {
                invoked: false,
                dropped: Some(dropped_tx),
            };
            let mut request = Box::pin(run_with_log_capture(scheduler.clone(), "a".into(), move |_| {
                witness.invoked = true;
                drop(witness);
                Ok(())
            }));

            assert!(futures::poll!(request.as_mut()).is_pending());
            drop(request);
            drop(grant);
            let invoked = timeout(TEST_TIMEOUT, dropped_rx).await.unwrap().unwrap();
            let grant = timeout(TEST_TIMEOUT, scheduler.acquire(vec!["a".into()]))
                .await
                .unwrap();

            assert!(!invoked);
            drop(grant);
        });
    }

    #[test]
    fn completed_workers_release_target_and_report_outcome() {
        let runtime = Builder::new_current_thread().enable_all().build().unwrap();
        runtime.block_on(async {
            let scheduler = Scheduler::new();
            let (ok, _) = timeout(
                TEST_TIMEOUT,
                run_with_log_capture(scheduler.clone(), "a".into(), |_| Ok(())),
            )
            .await
            .unwrap();
            assert!(ok);
            assert!(!scheduler.is_in_use("a"));

            let (ok, _) = timeout(
                TEST_TIMEOUT,
                run_with_log_capture(scheduler.clone(), "a".into(), |_| anyhow::bail!("execution failed")),
            )
            .await
            .unwrap();
            assert!(!ok);
            assert!(!scheduler.is_in_use("a"));
        });
    }

    #[test]
    fn panicking_worker_reports_failure_and_releases_target() {
        let runtime = Builder::new_current_thread().enable_all().build().unwrap();
        runtime.block_on(async {
            let scheduler = Scheduler::new();
            let (ok, _) = timeout(
                TEST_TIMEOUT,
                run_with_log_capture(scheduler.clone(), "a".into(), |_| panic!("boom")),
            )
            .await
            .unwrap();
            assert!(!ok);
            assert!(!scheduler.is_in_use("a"));
        });
    }

    type BoxedRun = Box<
        dyn FnOnce(Arc<std::sync::atomic::AtomicBool>, Option<Arc<crate::run::StartBarrier>>) -> anyhow::Result<()>
            + Send,
    >;

    #[test]
    fn group_runs_members_concurrently_and_preserves_order() {
        let runtime = Builder::new_current_thread().enable_all().build().unwrap();
        runtime.block_on(async {
            let scheduler = Scheduler::new();
            let barrier = Arc::new(Barrier::new(2));
            let jobs: Vec<(String, BoxedRun)> = vec![
                (
                    "b".into(),
                    Box::new({
                        let barrier = barrier.clone();
                        move |_, _| {
                            barrier.wait();
                            Ok(())
                        }
                    }),
                ),
                (
                    "a".into(),
                    Box::new({
                        let barrier = barrier.clone();
                        move |_, _| {
                            barrier.wait();
                            Ok(())
                        }
                    }),
                ),
            ];

            let res = timeout(TEST_TIMEOUT, run_group_with_log_capture(scheduler.clone(), jobs))
                .await
                .unwrap();

            assert!(res.ok);
            assert_eq!(res.members.len(), 2);
            assert_eq!(res.members[0].target, "b");
            assert!(res.members[0].ok);
            assert_eq!(res.members[0].reason, None);
            assert_eq!(res.members[1].target, "a");
            assert!(res.members[1].ok);
            assert_eq!(res.members[1].reason, None);
            assert!(!scheduler.is_in_use("a"));
            assert!(!scheduler.is_in_use("b"));
        });
    }

    #[test]
    fn group_reports_member_failure_and_releases_targets() {
        let runtime = Builder::new_current_thread().enable_all().build().unwrap();
        runtime.block_on(async {
            let scheduler = Scheduler::new();
            let jobs: Vec<(String, BoxedRun)> = vec![
                ("a".into(), Box::new(|_, _| Ok(()))),
                ("b".into(), Box::new(|_, _| anyhow::bail!("firmware crashed"))),
            ];

            let res = timeout(TEST_TIMEOUT, run_group_with_log_capture(scheduler.clone(), jobs))
                .await
                .unwrap();

            assert!(!res.ok);
            assert!(res.members[0].ok);
            assert_eq!(res.members[0].reason, None);
            assert!(!res.members[1].ok);
            assert_eq!(res.members[1].reason.as_deref(), Some("firmware crashed"));
            assert!(!scheduler.is_in_use("a"));
            assert!(!scheduler.is_in_use("b"));
        });
    }

    #[test]
    fn cancelling_running_group_keeps_all_targets_locked_and_signals_cancel() {
        let runtime = Builder::new_current_thread().enable_all().build().unwrap();
        runtime.block_on(async {
            let scheduler = Scheduler::new();
            let (started_a_tx, started_a_rx) = oneshot::channel();
            let (started_b_tx, started_b_rx) = oneshot::channel();
            let (release_a_tx, release_a_rx) = mpsc::channel();
            let (release_b_tx, release_b_rx) = mpsc::channel();
            let (obs_a_tx, obs_a_rx) = oneshot::channel();
            let (obs_b_tx, obs_b_rx) = oneshot::channel();

            let jobs: Vec<(String, BoxedRun)> = vec![
                (
                    "a".into(),
                    Box::new(move |cancel, _| {
                        started_a_tx.send(()).unwrap();
                        release_a_rx.recv_timeout(TEST_TIMEOUT)?;
                        obs_a_tx.send(cancel.load(Ordering::Relaxed)).unwrap();
                        Ok(())
                    }),
                ),
                (
                    "b".into(),
                    Box::new(move |cancel, _| {
                        started_b_tx.send(()).unwrap();
                        release_b_rx.recv_timeout(TEST_TIMEOUT)?;
                        obs_b_tx.send(cancel.load(Ordering::Relaxed)).unwrap();
                        Ok(())
                    }),
                ),
            ];

            let request = tokio::spawn(run_group_with_log_capture(scheduler.clone(), jobs));
            timeout(TEST_TIMEOUT, started_a_rx).await.unwrap().unwrap();
            timeout(TEST_TIMEOUT, started_b_rx).await.unwrap().unwrap();

            request.abort();
            assert!(request.await.unwrap_err().is_cancelled());
            assert!(scheduler.is_in_use("a"));
            assert!(scheduler.is_in_use("b"));

            // Letting only one worker exit must keep both targets held until the last finishes.
            release_a_tx.send(()).unwrap();
            let obs_a = timeout(TEST_TIMEOUT, obs_a_rx).await.unwrap().unwrap();
            assert!(obs_a);
            assert!(scheduler.is_in_use("a"));
            assert!(scheduler.is_in_use("b"));

            release_b_tx.send(()).unwrap();
            let obs_b = timeout(TEST_TIMEOUT, obs_b_rx).await.unwrap().unwrap();
            assert!(obs_b);

            let grant = timeout(TEST_TIMEOUT, scheduler.acquire(vec!["a".into(), "b".into()]))
                .await
                .unwrap();
            drop(grant);
        });
    }

    #[test]
    fn handle_run_group_validates_request() {
        let runtime = Builder::new_current_thread().enable_all().build().unwrap();
        runtime.block_on(async {
            let config: Config = serde_yaml::from_str(
                r#"
auths: []
targets:
  - name: a
    chip: nrf52840_xxAA
    probe: 1234:0001
"#,
            )
            .unwrap();
            let cx = Arc::new(Mutex::new(Context {
                oidc_client: None,
                config,
                scheduler: Scheduler::new(),
            }));

            let bad_json = handle_run_group(RunArgs { timeout: None }, Bytes::from_static(b"not json"), cx.clone())
                .await
                .unwrap();
            assert_eq!(bad_json.status(), StatusCode::BAD_REQUEST);

            let empty_body = serde_json::to_vec(&api::RunRequest { members: vec![] }).unwrap();
            let empty = handle_run_group(RunArgs { timeout: None }, Bytes::from(empty_body), cx.clone())
                .await
                .unwrap();
            assert_eq!(empty.status(), StatusCode::BAD_REQUEST);

            let dup_body = serde_json::to_vec(&api::RunRequest {
                members: vec![
                    api::RunMember {
                        target: "a".into(),
                        elf: vec![],
                    },
                    api::RunMember {
                        target: "a".into(),
                        elf: vec![],
                    },
                ],
            })
            .unwrap();
            let dup = handle_run_group(RunArgs { timeout: None }, Bytes::from(dup_body), cx.clone())
                .await
                .unwrap();
            assert_eq!(dup.status(), StatusCode::BAD_REQUEST);

            let unknown_body = serde_json::to_vec(&api::RunRequest {
                members: vec![api::RunMember {
                    target: "nope".into(),
                    elf: vec![],
                }],
            })
            .unwrap();
            let unknown = handle_run_group(RunArgs { timeout: None }, Bytes::from(unknown_body), cx.clone())
                .await
                .unwrap();
            assert_eq!(unknown.status(), StatusCode::NOT_FOUND);
        });
    }

    #[test]
    fn group_failure_cancels_remaining_members() {
        let runtime = Builder::new_current_thread().enable_all().build().unwrap();
        runtime.block_on(async {
            let scheduler = Scheduler::new();
            let jobs: Vec<(String, BoxedRun)> = vec![
                ("a".into(), Box::new(|_, _| anyhow::bail!("member failed"))),
                (
                    "b".into(),
                    Box::new(|cancel, _| {
                        let deadline = std::time::Instant::now() + TEST_TIMEOUT;
                        while !cancel.load(Ordering::Relaxed) {
                            assert!(std::time::Instant::now() < deadline, "member b was not cancelled");
                            std::thread::sleep(Duration::from_millis(5));
                        }
                        anyhow::bail!("Cancelled")
                    }),
                ),
            ];

            let res = timeout(TEST_TIMEOUT, run_group_with_log_capture(scheduler.clone(), jobs))
                .await
                .unwrap();

            assert!(!res.ok);
            assert_eq!(res.members[0].reason.as_deref(), Some("member failed"));
            assert_eq!(res.members[1].reason.as_deref(), Some("Cancelled"));
            assert!(!scheduler.is_in_use("a"));
            assert!(!scheduler.is_in_use("b"));
        });
    }

    #[test]
    fn group_panic_cancels_remaining_members() {
        let runtime = Builder::new_current_thread().enable_all().build().unwrap();
        runtime.block_on(async {
            let scheduler = Scheduler::new();
            let jobs: Vec<(String, BoxedRun)> = vec![
                ("a".into(), Box::new(|_, _| panic!("boom"))),
                (
                    "b".into(),
                    Box::new(|cancel, _| {
                        let deadline = std::time::Instant::now() + TEST_TIMEOUT;
                        while !cancel.load(Ordering::Relaxed) {
                            assert!(std::time::Instant::now() < deadline, "member b was not cancelled");
                            std::thread::sleep(Duration::from_millis(5));
                        }
                        anyhow::bail!("Cancelled")
                    }),
                ),
            ];

            let res = timeout(TEST_TIMEOUT, run_group_with_log_capture(scheduler.clone(), jobs))
                .await
                .unwrap();

            assert!(!res.ok);
            assert_eq!(res.members[0].reason.as_deref(), Some("panicked"));
            assert_eq!(res.members[1].reason.as_deref(), Some("Cancelled"));
        });
    }

    #[test]
    fn group_pass_does_not_cancel_remaining_members() {
        let runtime = Builder::new_current_thread().enable_all().build().unwrap();
        runtime.block_on(async {
            let scheduler = Scheduler::new();
            let (done_a_tx, done_a_rx) = mpsc::channel();
            let jobs: Vec<(String, BoxedRun)> = vec![
                (
                    "a".into(),
                    Box::new(move |_, _| {
                        done_a_tx.send(()).unwrap();
                        Ok(())
                    }),
                ),
                (
                    "b".into(),
                    Box::new(move |cancel, _| {
                        done_a_rx.recv_timeout(TEST_TIMEOUT)?;
                        std::thread::sleep(Duration::from_millis(20));
                        assert!(!cancel.load(Ordering::Relaxed), "passing member cancelled group");
                        Ok(())
                    }),
                ),
            ];

            let res = timeout(TEST_TIMEOUT, run_group_with_log_capture(scheduler, jobs))
                .await
                .unwrap();

            assert!(res.ok);
        });
    }

    #[test]
    fn group_start_barrier_synchronizes_fast_and_slow_setup() {
        let runtime = Builder::new_current_thread().enable_all().build().unwrap();
        runtime.block_on(async {
            let scheduler = Scheduler::new();
            let (a_started_tx, a_started_rx) = mpsc::channel();
            let (b_setup_done_tx, b_setup_done_rx) = mpsc::channel();

            let jobs: Vec<(String, BoxedRun)> = vec![
                (
                    "a".into(),
                    Box::new(move |_, barrier| {
                        barrier.expect("group barrier").wait()?;
                        a_started_tx.send(std::time::Instant::now()).unwrap();
                        Ok(())
                    }),
                ),
                (
                    "b".into(),
                    Box::new(move |_, barrier| {
                        std::thread::sleep(Duration::from_millis(40));
                        b_setup_done_tx.send(std::time::Instant::now()).unwrap();
                        barrier.expect("group barrier").wait()?;
                        Ok(())
                    }),
                ),
            ];

            let res = timeout(TEST_TIMEOUT, run_group_with_log_capture(scheduler, jobs))
                .await
                .unwrap();

            assert!(res.ok);
            let a_started = a_started_rx.recv().unwrap();
            let b_setup_done = b_setup_done_rx.recv().unwrap();
            assert!(
                a_started >= b_setup_done,
                "fast member started before slow setup finished"
            );
        });
    }

    #[test]
    fn group_setup_failure_aborts_start_barrier() {
        let runtime = Builder::new_current_thread().enable_all().build().unwrap();
        runtime.block_on(async {
            let scheduler = Scheduler::new();
            let jobs: Vec<(String, BoxedRun)> = vec![
                (
                    "a".into(),
                    Box::new(|_, barrier| {
                        barrier.expect("group barrier").wait()?;
                        Ok(())
                    }),
                ),
                (
                    "b".into(),
                    Box::new(|_, _| {
                        std::thread::sleep(Duration::from_millis(20));
                        anyhow::bail!("flash failed")
                    }),
                ),
            ];

            let res = timeout(TEST_TIMEOUT, run_group_with_log_capture(scheduler.clone(), jobs))
                .await
                .unwrap();

            assert!(!res.ok);
            assert_eq!(res.members[0].reason.as_deref(), Some("Cancelled"));
            assert_eq!(res.members[1].reason.as_deref(), Some("flash failed"));
            assert!(!scheduler.is_in_use("a"));
            assert!(!scheduler.is_in_use("b"));
        });
    }

    #[test]
    fn group_disconnect_aborts_start_barrier() {
        let runtime = Builder::new_current_thread().enable_all().build().unwrap();
        runtime.block_on(async {
            let scheduler = Scheduler::new();
            let (a_at_barrier_tx, a_at_barrier_rx) = oneshot::channel();
            let (a_exited_tx, a_exited_rx) = oneshot::channel();
            let (b_flashing_tx, b_flashing_rx) = oneshot::channel();
            let (b_finish_flash_tx, b_finish_flash_rx) = mpsc::channel();
            let (b_exited_tx, b_exited_rx) = oneshot::channel();

            let jobs: Vec<(String, BoxedRun)> = vec![
                (
                    "a".into(),
                    Box::new(move |_, barrier| {
                        a_at_barrier_tx.send(()).unwrap();
                        let res = barrier.expect("group barrier").wait();
                        a_exited_tx.send(res.is_err()).unwrap();
                        res
                    }),
                ),
                (
                    "b".into(),
                    Box::new(move |_, barrier| {
                        b_flashing_tx.send(()).unwrap();
                        b_finish_flash_rx.recv_timeout(TEST_TIMEOUT)?;
                        let res = barrier.expect("group barrier").wait();
                        b_exited_tx.send(res.is_err()).unwrap();
                        res
                    }),
                ),
            ];

            let request = tokio::spawn(run_group_with_log_capture(scheduler.clone(), jobs));
            timeout(TEST_TIMEOUT, a_at_barrier_rx).await.unwrap().unwrap();
            timeout(TEST_TIMEOUT, b_flashing_rx).await.unwrap().unwrap();

            request.abort();
            assert!(request.await.unwrap_err().is_cancelled());

            // Member a wakes up from the barrier immediately, even while b is still flashing.
            assert!(timeout(TEST_TIMEOUT, a_exited_rx).await.unwrap().unwrap());
            assert!(scheduler.is_in_use("a"));
            assert!(scheduler.is_in_use("b"));

            // Once b finishes flashing and hits the barrier, it also exits and targets are released.
            b_finish_flash_tx.send(()).unwrap();
            assert!(timeout(TEST_TIMEOUT, b_exited_rx).await.unwrap().unwrap());

            let grant = timeout(TEST_TIMEOUT, scheduler.acquire(vec!["a".into(), "b".into()]))
                .await
                .unwrap();
            drop(grant);
        });
    }
}
