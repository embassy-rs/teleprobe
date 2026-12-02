use std::collections::HashMap;
use std::fmt::Write;
use std::fs;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};

use anyhow::bail;
use bytes::Bytes;
use log::{error, info};
use parking_lot::Mutex;
use probe_rs::probe::list::Lister;
use serde::{Deserialize, Serialize};
use tokio::task::spawn_blocking;
use warp::http::StatusCode;
use warp::reply::{html, with_status};
use warp::{Filter, Rejection, Reply};

use crate::auth::oidc;
use crate::auth::oidc::Client;
use crate::config::{Auth, Config, OidcAuthRule};
#[cfg(target_os = "linux")]
use crate::probe::power_enable;
use crate::scheduler::Scheduler;
use crate::util::ondrop::OnDrop;
use crate::{api, probe, run};

fn run_firmware_on_device(
    elf: Bytes,
    probe: probe::Opts,
    timeout: Duration,
    cancel: Arc<AtomicBool>,
) -> anyhow::Result<()> {
    let mut sess = probe::connect(&probe)?;

    let opts = run::Options {
        deadline: Some(Instant::now() + timeout),
        cancel: Some(cancel),
        ..Default::default()
    };
    run::run(&mut sess, &elf, opts)?;

    Ok(())
}

async fn run_with_log_capture(
    scheduler: Arc<Scheduler>,
    target: String,
    run: impl FnOnce(Arc<AtomicBool>) -> anyhow::Result<()> + Send + 'static,
) -> (bool, Vec<u8>) {
    let grant = scheduler.acquire(vec![target]).await;

    // If the client disconnects, this future is dropped, and nobody is waiting for the result.
    // Cancel the run so the target is freed early. After a normal finish, this does nothing.
    let cancel = Arc::new(AtomicBool::new(false));
    let _cancel_on_drop = OnDrop::new({
        let cancel = cancel.clone();
        move || cancel.store(true, Ordering::Relaxed)
    });

    let (ok, entries) = spawn_blocking(move || {
        // A disconnected HTTP waiter must not release a running worker's target.
        let _grant = grant;
        crate::logutil::with_capture(|| match crate::logutil::catch_panic(|| run(cancel)) {
            Ok(Ok(())) => true,
            Ok(Err(e)) => {
                error!("Run failed: {:?}", e);
                false
            }
            // The panic hook has already logged the message and backtrace into the capture.
            Err(_) => {
                error!("Run failed: panicked");
                false
            }
        })
    })
    .await
    .unwrap();

    let mut res = String::new();
    for entry in entries {
        writeln!(&mut res, "{} - {}", entry.level, entry.message).unwrap();
    }
    (ok, res.into_bytes())
}

macro_rules! reject {
    (StatusCode::$code:ident, $($x:tt)*) => {
        return Ok(with_status(
            format!($($x)*).as_bytes().to_vec(),
            StatusCode::$code,
        ))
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

async fn handle_run(name: String, args: RunArgs, elf: Bytes, cx: Arc<Mutex<Context>>) -> Result<impl Reply, Rejection> {
    let target = {
        let context = cx.lock();
        match context.config.targets.iter().find(|t| t.name == name) {
            Some(x) => x.clone(),
            None => reject!(StatusCode::NOT_FOUND, "Target not found: {}", name),
        }
    };

    let scheduler = cx.lock().scheduler.clone();

    let probe = probe::Opts {
        chip: target.chip.clone(),
        connect_under_reset: target.connect_under_reset,
        probe: Some(target.probe.clone()),
        speed: target.speed,
        power_reset: target.power_reset,
        cycle_delay_seconds: target.cycle_delay_seconds,
        max_settle_time_millis: target.max_settle_time_millis,
        protocol: None,
    };

    let timeout = {
        let config = &mut cx.lock().config;
        Duration::from_secs(args.timeout.unwrap_or(config.default_timeout).min(config.max_timeout))
    };

    let (ok, logs) = run_with_log_capture(scheduler, target.name, move |cancel| {
        run_firmware_on_device(elf, probe, timeout, cancel)
    })
    .await;
    let status = if ok { StatusCode::OK } else { StatusCode::BAD_REQUEST };

    Ok(with_status(logs, status))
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
    let routes = target_run.or(list_targets).or(home);
    warp::serve(routes).run(([0, 0, 0, 0], port)).await;

    Ok(())
}

fn with_val<T: Clone + Send>(val: T) -> impl Filter<Extract = (T,), Error = std::convert::Infallible> + Clone {
    warp::any().map(move || val.clone())
}

#[cfg(test)]
mod tests {
    use std::sync::atomic::Ordering;
    use std::sync::mpsc;
    use std::time::Duration;

    use tokio::runtime::Builder;
    use tokio::sync::oneshot;
    use tokio::time::timeout;

    use super::run_with_log_capture;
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
}
