use std::collections::{HashMap, HashSet};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Condvar, Mutex, Weak};
use std::time::{Duration, Instant};

use anyhow::Result;
use serde_json::Value;
use shelllist_daemon_core::RecentResults;
use shelllist_daemon_tokio::EventEmitter as SignalEmitter;
use tokio::sync::{mpsc as tokio_mpsc, oneshot};

use crate::application::{Application, BackgroundScanScheduler, ScanRequest};
use crate::error::{DomainError, ErrorOperation, recover_lock};
use crate::generated::{CONTROL_QUEUE_CAPACITY, WORK_QUEUE_CAPACITY, WORKER_COUNT};
use crate::nm::Nm;
use crate::output::api_data_value;
use crate::protocol::{Method, Stream};

mod admission;
mod health_feedback;
mod lanes;
mod subscriptions;
use admission::ConnectAttempts;
pub(crate) use admission::{ConnectAttemptGuard, ConnectAttemptKey};
use lanes::BlockingLane;
use subscriptions::{Control, SharedPayloadDemand};

type Job = Box<dyn FnOnce(&Nm) + Send + 'static>;

static REQUEST_IDS: shelllist_daemon_core::IdSequence = shelllist_daemon_core::IdSequence::new(1);

pub(crate) fn next_request_id(prefix: &str) -> String {
    REQUEST_IDS.next(prefix)
}

const FAST_WORKER_COUNT: usize = 1;
const READ_WORKER_COUNT: usize = 4;
const RUNTIME_SHUTDOWN_TIMEOUT: Duration = Duration::from_secs(5);
const TERMINAL_RESULT_TTL: Duration = Duration::from_secs(300);
const TERMINAL_RESULT_LIMIT: usize = 256;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum TaskKind {
    Connect,
    Scan,
    Band,
    Statistics,
    Hotspot,
    Vpn,
}

impl TaskKind {
    fn stream(self) -> Stream {
        match self {
            Self::Connect => Stream::WifiConnect,
            Self::Scan => Stream::WifiScan,
            Self::Band => Stream::WifiBand,
            Self::Statistics => Stream::NetworkStatistics,
            Self::Hotspot => Stream::Hotspot,
            Self::Vpn => Stream::Vpn,
        }
    }

    fn operation(self) -> ErrorOperation {
        match self {
            Self::Connect => ErrorOperation::Connect,
            Self::Scan => ErrorOperation::Scan,
            Self::Band => ErrorOperation::BandOperation,
            Self::Statistics => ErrorOperation::Statistics,
            Self::Hotspot => ErrorOperation::HotspotOperation,
            Self::Vpn => ErrorOperation::VpnOperation,
        }
    }
}

#[derive(Debug, Clone, Copy, Default)]
pub(crate) struct CancelOutcome {
    pub(crate) task: bool,
    pub(crate) subscription: bool,
}

impl CancelOutcome {
    pub(crate) fn found(self) -> bool {
        self.task || self.subscription
    }
}

struct TaskHandle {
    nm: Arc<Nm>,
    started: Instant,
    progress: Option<Value>,
    // Ordered only within this owned request, never a cross-stream clock.
    observation_revision: u64,
    terminal: bool,
    timed_out: bool,
    kind: TaskKind,
    owner: Option<String>,
    target_ssid: Option<Arc<[u8]>>,
    cancellation: Arc<AtomicBool>,
}

impl TaskHandle {
    fn request_cancel(&self) -> CancelledTask {
        self.cancellation.store(true, Ordering::Release);
        CancelledTask {
            nm: Arc::clone(&self.nm),
            kind: self.kind,
            target_ssid: self.target_ssid.clone(),
        }
    }
}

struct TerminalRequestResult {
    stream: Stream,
    event: Value,
    observation_revision: u64,
}

fn terminal_request_status(
    results: &mut RecentResults<TerminalRequestResult>,
    request_id: &str,
    owner: Option<&str>,
) -> Option<Value> {
    results.get_owned(request_id, owner).map(|result| {
        serde_json::json!({
            "request_id": request_id,
            "status": "finished",
            "stream": result.stream,
            "event": result.event,
            "operation_revision": result.observation_revision,
        })
    })
}

struct TaskRegistration {
    runtime: Weak<DaemonRuntime>,
    request_id: String,
    cancellation: Arc<AtomicBool>,
}

impl TaskRegistration {
    fn new(
        runtime: &Arc<DaemonRuntime>,
        request_id: String,
        kind: TaskKind,
        owner: Option<String>,
        target_ssid: Option<Vec<u8>>,
        nm: Arc<Nm>,
    ) -> Self {
        let cancellation = Arc::new(AtomicBool::new(false));
        recover_lock(&runtime.tasks, "daemon task map").insert(
            request_id.clone(),
            TaskHandle {
                nm,
                started: Instant::now(),
                progress: None,
                observation_revision: 1,
                terminal: false,
                timed_out: false,
                kind,
                owner,
                target_ssid: target_ssid.map(Arc::from),
                cancellation: Arc::clone(&cancellation),
            },
        );
        Self {
            runtime: Arc::downgrade(runtime),
            request_id,
            cancellation,
        }
    }
}

impl Drop for TaskRegistration {
    fn drop(&mut self) {
        let Some(runtime) = self.runtime.upgrade() else {
            return;
        };
        let mut tasks = recover_lock(&runtime.tasks, "daemon task map");
        if tasks
            .get(&self.request_id)
            .is_some_and(|handle| Arc::ptr_eq(&handle.cancellation, &self.cancellation))
        {
            tasks.remove(&self.request_id);
        }
        drop(tasks);
        runtime.tasks_changed.notify_all();
    }
}

struct CancelledTask {
    nm: Arc<Nm>,
    kind: TaskKind,
    target_ssid: Option<Arc<[u8]>>,
}

pub(crate) struct DaemonRuntime {
    nm: Arc<Nm>,
    tokio: tokio::runtime::Handle,
    work: BlockingLane,
    fast_work: BlockingLane,
    read_work: BlockingLane,
    control: tokio_mpsc::Sender<Control>,
    tasks: Mutex<HashMap<String, TaskHandle>>,
    terminal_results: Mutex<RecentResults<TerminalRequestResult>>,
    tasks_changed: Condvar,
    connect_attempts: ConnectAttempts,
    status_observations: crate::daemon_status::observation::StatusObservations,
    cache_refresh_pending: AtomicBool,
}

impl DaemonRuntime {
    pub(crate) fn start(nm: Nm, tokio: tokio::runtime::Handle) -> Result<Arc<Self>> {
        let nm = Arc::new(nm);
        // start() runs off the async executor. Absence is supported; the owner
        // watcher primes a new scope when NM appears.
        let _ = nm.scoped();
        let work = BlockingLane::start(&tokio, "work", WORK_QUEUE_CAPACITY, WORKER_COUNT);
        let fast_work =
            BlockingLane::start(&tokio, "fast-work", WORK_QUEUE_CAPACITY, FAST_WORKER_COUNT);
        let read_work =
            BlockingLane::start(&tokio, "read-work", WORK_QUEUE_CAPACITY, READ_WORKER_COUNT);
        let (control_tx, control_rx) = tokio_mpsc::channel(CONTROL_QUEUE_CAPACITY);

        let runtime = Arc::new(Self {
            nm,
            tokio: tokio.clone(),
            work,
            fast_work,
            read_work,
            control: control_tx,
            tasks: Mutex::new(HashMap::new()),
            terminal_results: Mutex::new(RecentResults::new(
                TERMINAL_RESULT_LIMIT,
                Some(TERMINAL_RESULT_TTL),
            )),
            tasks_changed: Condvar::new(),
            connect_attempts: ConnectAttempts::default(),
            status_observations: Default::default(),
            cache_refresh_pending: AtomicBool::new(false),
        });
        subscriptions::start(&tokio, Arc::downgrade(&runtime), control_rx);
        let control = runtime.control.clone();
        let event_runtime = Arc::downgrade(&runtime);
        runtime.nm.subscribe_events(Arc::new(move |change| {
            let scope = event_runtime
                .upgrade()
                .map_or(SharedPayloadDemand::ALL, |runtime| {
                    runtime.network_change_scope(change)
                });
            let _ = control.try_send(Control::NetworkChanged(scope));
        }));
        let health_control = runtime.control.clone();
        let dns_runtime = Arc::downgrade(&runtime);
        runtime.nm.subscribe_health(Arc::new(move |signal| {
            if signal.subject == crate::nm::HealthSubject::Device
                && signal.state == crate::nm::NM_DEVICE_STATE_ACTIVATED
                && let Some(runtime) = dns_runtime.upgrade()
            {
                runtime.replace_silent_dns(Some(signal.path.clone()));
            }
            let _ = health_control.try_send(Control::HealthSignal(signal));
        }));
        // A network that came up before this daemon sent its signal already.
        runtime.replace_silent_dns(None);
        Ok(runtime)
    }

    /// Give a Wi-Fi link working DNS when its own servers never reply, then let
    /// NetworkManager look again: only now can it see a sign-in page. This waits
    /// on the network, so it stays off the bounded request lanes.
    fn replace_silent_dns(&self, device: Option<String>) {
        let nm = Arc::clone(&self.nm);
        self.tokio.spawn_blocking(move || {
            let result = nm.scoped().and_then(|nm| {
                let devices = match device {
                    Some(device) => vec![device],
                    None => nm.wifi_device_paths()?,
                };
                for device in devices {
                    if nm.replace_silent_dns(&device)?.is_some() {
                        nm.connectivity_check()?;
                    }
                }
                Ok(())
            });
            if let Err(error) = result {
                tracing::debug!(error = %crate::error::err_chain(&error), "could not check the network's DNS servers");
            }
        });
    }

    pub(crate) fn network_manager_connection(&self) -> crate::sync_dbus::Connection {
        self.nm.connection()
    }

    pub(crate) fn refresh_network_manager_scope(&self) -> Result<()> {
        self.nm.scoped()?.ensure_current_owner()?;
        let _ = self
            .control
            .try_send(Control::NetworkChanged(SharedPayloadDemand::ALL));
        Ok(())
    }

    pub(crate) fn network_manager_owner_changed(&self, owner: Option<&str>) {
        self.nm.invalidate_owner_state(owner);
        self.invalidate_status();
        for task in recover_lock(&self.tasks, "daemon task map").values() {
            if Some(task.nm.destination()) != owner {
                task.cancellation.store(true, Ordering::Release);
                task.nm.wake_waiters();
            }
        }
        // Do not enqueue a disconnect against the replacement owner. Existing
        // workers retain their old endpoint for any cleanup they need to attempt.
        let _ = self
            .control
            .try_send(Control::NetworkChanged(SharedPayloadDemand::ALL));
    }

    pub(crate) fn store_terminal_result(
        &self,
        request_id: &str,
        owner: Option<String>,
        stream: Stream,
        mut event: Value,
    ) -> Option<Value> {
        // Check outside the task lock: a D-Bus owner lookup must not block cancel.
        let bound_nm = recover_lock(&self.tasks, "daemon task map")
            .get(request_id)
            .map(|task| Arc::clone(&task.nm));
        let owner_changed = event["event"] == "succeeded"
            && bound_nm.is_some_and(|nm| nm.ensure_current_owner().is_err());
        // Completion and cancellation share one linearization point. If the
        // cancellation won, a just-computed success cannot authorize portal
        // launch while the queued abort disconnects its link.
        let mut tasks = recover_lock(&self.tasks, "daemon task map");
        let mut results = recover_lock(&self.terminal_results, "terminal request results");
        // Terminal evidence is immutable, including during worker teardown.
        if let Some(result) = results.get_owned(request_id, owner.as_deref()) {
            return Some(result.event.clone());
        }
        let task = tasks.get_mut(request_id).filter(|task| task.owner == owner);
        if task.as_ref().is_some_and(|task| task.terminal) {
            return None; // Evicted/expired evidence stays unknown, not a new outcome.
        }
        if let Some(task) = task.as_ref()
            && task.kind == TaskKind::Connect
            && (owner_changed || task.cancellation.load(Ordering::Acquire))
            && event["event"] == "succeeded"
        {
            demote_to_cancelled(&mut event, task.timed_out);
        }
        let observation_revision =
            task.filter(|task| task.kind.stream() == stream)
                .map_or(1, |task| {
                    task.terminal = true;
                    task.observation_revision = task.observation_revision.saturating_add(1);
                    task.observation_revision
                });
        event["operation_revision"] = serde_json::json!(observation_revision);
        results.record(
            request_id.to_string(),
            owner,
            TerminalRequestResult {
                stream,
                event: event.clone(),
                observation_revision,
            },
        );
        Some(event)
    }

    pub(crate) fn request_status(&self, request_id: &str, owner: Option<&str>) -> Value {
        // Use the publication/teardown lock order. Checking results and tasks
        // separately can return running (or unknown) after terminal publication.
        let tasks = recover_lock(&self.tasks, "daemon task map");
        let mut results = recover_lock(&self.terminal_results, "terminal request results");
        if let Some(status) = terminal_request_status(&mut results, request_id, owner) {
            return status;
        }
        if let Some(task) = tasks
            .get(request_id)
            .filter(|task| task.owner.as_deref() == owner && !task.terminal)
        {
            return serde_json::json!({
                "request_id": request_id,
                "status": "running",
                "stream": task.kind.stream(),
                "elapsed_ms": crate::deadline::duration_ms(task.started.elapsed()),
                "event": task.progress,
                "operation_revision": task.observation_revision,
                "cancellation_requested": task.cancellation.load(Ordering::Acquire),
                "timed_out": task.timed_out,
            });
        }
        serde_json::json!({
            "request_id": request_id,
            "status": "unknown",
        })
    }

    fn owner_is_connecting(&self, owner: &str) -> bool {
        recover_lock(&self.tasks, "daemon task map")
            .values()
            .any(|task| task.kind == TaskKind::Connect && task.owner.as_deref() == Some(owner))
    }

    pub(crate) fn store_connect_progress(
        &self,
        request_id: &str,
        owner: Option<&str>,
        mut event: Value,
    ) -> Option<Value> {
        let mut tasks = recover_lock(&self.tasks, "daemon task map");
        if let Some(task) = tasks.get_mut(request_id)
            && task.owner.as_deref() == owner
            && task.kind == TaskKind::Connect
        {
            let mut results = recover_lock(&self.terminal_results, "terminal request results");
            if let Some(result) = results.get_owned(request_id, owner) {
                return Some(result.event.clone());
            }
            if task.terminal {
                return None; // Retention expired; never publish progress after completion.
            }
            task.observation_revision = task.observation_revision.saturating_add(1);
            event["operation_revision"] = serde_json::json!(task.observation_revision);
            task.progress = Some(event.clone());
            return Some(event);
        }
        None
    }

    /// Request cancellation, never fabricate completion. The task and admission
    /// guard remain live until the worker acknowledges and unwinds.
    fn expire_connect(&self, request_id: &str) {
        let task = {
            let mut tasks = recover_lock(&self.tasks, "daemon task map");
            let Some(task) = tasks
                .get_mut(request_id)
                .filter(|t| t.kind == TaskKind::Connect && !t.terminal)
            else {
                return;
            };
            if recover_lock(&self.terminal_results, "terminal request results")
                .get_owned(request_id, task.owner.as_deref())
                .is_some()
            {
                return;
            }
            task.timed_out = true;
            task.request_cancel()
        };
        tracing::warn!(%request_id, "Wi-Fi operation deadline reached; awaiting cancellation acknowledgement");
        self.nm.wake_waiters();
        self.abort_cancelled_connect(request_id, Some(&task));
    }

    pub(crate) async fn shutdown(&self) {
        {
            let tasks = recover_lock(&self.tasks, "daemon task map");
            tasks
                .values()
                .for_each(|task| task.cancellation.store(true, Ordering::Release));
        }
        self.nm.wake_waiters();

        let (reply, stopped) = oneshot::channel();
        if self.control.send(Control::Shutdown(reply)).await.is_ok() {
            let _ = tokio::time::timeout(RUNTIME_SHUTDOWN_TIMEOUT, stopped).await;
        }
        tokio::join!(
            self.work.shutdown(),
            self.fast_work.shutdown(),
            self.read_work.shutdown()
        );
    }

    /// Serialize application results at the transport boundary. Preserve the
    /// read lane for the existing read-only methods; other calls stay serialized.
    pub(crate) fn call_application<T: serde::Serialize>(
        self: &Arc<Self>,
        method: Method,
        action: impl FnOnce(&Application<'_>) -> Result<T> + Send + 'static,
    ) -> Result<Value> {
        let spec = method.spec();
        let call = move |nm: &Nm| {
            api_data_value(
                spec.response_key,
                &action(&Application::new(nm))?,
                "serialize daemon method response JSON",
            )
        };
        if matches!(
            method,
            Method::NetworkConnectivity
                | Method::NetworkInventory
                | Method::NetworkDevices
                | Method::NetworkConnections
                | Method::NetworkState
                | Method::DiscoveryServices
                | Method::WifiSaved
        ) {
            self.call_read(spec.operation, call)
        } else {
            self.call(spec.operation, call)
        }
    }

    pub(crate) fn call_status(self: &Arc<Self>) -> Result<Value> {
        let runtime = Arc::clone(self);
        self.read_work.call(ErrorOperation::Status, move || {
            api_data_value(
                Method::WifiStatus.spec().response_key,
                &runtime.observe_status()?,
                "serialize daemon method response JSON",
            )
        })
    }

    fn observe_status(&self) -> Result<Value> {
        self.status_observations.observe(|| {
            let nm = self.nm.scoped()?;
            let application = Application::new(&nm);
            let status = application.status_snapshot()?;
            let value = serde_json::to_value(&status)?;
            application.persist_status(&status);
            nm.ensure_current_owner()?;
            Ok(value)
        })
    }

    fn invalidate_status(&self) {
        self.status_observations.invalidate();
    }

    /// Invalidate the status only for a change it can show, and name the shared
    /// payloads the change may have altered.
    fn network_change_scope(&self, change: &crate::nm::NetworkChange) -> SharedPayloadDemand {
        use crate::nm::NetworkChange;
        let scope = match change {
            NetworkChange::Any => SharedPayloadDemand::ALL,
            NetworkChange::Networks => SharedPayloadDemand::NETWORKS,
            NetworkChange::AccessPoint(path) => SharedPayloadDemand {
                status: self.status_observations.shows_access_point(path),
                ..SharedPayloadDemand::NETWORKS
            },
        };
        if scope.status {
            self.invalidate_status();
        }
        scope
    }

    pub(crate) fn call<T>(
        &self,
        operation: ErrorOperation,
        task: impl FnOnce(&Nm) -> Result<T> + Send + 'static,
    ) -> Result<T>
    where
        T: Send + 'static,
    {
        self.call_on_lane(&self.fast_work, operation, task)
    }

    /// Bounded long-running work must not occupy the single fast mutation worker.
    pub(crate) fn call_work<T>(
        &self,
        operation: ErrorOperation,
        task: impl FnOnce(&Nm) -> Result<T> + Send + 'static,
    ) -> Result<T>
    where
        T: Send + 'static,
    {
        self.call_on_lane(&self.work, operation, task)
    }

    pub(crate) fn call_read<T>(
        &self,
        operation: ErrorOperation,
        task: impl FnOnce(&Nm) -> Result<T> + Send + 'static,
    ) -> Result<T>
    where
        T: Send + 'static,
    {
        self.call_on_lane(&self.read_work, operation, task)
    }

    fn call_on_lane<T>(
        &self,
        lane: &BlockingLane,
        operation: ErrorOperation,
        task: impl FnOnce(&Nm) -> Result<T> + Send + 'static,
    ) -> Result<T>
    where
        T: Send + 'static,
    {
        let nm = self.nm.scoped()?;
        lane.call(operation, move || {
            let result = task(&nm)?;
            nm.ensure_current_owner()?;
            Ok(result)
        })
    }

    pub(crate) fn begin_connect_attempt(
        self: &Arc<Self>,
        attempt: ConnectAttemptKey,
    ) -> Result<ConnectAttemptGuard> {
        self.connect_attempts.begin(attempt)
    }

    pub(crate) fn start_cancellable(
        self: &Arc<Self>,
        request_prefix: &str,
        kind: TaskKind,
        owner: Option<String>,
        target_ssid: Option<Vec<u8>>,
        task: impl FnOnce(&Nm, &AtomicBool, &str) + Send + 'static,
    ) -> Result<String> {
        let nm = self.nm.scoped()?;
        let registration = TaskRegistration::new(
            self,
            next_request_id(request_prefix),
            kind,
            owner,
            target_ssid,
            Arc::clone(&nm),
        );
        let request_id = registration.request_id.clone();
        self.work.try_submit(
            kind.operation(),
            Box::new(move || {
                if nm.ensure_current_owner().is_err() {
                    registration.cancellation.store(true, Ordering::Release);
                }
                task(&nm, &registration.cancellation, &registration.request_id);
            }),
        )?;
        if kind == TaskKind::Connect {
            let runtime = Arc::downgrade(self);
            let id = request_id.clone();
            self.tokio.spawn(async move {
                tokio::time::sleep(crate::generated::CONNECT_OPERATION_TIMEOUT).await;
                if let Some(runtime) = runtime.upgrade() {
                    runtime.expire_connect(&id);
                }
            });
        }
        Ok(request_id)
    }

    pub(crate) fn cancel_connects_for_ssid(
        &self,
        forget_request_id: &str,
        ssid: &[u8],
    ) -> Vec<String> {
        let mut tasks = recover_lock(&self.tasks, "daemon task map");
        let mut request_ids = tasks
            .iter_mut()
            .filter_map(|(request_id, handle)| {
                (handle.kind == TaskKind::Connect && handle.target_ssid.as_deref() == Some(ssid))
                    .then(|| {
                        handle.cancellation.store(true, Ordering::Relaxed);
                        request_id.clone()
                    })
            })
            .collect::<Vec<_>>();
        request_ids.sort();
        drop(tasks);
        if !request_ids.is_empty() {
            tracing::info!(
                request_id = forget_request_id,
                connect_request_ids = ?request_ids,
                requests = request_ids.len(),
                "cancelling in-flight Wi-Fi connections before forget"
            );
            self.nm.wake_waiters();
        }
        request_ids
    }

    pub(crate) fn wait_for_tasks(&self, request_ids: &[String], timeout: Duration) -> Vec<String> {
        if request_ids.is_empty() {
            return Vec::new();
        }
        let deadline = Instant::now()
            .checked_add(timeout)
            .unwrap_or_else(Instant::now);
        let mut tasks = recover_lock(&self.tasks, "daemon task map");
        while request_ids.iter().any(|id| tasks.contains_key(id)) {
            if Instant::now() >= deadline {
                break;
            }
            let waited = self
                .tasks_changed
                .wait_timeout(tasks, deadline.saturating_duration_since(Instant::now()));
            tasks = match waited {
                Ok((tasks, _)) => tasks,
                Err(poisoned) => {
                    tracing::error!(
                        "recovering poisoned daemon task map while waiting for cancellation"
                    );
                    poisoned.into_inner().0
                }
            };
        }
        pending_task_ids(&tasks, request_ids)
    }

    pub(crate) fn subscribe(
        &self,
        subscription_id: String,
        owner: Option<String>,
        streams: Vec<Stream>,
        emitter: SignalEmitter<'static>,
    ) -> Result<()> {
        let (reply_tx, reply_rx) = oneshot::channel();
        self.control
            .try_send(Control::subscribe(
                subscription_id,
                owner,
                streams,
                emitter,
                reply_tx,
            ))
            .map_err(|error| tokio_queue_error(ErrorOperation::Subscribe, "control", error))?;
        reply_rx
            .blocking_recv()
            .map_err(|_| runtime_stopped(ErrorOperation::Subscribe))
    }

    pub(crate) fn cancel(&self, request_id: &str, owner: Option<&str>) -> CancelOutcome {
        let task = self.cancel_task(request_id, owner);
        self.nm.wake_waiters();
        self.abort_cancelled_connect(request_id, task.as_ref());
        self.cancel_subscription(request_id, owner, task.is_some())
    }

    fn cancel_task(&self, request_id: &str, owner: Option<&str>) -> Option<CancelledTask> {
        recover_lock(&self.tasks, "daemon task map")
            .get(request_id)
            .filter(|task| task.owner.as_deref() == owner && !task.terminal)
            .filter(|task| {
                recover_lock(&self.terminal_results, "terminal request results")
                    .get_owned(request_id, task.owner.as_deref())
                    .is_none()
            })
            .map(TaskHandle::request_cancel)
    }

    fn abort_cancelled_connect(&self, request_id: &str, task: Option<&CancelledTask>) {
        let Some(task) = task.filter(|task| task.kind == TaskKind::Connect) else {
            return;
        };
        let Some(target_ssid) = task.target_ssid.as_ref().map(Arc::clone) else {
            return;
        };
        if let Err(error) =
            self.submit_activation_abort(request_id.to_string(), target_ssid, Arc::clone(&task.nm))
        {
            tracing::warn!(error = %crate::error::err_chain(&error), "could not queue activation abort");
        }
    }

    fn submit_activation_abort(
        &self,
        request_id: String,
        target_ssid: Arc<[u8]>,
        nm: Arc<Nm>,
    ) -> Result<()> {
        self.fast_work.try_submit(
            ErrorOperation::Disconnect,
            Box::new(move || {
                log_activation_abort(
                    &request_id,
                    nm.ensure_current_owner().and_then(|()| {
                        Application::new(&nm).disconnect_wifi_for_ssid(&target_ssid)
                    }),
                )
            }),
        )
    }

    fn cancel_subscription(
        &self,
        request_id: &str,
        owner: Option<&str>,
        task_found: bool,
    ) -> CancelOutcome {
        let (reply_tx, reply_rx) = oneshot::channel();
        if self
            .control
            .try_send(Control::CancelSubscription {
                id: request_id.to_string(),
                owner: owner.map(ToString::to_string),
                task_found,
                reply: reply_tx,
            })
            .is_err()
        {
            return CancelOutcome {
                task: task_found,
                subscription: false,
            };
        }
        reply_rx.blocking_recv().unwrap_or(CancelOutcome {
            task: task_found,
            subscription: false,
        })
    }

    fn cancel_tasks_for_owner(&self, owner: &str) -> Vec<(String, CancelledTask)> {
        recover_lock(&self.tasks, "daemon task map")
            .iter()
            .filter(|(request_id, task)| {
                task.owner.as_deref() == Some(owner)
                    && !task.terminal
                    && recover_lock(&self.terminal_results, "terminal request results")
                        .get_owned(request_id, Some(owner))
                        .is_none()
            })
            .map(|(request_id, task)| (request_id.clone(), task.request_cancel()))
            .collect()
    }

    /// Socket owners are retired by their connection, never by a D-Bus watcher.
    pub(crate) async fn dbus_owner_names(&self) -> Vec<String> {
        let (reply, received) = oneshot::channel();
        let mut owners = HashSet::new();
        if self.control.send(Control::Owners(reply)).await.is_ok() {
            owners.extend(received.await.unwrap_or_default());
        }
        owners.extend(
            recover_lock(&self.tasks, "daemon task map")
                .values()
                .filter_map(|task| task.owner.clone()),
        );
        owners
            .into_iter()
            .filter(|owner| owner.starts_with(':'))
            .collect()
    }

    pub(crate) async fn drop_owner(&self, owner: String) {
        let cancelled = self.cancel_tasks_for_owner(&owner);
        if !cancelled.is_empty() {
            self.nm.wake_waiters();
            for (request_id, task) in cancelled {
                self.abort_cancelled_connect(&request_id, Some(&task));
            }
        }
        if let Err(error) = self.control.send(Control::DropOwner(owner)).await {
            tracing::warn!(error = ?error, "could not queue disconnected transport owner cleanup");
        }
    }

    pub(crate) fn subscriber_owners(&self, stream: Stream) -> Vec<String> {
        let (reply_tx, reply_rx) = oneshot::channel();
        if self
            .control
            .try_send(Control::SubscriberOwners {
                stream,
                reply: reply_tx,
            })
            .is_err()
        {
            return Vec::new();
        }
        reply_rx.blocking_recv().unwrap_or_default()
    }

    pub(crate) fn emit_external(
        &self,
        stream: Stream,
        request_id: String,
        event: &'static str,
        data: Value,
    ) {
        if let Err(error) = self.control.try_send(Control::ExternalEvent {
            stream,
            request_id,
            event,
            data,
        }) {
            tracing::warn!(?error, "could not queue external daemon event");
        }
    }

    fn schedule_cache_refresh(self: &Arc<Self>, timeout: Duration) {
        if self
            .cache_refresh_pending
            .compare_exchange(false, true, Ordering::AcqRel, Ordering::Relaxed)
            .is_err()
        {
            tracing::debug!(
                trigger = "cache-refresh",
                disposition = "coalesced",
                "coalesced duplicate daemon cache refresh"
            );
            return;
        }
        tracing::info!(
            trigger = "cache-refresh",
            disposition = "started",
            timeout_ms = timeout.as_millis(),
            "scheduled background Wi-Fi cache refresh"
        );
        let runtime = Arc::downgrade(self);
        let submit = self.submit(
            ErrorOperation::Scan,
            Box::new(move |nm| {
                let result = Application::new(nm).scan(
                    ScanRequest {
                        timeout,
                        strict: false,
                        cache: true,
                        ifname: None,
                        ssids: Vec::new(),
                    },
                    None,
                    |_| Ok(()),
                );
                if let Err(error) = result {
                    tracing::warn!(error = %crate::error::err_chain(&error), "daemon cache refresh failed");
                }
                if let Some(runtime) = runtime.upgrade() {
                    runtime
                        .cache_refresh_pending
                        .store(false, Ordering::Release);
                }
            }),
        );
        if let Err(error) = submit {
            self.cache_refresh_pending.store(false, Ordering::Release);
            tracing::warn!(error = %crate::error::err_chain(&error), "could not queue daemon cache refresh");
        }
    }

    fn submit(&self, operation: ErrorOperation, job: Job) -> Result<()> {
        self.submit_on_lane(&self.work, operation, job)
    }

    fn submit_fast(&self, operation: ErrorOperation, job: Job) -> Result<()> {
        self.submit_on_lane(&self.fast_work, operation, job)
    }

    fn submit_on_lane(
        &self,
        lane: &BlockingLane,
        operation: ErrorOperation,
        job: Job,
    ) -> Result<()> {
        // This path is also called by the async subscription loop. Never make
        // blocking D-Bus calls there; the lifecycle worker primes this scope.
        let nm = self.nm.cached_scope().ok_or_else(|| {
            crate::error::DomainError::new(
                crate::error::ErrorCode::NetworkmanagerUnavailable,
                operation,
                crate::error::ErrorSource::NetworkManager,
                "NetworkManager is unavailable",
            )
        })?;
        lane.try_submit(operation, Box::new(move || job(&nm)))
    }
}

impl BackgroundScanScheduler for Arc<DaemonRuntime> {
    fn schedule_scan(&self, timeout: Duration) {
        self.schedule_cache_refresh(timeout);
    }
}

/// A connect success that lost the race with cancellation is published as
/// cancelled, without the result that could authorize a portal launch.
fn demote_to_cancelled(event: &mut Value, timed_out: bool) {
    event["event"] = serde_json::json!("cancelled");
    event["data"]["phase"] = serde_json::json!("cancelled");
    event["data"]["message"] = serde_json::json!(if timed_out {
        "Connection attempt timed out and was cancelled"
    } else {
        "Connection cancelled"
    });
    if let Some(object) = event["data"].as_object_mut() {
        object.remove("result");
    }
}

fn pending_task_ids(tasks: &HashMap<String, TaskHandle>, request_ids: &[String]) -> Vec<String> {
    let mut pending = request_ids
        .iter()
        .filter(|id| tasks.contains_key(*id))
        .cloned()
        .collect::<Vec<_>>();
    pending.sort();
    pending
}

fn log_activation_abort(request_id: &str, result: Result<crate::model::DisconnectResult>) {
    match result {
        Ok(result) if result.status == "disconnected" => {
            tracing::info!(%request_id, message = %result.message, "aborted NetworkManager activation after cancellation")
        }
        Ok(result) => {
            tracing::info!(%request_id, message = %result.message, "skipped activation abort after cancelled target stopped matching")
        }
        Err(error) => {
            tracing::warn!(%request_id, error = %crate::error::err_chain(&error), "failed to abort NetworkManager activation after cancellation")
        }
    }
}

fn tokio_queue_error<T>(
    operation: ErrorOperation,
    queue: &'static str,
    error: tokio_mpsc::error::TrySendError<T>,
) -> anyhow::Error {
    let message = match error {
        tokio_mpsc::error::TrySendError::Full(_) => "daemon work queue is full",
        tokio_mpsc::error::TrySendError::Closed(_) => "daemon runtime has stopped",
    };
    DomainError::internal(operation, message)
        .with_detail("queue", queue)
        .into()
}

fn runtime_stopped(operation: ErrorOperation) -> anyhow::Error {
    DomainError::internal(operation, "daemon runtime stopped before replying").into()
}

#[cfg(test)]
mod tests {
    use crate::protocol::Stream;
    use serde_json::json;

    #[test]
    fn only_changes_the_status_can_show_invalidate_it() -> anyhow::Result<()> {
        crate::test_support::workflows::isolated(
            concat!(
                module_path!(),
                "::only_changes_the_status_can_show_invalidate_it"
            ),
            || {
                use super::SharedPayloadDemand;
                use crate::nm::NetworkChange;
                use crate::test_support::workflows::{FakeNm, Outcome};
                const SHOWN: &str = "/org/freedesktop/NetworkManager/AccessPoint/1";
                const OTHER: &str = "/org/freedesktop/NetworkManager/AccessPoint/2";
                let fake = FakeNm::new([], false)?;
                fake.state.lock().unwrap().current = Some(Outcome::Connected);
                let runtime =
                    super::DaemonRuntime::start(fake.nm, tokio::runtime::Handle::current())?;
                let status = runtime.call_status()?["data"]["status"].clone();
                assert_eq!(status["access_point"]["path"], SHOWN);
                let generation = || runtime.status_observations.generation();
                let before = generation();
                for (change, scope) in [
                    (NetworkChange::Networks, SharedPayloadDemand::NETWORKS),
                    (
                        NetworkChange::AccessPoint(OTHER.into()),
                        SharedPayloadDemand::NETWORKS,
                    ),
                ] {
                    assert_eq!(runtime.network_change_scope(&change), scope);
                }
                assert_eq!(generation(), before);
                assert_eq!(
                    runtime.network_change_scope(&NetworkChange::AccessPoint(SHOWN.into())),
                    SharedPayloadDemand {
                        status: true,
                        ..SharedPayloadDemand::NETWORKS
                    }
                );
                assert_eq!(generation(), before + 1);
                assert_eq!(
                    runtime.network_change_scope(&NetworkChange::Any),
                    SharedPayloadDemand::ALL
                );
                assert_eq!(generation(), before + 2);
                tokio::runtime::Handle::current().block_on(runtime.shutdown());
                Ok(())
            },
        )
    }

    #[test]
    fn long_work_does_not_block_fast_mutations() -> anyhow::Result<()> {
        crate::test_support::workflows::isolated(
            concat!(module_path!(), "::long_work_does_not_block_fast_mutations"),
            || {
                use crate::error::ErrorOperation;
                use std::sync::{Arc, mpsc};
                use std::time::Duration;
                let fake = crate::test_support::workflows::FakeNm::new([], false)?;
                let runtime =
                    super::DaemonRuntime::start(fake.nm, tokio::runtime::Handle::current())?;
                let (entered, started) = mpsc::channel();
                let (release, wait) = mpsc::channel();
                let slow_runtime = Arc::clone(&runtime);
                let slow = std::thread::spawn(move || {
                    slow_runtime.call_work(ErrorOperation::ProfileOperation, move |_| {
                        entered.send(())?;
                        wait.recv_timeout(Duration::from_secs(5))?;
                        Ok(())
                    })
                });
                started.recv_timeout(Duration::from_secs(2))?;
                let (done, finished) = mpsc::channel();
                let fast_runtime = Arc::clone(&runtime);
                let fast = std::thread::spawn(move || {
                    done.send(fast_runtime.call(ErrorOperation::ProfileOperation, |_| Ok(())))
                        .unwrap();
                });
                let result = finished.recv_timeout(Duration::from_secs(2));
                release.send(())?;
                slow.join().unwrap()?;
                fast.join().unwrap();
                result??;
                tokio::runtime::Handle::current().block_on(runtime.shutdown());
                Ok(())
            },
        )
    }

    #[test]
    fn deadline_requests_cancellation_without_forging_completion() -> anyhow::Result<()> {
        crate::test_support::workflows::isolated(
            concat!(
                module_path!(),
                "::deadline_requests_cancellation_without_forging_completion"
            ),
            || {
                use super::{DaemonRuntime, TaskKind};
                use crate::test_support::workflows::FakeNm;
                let fake = FakeNm::new([], false)?;
                let runtime = DaemonRuntime::start(fake.nm, tokio::runtime::Handle::current())?;
                registration_lifetimes(&runtime);
                let (release, wait) = std::sync::mpsc::channel();
                let id = runtime.start_cancellable(
                    "connect",
                    TaskKind::Connect,
                    Some("owner".into()),
                    None,
                    move |_, _, _| {
                        let _ = wait.recv_timeout(std::time::Duration::from_secs(5));
                    },
                )?;
                let progress = json!({"request_id":id, "event":"progress", "data":{"phase":"verifying", "message":"Verifying Wi-Fi activation"}});
                assert!(
                    runtime
                        .store_connect_progress(&id, Some("other"), progress.clone())
                        .is_none()
                );
                assert!(runtime.request_status(&id, Some("owner"))["event"].is_null());
                let progress = runtime
                    .store_connect_progress(&id, Some("owner"), progress)
                    .unwrap();
                assert_eq!(progress["operation_revision"], 2);
                assert_eq!(
                    runtime.request_status(&id, Some("owner"))["event"],
                    progress
                );
                assert_eq!(
                    runtime.request_status(&id, Some("other"))["status"],
                    "unknown"
                );
                runtime.expire_connect(&id);
                let status = runtime.request_status(&id, Some("owner"));
                assert_eq!(status["status"], "running");
                assert_eq!(status["timed_out"], true);
                assert_eq!(status["cancellation_requested"], true);
                let terminal = runtime.store_terminal_result(
                    &id,
                    Some("owner".into()),
                    Stream::WifiConnect,
                    json!({"request_id":id, "event":"succeeded", "data":{"result":{"suggest_open_portal":true}}}),
                ).unwrap();
                assert_eq!(
                    terminal["event"], "cancelled",
                    "deadline won the completion race"
                );
                assert!(
                    terminal["data"].get("result").is_none(),
                    "cancelled operation cannot authorize a portal"
                );
                runtime.expire_connect(&id);
                assert_eq!(
                    runtime.request_status(&id, Some("owner"))["status"],
                    "finished"
                );
                release.send(())?;

                // A terminal signal can precede worker teardown. Its later
                // deadline must not disconnect the successfully established link.
                let (release, wait) = std::sync::mpsc::channel();
                let completed = runtime.start_cancellable(
                    "connect",
                    TaskKind::Connect,
                    Some("owner".into()),
                    None,
                    move |_, _, _| {
                        let _ = wait.recv_timeout(std::time::Duration::from_secs(5));
                    },
                )?;
                let _ = runtime.store_terminal_result(
                    &completed,
                    Some("owner".into()),
                    Stream::WifiConnect,
                    json!({"request_id":completed, "event":"succeeded", "data":{}}),
                );
                runtime.expire_connect(&completed);
                assert!(runtime.cancel_task(&completed, Some("owner")).is_none());
                assert!(
                    runtime
                        .cancel_tasks_for_owner("owner")
                        .iter()
                        .all(|(id, _)| id != &completed)
                );
                assert!(
                    !super::recover_lock(&runtime.tasks, "test tasks")[&completed]
                        .cancellation
                        .load(std::sync::atomic::Ordering::Acquire)
                );
                release.send(())?;
                tokio::runtime::Handle::current().block_on(runtime.shutdown());
                assert!(
                    runtime
                        .start_cancellable("closed", TaskKind::Scan, None, None, |_, _, _| panic!(
                            "closed lane ran a task"
                        ))
                        .is_err()
                );
                assert!(super::recover_lock(&runtime.tasks, "test tasks").is_empty());
                drop(runtime);
                Ok(())
            },
        )
    }

    #[test]
    fn owned_connect_observations_are_atomic_and_terminal_loss_is_not_running() -> anyhow::Result<()>
    {
        crate::test_support::workflows::isolated(
            concat!(
                module_path!(),
                "::owned_connect_observations_are_atomic_and_terminal_loss_is_not_running"
            ),
            || {
                use super::{DaemonRuntime, TaskKind, TaskRegistration};
                let fake = crate::test_support::workflows::FakeNm::new([], false)?;
                let runtime = DaemonRuntime::start(fake.nm, tokio::runtime::Handle::current())?;
                let attempt_key = || super::ConnectAttemptKey::new("fixture".into(), b"", false);
                let admission = runtime.begin_connect_attempt(attempt_key())?;
                let registration = TaskRegistration::new(
                    &runtime,
                    "owned".into(),
                    TaskKind::Connect,
                    Some("owner".into()),
                    None,
                    runtime.nm.scoped()?,
                );
                let initial = runtime.request_status("owned", Some("owner"));
                assert_eq!(initial["operation_revision"], 1);
                assert!(initial["event"].is_null());
                let readers = (0..4)
                    .map(|_| {
                        let runtime = std::sync::Arc::clone(&runtime);
                        std::thread::spawn(move || {
                            let mut revision = 0;
                            let mut finished = false;
                            for _ in 0..300 {
                                let status = runtime.request_status("owned", Some("owner"));
                                let next = status["operation_revision"].as_u64().unwrap();
                                assert!(next >= revision, "owned observations cannot go backwards");
                                if !status["event"].is_null() {
                                    assert_eq!(status["event"]["operation_revision"], next);
                                }
                                assert!(!finished || status["status"] == "finished");
                                revision = next;
                                finished = status["status"] == "finished";
                                std::thread::yield_now();
                            }
                        })
                    })
                    .collect::<Vec<_>>();
                for _ in 0..100 {
                    assert!(runtime.store_connect_progress("owned", Some("owner"), json!({
                        "stream":"wifi.connect", "request_id":"owned", "event":"progress", "data":{}
                    })).is_some());
                }
                let terminal = runtime.store_terminal_result("owned", Some("owner".into()), Stream::WifiConnect,
                    json!({"stream":"wifi.connect", "request_id":"owned", "event":"failed", "data":{}})).unwrap();
                assert_eq!(terminal["operation_revision"], 102);
                for reader in readers {
                    reader.join().unwrap();
                }
                assert_eq!(
                    runtime.request_status("owned", Some("owner"))["event"],
                    terminal
                );
                assert_eq!(
                    runtime.request_status("owned", Some("foreign")),
                    json!({"request_id":"owned", "status":"unknown"})
                );
                assert_eq!(
                    runtime.store_terminal_result(
                        "owned",
                        Some("owner".into()),
                        Stream::WifiConnect,
                        json!({"event":"succeeded", "data":{}})
                    ),
                    Some(terminal.clone()),
                    "terminal evidence is immutable"
                );
                assert_eq!(
                    runtime.store_connect_progress(
                        "owned",
                        Some("owner"),
                        json!({"event":"progress"})
                    ),
                    Some(terminal)
                );
                // Simulate retention eviction while worker teardown still holds
                // admission. Missing evidence cannot resurrect running or cancel
                // an already completed link.
                *super::recover_lock(&runtime.terminal_results, "test terminal results") =
                    shelllist_daemon_core::RecentResults::new(1, None);
                assert_eq!(
                    runtime.request_status("owned", Some("owner"))["status"],
                    "unknown"
                );
                assert!(
                    runtime
                        .store_terminal_result(
                            "owned",
                            Some("owner".into()),
                            Stream::WifiConnect,
                            json!({"event":"succeeded", "data":{}})
                        )
                        .is_none()
                );
                assert!(
                    runtime
                        .store_connect_progress("owned", Some("owner"), json!({"event":"progress"}))
                        .is_none()
                );
                assert!(runtime.cancel_task("owned", Some("owner")).is_none());
                assert!(runtime.cancel_tasks_for_owner("owner").is_empty());
                runtime.expire_connect("owned");
                assert!(
                    !registration
                        .cancellation
                        .load(std::sync::atomic::Ordering::Acquire)
                );
                assert!(fake.state.lock().unwrap().activations.is_empty());
                assert!(
                    runtime.begin_connect_attempt(attempt_key()).is_err(),
                    "terminal retention/owner cleanup cannot release admission"
                );
                drop(registration);
                drop(admission);
                assert!(runtime.begin_connect_attempt(attempt_key()).is_ok());
                tokio::runtime::Handle::current().block_on(runtime.shutdown());
                Ok(())
            },
        )
    }

    fn registration_lifetimes(runtime: &std::sync::Arc<super::DaemonRuntime>) {
        let register = || {
            super::TaskRegistration::new(
                runtime,
                "reused".into(),
                super::TaskKind::Scan,
                None,
                None,
                runtime.nm.scoped().unwrap(),
            )
        };
        let stale = register();
        let current = register();
        drop(stale);
        assert_eq!(runtime.request_status("reused", None)["status"], "running");
        assert!(runtime.cancel_task("reused", Some("other")).is_none());
        assert!(
            !current
                .cancellation
                .load(std::sync::atomic::Ordering::Acquire)
        );
        let cancelled = runtime.cancel_task("reused", None).unwrap();
        assert_eq!(cancelled.kind, super::TaskKind::Scan);
        assert!(cancelled.target_ssid.is_none());
        assert!(
            current
                .cancellation
                .load(std::sync::atomic::Ordering::Acquire)
        );
        assert!(
            std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                let _current = current;
                panic!("worker unwound");
            }))
            .is_err()
        );
        assert_eq!(runtime.request_status("reused", None)["status"], "unknown");
    }
}
