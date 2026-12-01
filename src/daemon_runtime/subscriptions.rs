//! Single-owner subscription state and coalesced refresh scheduling.
use std::collections::{HashMap, HashSet};
use std::sync::{Arc, Weak};
use std::time::Duration;

use serde_json::Value;
use shelllist_daemon_tokio::EventEmitter as SignalEmitter;
use tokio::sync::{mpsc, oneshot};

use super::{CancelOutcome, DaemonRuntime, next_request_id};
use crate::daemon_status::{SharedPayloads, SubscriptionState, refresh_payloads};
use crate::error::ErrorOperation;
use crate::protocol::Stream;

const NETWORK_CHANGE_DEBOUNCE: Duration = Duration::from_millis(75);

pub(super) enum Control {
    Subscribe {
        subscription: Box<SubscriptionState>,
        reply: oneshot::Sender<()>,
    },
    CancelSubscription {
        id: String,
        owner: Option<String>,
        task_found: bool,
        reply: oneshot::Sender<CancelOutcome>,
    },
    SubscriberOwners {
        stream: Stream,
        reply: oneshot::Sender<Vec<String>>,
    },
    Owners(oneshot::Sender<Vec<String>>),
    ExternalEvent {
        stream: Stream,
        request_id: String,
        event: &'static str,
        data: Value,
    },
    DropOwner(String),
    HealthSignal(crate::nm::HealthSignal),
    /// Which shared payloads a NetworkManager change may have altered.
    NetworkChanged(SharedPayloadDemand),
    Refreshed(SharedPayloads),
    Shutdown(oneshot::Sender<()>),
}

impl Control {
    pub(super) fn subscribe(
        id: String,
        owner: Option<String>,
        streams: Vec<Stream>,
        emitter: SignalEmitter<'static>,
        reply: oneshot::Sender<()>,
    ) -> Self {
        Self::Subscribe {
            subscription: Box::new(SubscriptionState::new(id, owner, streams, emitter)),
            reply,
        }
    }
}

pub(super) fn start(
    tokio: &tokio::runtime::Handle,
    runtime: Weak<DaemonRuntime>,
    receiver: mpsc::Receiver<Control>,
) {
    tokio.spawn(run_event_loop(runtime, receiver));
}

async fn run_event_loop(runtime: Weak<DaemonRuntime>, mut receiver: mpsc::Receiver<Control>) {
    let mut subscriptions = HashMap::<String, SubscriptionState>::new();
    let mut refresh = RefreshGate::default();
    let mut health_feedback = super::health_feedback::HealthFeedback::default();
    let mut network_change: Option<(tokio::time::Instant, SharedPayloadDemand)> = None;
    loop {
        tokio::select! {
            control = receiver.recv() => {
                let Some(control) = control else { return };
                if let Control::Shutdown(reply) = control {
                    subscriptions.clear();
                    let _ = reply.send(());
                    return;
                }
                if let Control::NetworkChanged(scope) = control {
                    // One deadline for a burst, not one snapshot per property signal.
                    match &mut network_change {
                        Some((_, pending)) => *pending = pending.union(scope),
                        None => {
                            network_change = Some((
                                tokio::time::Instant::now() + NETWORK_CHANGE_DEBOUNCE,
                                scope,
                            ));
                        }
                    }
                    continue;
                }
                let Some(runtime) = runtime.upgrade() else { return };
                handle_control(control, &runtime, &mut subscriptions, &mut refresh, &mut health_feedback);
            }
            () = wait_for_deadline(network_change.map(|(deadline, _)| deadline)), if network_change.is_some() => {
                let Some((_, scope)) = network_change.take() else { continue };
                let Some(runtime) = runtime.upgrade() else { return };
                request_shared_refresh(&runtime, &subscriptions, &mut refresh, scope);
            }
        }
    }
}

async fn wait_for_deadline(deadline: Option<tokio::time::Instant>) {
    if let Some(deadline) = deadline {
        tokio::time::sleep_until(deadline).await;
    } else {
        std::future::pending().await
    }
}

fn handle_control(
    control: Control,
    runtime: &Arc<DaemonRuntime>,
    subscriptions: &mut HashMap<String, SubscriptionState>,
    refresh: &mut RefreshGate,
    health_feedback: &mut super::health_feedback::HealthFeedback,
) {
    match control {
        Control::Subscribe {
            subscription,
            reply,
        } => add_subscription(*subscription, reply, runtime, subscriptions, refresh),
        Control::CancelSubscription {
            id,
            owner,
            task_found,
            reply,
        } => remove_subscription(id, owner.as_deref(), task_found, reply, subscriptions),
        Control::SubscriberOwners { stream, reply } => {
            let owners = subscriptions
                .values()
                .filter(|subscription| subscription.watches(stream))
                .filter_map(|subscription| subscription.owner().map(ToString::to_string))
                .collect::<HashSet<_>>()
                .into_iter()
                .collect();
            let _ = reply.send(owners);
        }
        Control::Owners(reply) => {
            let _ = reply.send(
                subscriptions
                    .values()
                    .filter_map(|subscription| subscription.owner().map(str::to_owned))
                    .collect(),
            );
        }
        Control::ExternalEvent {
            stream,
            request_id,
            event,
            data,
        } => emit_external_to_subscribers(
            subscriptions,
            stream,
            &request_id,
            event,
            &data,
            runtime,
            health_feedback,
        ),
        Control::DropOwner(owner) => {
            health_feedback.drop_owner(&owner);
            drop_subscriptions_for_owner(&owner, subscriptions);
        }
        Control::HealthSignal(signal) => publish_health_signal(signal, runtime, subscriptions),
        Control::NetworkChanged(_) => {
            unreachable!("network changes are debounced by the control actor")
        }
        Control::Refreshed(payloads) => {
            complete_shared_refresh(payloads, runtime, subscriptions, refresh)
        }
        Control::Shutdown(_) => unreachable!("shutdown is handled by the control actor"),
    }
}

fn add_subscription(
    subscription: SubscriptionState,
    reply: oneshot::Sender<()>,
    runtime: &Arc<DaemonRuntime>,
    subscriptions: &mut HashMap<String, SubscriptionState>,
    refresh: &mut RefreshGate,
) {
    subscriptions.insert(subscription.id().to_string(), subscription);
    let _ = reply.send(());
    request_shared_refresh(runtime, subscriptions, refresh, SharedPayloadDemand::ALL);
}

fn remove_subscription(
    id: String,
    owner: Option<&str>,
    task_found: bool,
    reply: oneshot::Sender<CancelOutcome>,
    subscriptions: &mut HashMap<String, SubscriptionState>,
) {
    let subscription = subscriptions
        .get(&id)
        .filter(|subscription| subscription.owner() == owner)
        .is_some();
    if subscription {
        subscriptions.remove(&id);
    }
    let _ = reply.send(CancelOutcome {
        task: task_found,
        subscription,
    });
}

fn drop_subscriptions_for_owner(
    owner: &str,
    subscriptions: &mut HashMap<String, SubscriptionState>,
) {
    subscriptions.retain(|_, subscription| subscription.owner() != Some(owner));
}

/// Resolve and fan out health only while somebody is watching.
fn publish_health_signal(
    signal: crate::nm::HealthSignal,
    runtime: &Arc<DaemonRuntime>,
    subscriptions: &HashMap<String, SubscriptionState>,
) {
    if !subscriptions
        .values()
        .any(|subscription| subscription.watches(Stream::NetworkHealth))
    {
        return;
    }
    let event = signal.subject.as_str();
    let control = runtime.control.clone();
    let queued = runtime.submit_fast(ErrorOperation::Status, Box::new(move |nm| {
        let request_id = next_request_id("health");
        match nm.network_health_event(&signal) {
            Ok(health) => {
                let _ = control.blocking_send(Control::ExternalEvent {
                    stream: Stream::NetworkHealth, request_id: request_id.clone(), event,
                    data: serde_json::json!({ "request_id": request_id, "health": health }),
                });
            }
            Err(error) => tracing::warn!(error = %crate::error::err_chain(&error), "could not describe a NetworkManager health transition"),
        }
    }));
    if let Err(error) = queued {
        tracing::warn!(error = %crate::error::err_chain(&error), "could not queue a NetworkManager health transition");
    }
}

fn emit_external_to_subscribers(
    subscriptions: &HashMap<String, SubscriptionState>,
    stream: Stream,
    request_id: &str,
    event: &str,
    data: &Value,
    runtime: &DaemonRuntime,
    health_feedback: &mut super::health_feedback::HealthFeedback,
) {
    let mut emitted_owners = HashSet::new();
    subscriptions
        .values()
        .filter(|subscription| subscription.watches(stream))
        .filter(|subscription| {
            subscription
                .owner()
                .is_some_and(|owner| emitted_owners.insert(owner))
        })
        .for_each(|subscription| {
            let projected = if stream == Stream::NetworkHealth {
                let owner = subscription.owner().expect("filtered owned subscription");
                health_feedback.project(
                    owner,
                    data,
                    runtime.owner_is_connecting(owner),
                    std::time::Instant::now(),
                )
            } else {
                data.clone()
            };
            subscription.emit_external(stream, request_id, event, projected)
        });
}

fn complete_shared_refresh(
    payloads: SharedPayloads,
    runtime: &Arc<DaemonRuntime>,
    subscriptions: &mut HashMap<String, SubscriptionState>,
    refresh: &mut RefreshGate,
) {
    let refresh_again = refresh.complete();
    subscriptions
        .values_mut()
        .for_each(|subscription| subscription.emit_changes(&payloads));
    if let Some(scope) = refresh_again {
        request_shared_refresh(runtime, subscriptions, refresh, scope);
    }
}

fn request_shared_refresh(
    runtime: &Arc<DaemonRuntime>,
    subscriptions: &HashMap<String, SubscriptionState>,
    refresh: &mut RefreshGate,
    scope: SharedPayloadDemand,
) {
    if !refresh.invalidate(scope) || subscriptions.is_empty() {
        return;
    }
    let needs = required_shared_payloads(subscriptions).intersect(scope);
    if !needs.any() {
        return;
    }
    submit_shared_refresh(runtime, refresh, needs);
}

/// The shared payloads a refresh reads, or a change may have altered.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) struct SharedPayloadDemand {
    pub(super) status: bool,
    pub(super) connectivity: bool,
    pub(super) inventory: bool,
    pub(super) networks: bool,
}

impl SharedPayloadDemand {
    pub(super) const ALL: Self = Self {
        status: true,
        connectivity: true,
        inventory: true,
        networks: true,
    };

    pub(super) const NETWORKS: Self = Self {
        status: false,
        connectivity: false,
        inventory: false,
        networks: true,
    };

    fn any(self) -> bool {
        self.status || self.connectivity || self.inventory || self.networks
    }

    fn union(self, other: Self) -> Self {
        Self {
            status: self.status || other.status,
            connectivity: self.connectivity || other.connectivity,
            inventory: self.inventory || other.inventory,
            networks: self.networks || other.networks,
        }
    }

    fn intersect(self, other: Self) -> Self {
        Self {
            status: self.status && other.status,
            connectivity: self.connectivity && other.connectivity,
            inventory: self.inventory && other.inventory,
            networks: self.networks && other.networks,
        }
    }
}

fn required_shared_payloads(
    subscriptions: &HashMap<String, SubscriptionState>,
) -> SharedPayloadDemand {
    let watches = |stream| {
        subscriptions
            .values()
            .any(|subscription| subscription.watches(stream))
    };
    SharedPayloadDemand {
        status: watches(Stream::WifiStatus),
        connectivity: watches(Stream::NetworkConnectivity),
        inventory: watches(Stream::NetworkInventory),
        networks: watches(Stream::WifiNetworks),
    }
}

fn submit_shared_refresh(
    runtime: &Arc<DaemonRuntime>,
    refresh: &mut RefreshGate,
    needs: SharedPayloadDemand,
) {
    let control = runtime.control.clone();
    let observation_runtime = Arc::clone(runtime);
    // Queue even when NM is absent: status must publish an ordered unavailable
    // observation rather than leave the last healthy value indefinitely live.
    match runtime.fast_work.try_submit(
        ErrorOperation::Status,
        Box::new(move || {
            let mut payloads = observation_runtime
                .nm
                .scoped()
                .map(|nm| {
                    refresh_payloads(&nm, needs.connectivity, needs.inventory, needs.networks)
                })
                .unwrap_or_default();
            if needs.status {
                payloads.status = observation_runtime.observe_status().ok();
            }
            let _ = control.blocking_send(Control::Refreshed(payloads));
        }),
    ) {
        Ok(()) => refresh.started(),
        Err(error) => {
            tracing::warn!(error = %crate::error::err_chain(&error), "could not queue shared status refresh")
        }
    }
}

#[derive(Default)]
struct RefreshGate {
    in_flight: bool,
    dirty: Option<SharedPayloadDemand>,
}

impl RefreshGate {
    fn invalidate(&mut self, scope: SharedPayloadDemand) -> bool {
        if self.in_flight {
            self.dirty = Some(self.dirty.map_or(scope, |dirty| dirty.union(scope)));
            false
        } else {
            true
        }
    }
    fn started(&mut self) {
        self.in_flight = true;
    }
    /// What changed while the refresh ran and still needs reading.
    fn complete(&mut self) -> Option<SharedPayloadDemand> {
        self.in_flight = false;
        self.dirty.take()
    }
}
