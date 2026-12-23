# Wi-Fi operation lifecycle

Wi-Fi activation and internet reachability are separate outcomes. Ordinary
`wifi.status`, shared status/connectivity subscriptions, and connection completion
read NetworkManager's `Connectivity` property. They never invoke
`CheckConnectivity`. NetworkManager's periodic checks and property-change events
update reachability independently. Only the explicit `network.connectivity`
diagnostic call and a DNS replacement (below) request a fresh probe.

## Networks whose DNS servers never reply

Some hotspots hand out dead DNS servers. NetworkManager then reports `limited`,
never `portal`, and no browser can open the sign-in page. When a Wi-Fi device
activates, the daemon sends each of the network's servers one query on that
interface. If none replies within three seconds and one of systemd-resolved's
`FallbackDNS` servers does, it puts that server first on the **live** connection
with `Reapply` and asks NetworkManager to check again.

- Any reply, even an error, keeps the network's own servers.
- The saved profile is never written, and the next activation starts afresh.
- DNS servers or `ignore-auto-dns` chosen by the user are never overridden.
- An empty `FallbackDNS=` in resolved.conf turns this off.

## Link and reachability

A connected result may therefore have unknown reachability. It must not be
reported as a failed link or as proof of internet access. Portal launch ownership,
current-connection fencing, claim and acknowledgement remain mandatory.

NetworkManager starts its probe once the link is up, so the completion snapshot
normally reads `none`, not `portal`. The result therefore names the activation it
proved in `active_connection`. A frontend may request an automatic launch for that
connect when a later `network.connectivity` event reports `portal`; the daemon
accepts it only while that same activation is primary and still captive.
`suggest_open_portal` remains the shortcut for a verdict known at completion.

The real D-Bus workflow regression
`link_completion_and_status_never_wait_for_internet_probe` completes activation
with unknown reachability, asserts that passive reads issue zero probes, and
verifies that the explicit diagnostic still invokes one.

## Progress, deadlines and lost events

`operation.status` is owner-scoped and read-only. While a connection runs it
returns the latest non-secret progress event, elapsed milliseconds,
`cancellation_requested` and `timed_out`. Completion returns the retained terminal
event (five-minute TTL). Both progress and terminal proof are recorded before
signal emission; a dropped signal does not require replaying the mutation.

The existing per-activation 90-second deadline and bounded alternate-AP policy
remain. `connect_operation_timeout_ms` additionally bounds the overall attempt
(including queueing) at 240 seconds. Expiry requests cooperative cancellation and
queues the existing target-scoped activation abort. It does **not** discard the
task or admit another attempt before the worker unwinds. A stuck underlying D-Bus
call may still delay acknowledgement; clients must report that honestly rather
than infer completion from the deadline. Completed requests are never cancelled
by the later deadline timer. Completion and cancellation share a task-map
linearization point: if cancellation wins, a concurrently computed success is
published/stored as cancelled without portal proof; if completion wins, late
cancellation cannot queue an activation abort. Terminal signal delivery failure
does not replace the retained outcome with a transport error.

Clients can recover after event gaps or a quiet interval using `operation.status`.
Only an owned terminal result releases their pending connection state. Unknown,
malformed or failed status reads are not success. Existing transport failure
handling remains distinct from operation timeout; mutations must never be
replayed automatically. Disconnect remains a request/reply method with the shared
transport timeout, not an invented frontend completion timer.

`deadline_requests_cancellation_without_forging_completion` covers owner fencing,
progress recovery, retained running state at expiry and terminal precedence.
