# Daemon logs

The daemon stores its log events in an embedded Turso database,
`$XDG_STATE_HOME/nm-daemon/logs-turso-v1.db` (normally `~/.local/state/nm-daemon/`).
They survive reboots. There is no remote service.

```sh
nm-daemon debug logs --since 30              # the last 30 minutes
nm-daemon debug logs --level warn
nm-daemon debug logs --grep "portal launch"
nm-daemon debug logs --follow
nm-daemon debug logs --json                  # one object per line, for jq
```

Reading works while the daemon runs and after it has stopped. Times are UTC.

## Data

Table `logs`: `timestamp_ms`, `run_ms` (when that daemon started, which tells
restarts apart), `level` (1 error to 5 trace), `target`, `message`, and `fields`,
a JSON object of the event's values.

Records older than 14 days, and all but the newest 200,000, are deleted about
once an hour. The files are private to the user. Logs name networks, access
points and probe URLs, never secrets: redact them before sharing.

## Writing

One thread owns the database. It sleeps until something is logged and writes in
batches of up to a second, so an unclean exit can lose the last second. Logging
never blocks the daemon: if the queue fills, records are dropped and counted in
a warning.

If the database cannot be opened or written, the daemon warns in the journal and
logs to `$XDG_RUNTIME_DIR/nm-daemon/nm-daemon.log` until its next start. It never
repairs or deletes a file it does not recognise. To start afresh, stop the daemon
and move `logs-turso-v1.db` and the files beside it away.

`NM_DAEMON_LOG` sets what is recorded (default `nm_daemon=debug,warn`). Routine
polling is at `trace`. `--log-file` or `NM_DAEMON_LOG_FILE` writes a text file
instead of the database. Commands other than `daemon` always use a text file.
