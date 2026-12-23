# Portal launch executor

`nm-portal-launch --url URL --expires-at-ms DEADLINE`

Called by the UI **only after** a successful `network.portalClaim`. This executable
ships in the `nm-daemon` package and runs in the caller's graphical environment.
It hands the URL to `xdg-open`, so the page opens in the user's **default
browser** with their own profile. There is no portal-specific browser, profile,
window class or window placement: the desktop's normal rules for that browser
apply. URL values are bounded and never become shell code.

When the caller is a systemd service the opener runs in its own user scope, so a
browser it starts survives a restart of that service.

One JSON result on stdout reports `outcome`:

- `opened`: the opener succeeded, or is still running the browser it started.
- `failed`: nothing opened (expired or invalid intent, no opener, or the opener
  reported an error).
- `uncertain`: the opener was killed before it could say.

Missing output, crashes and interruption must also be treated as uncertain.
`opened` does not mean network authentication succeeded. The UI forwards the
outcome to `network.portalComplete`; neither helper nor frontend retries it.

No network identity, automatic deduplication, fallback state or episode files
exist here. An expired intent cannot start a browser. A network change after the
daemon claim cannot be atomic with opening a page.

Run `cargo test --locked --bin nm-portal-launch`. The tests do not open a browser.
