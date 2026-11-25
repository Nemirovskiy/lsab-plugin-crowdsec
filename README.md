# CrowdSec for Linux Server Admin Bot

Open **CrowdSec** from the menu or run `/crowdsec` to see the active ban count
and the 10 latest detections from the past 24 hours. The Summary screen indicates
when more detections are available. System Status shows the ban count. The plugin
performs read-only queries on demand and sends no notifications.

## Native installation

Use an LSAB release with external broker operation approval and install CrowdSec
with `cscli` at `/usr/bin/cscli`. Build a wheel, install it through LSAB, and have
the system administrator approve the operations for that wheel.

```sh
python3 -m pip wheel --no-deps --wheel-dir dist .
lsab plugins install dist/lsab_plugin_crowdsec-0.1.1-py3-none-any.whl
lsab permissions missing crowdsec
lsab plugins doctor crowdsec
lsab plugins enable crowdsec
lsab plugins check
lsab plugins apply
```

The ban count requires `crowdsec.decisions.list`. Approve `crowdsec.alerts.list`
to display the full recent detection history. If that query is unavailable,
Summary shows up to 10 active bans with their reasons and any available times.
The count covers the non-simulated bans returned
by `cscli decisions list` without `--all`. The decision query is capped at 100
alert rows. At the cap, the screen labels the count as a lower bound. A manual
bot process must be restarted to pick up the enabled plugin.

For an existing installation, use `lsab plugins update crowdsec --source <wheel>`.
Approve the operations for the new wheel and enable the plugin again.

## Container deployment

The wheel can be included in a derived LSAB image. Reading CrowdSec on the host
requires an LSAB broker transport connecting the container to the host. The
current LSAB Compose deployment does not provide this transport.
