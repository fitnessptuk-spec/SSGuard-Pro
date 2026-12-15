# SSGuard Pro for Omarchy

A shield on the bar that shows your machine's network threat status, a HUD card with
live stats, and a full-screen network console. All of it reads the state that the
SSGuard Pro daemon writes. The plugin never looks at the network itself.

## The shield

| Shield | Meaning |
|---|---|
| shield with a check | secure, nothing above INFO |
| shield with a sync arrow | learning mode (`--learn`) |
| yellow shield `!` + number | warning / new alerts you haven't looked at |
| red shield `!` + number | threat detected |
| crossed-out shield, dimmed | the daemon isn't running |
| shield with a person + number | the firewall asks you about that many connections |

On a vertical bar (left or right) the count sits under the shield instead of beside it.

**Left click** opens the HUD (closing it marks the alerts as seen), **right click**
marks the alerts as seen without opening it. While the firewall waits for an answer,
left click opens the question instead.

## Firewall questions

With the daemon's firewall in `enforce` mode and `default_action = ask`, a connection
no rule covers waits, and a card opens from the shield on its own: the program, the
destination, what to remember (this address and port / the port anywhere / anywhere)
and for how long (this time only / until restart / always), then **Allow** or **Block**.
The countdown (60 s) shows how long the connection waits before `timeout_action`
decides; **Wait** stops it, and the question stays open up to 10 minutes.
The plugin talks to `/run/ssguard-pro/control.sock` (the `ssguard-pro` group) only while
the daemon says it asks. The HUD's **Console** button opens the
console, and **Live view** opens `ssguard-pro` in a terminal.

## The console — `Super + Ctrl + G`

Every socket the daemon reports, in a full-screen table with the country and network
owner of the other end:

| Key | |
|---|---|
| `↑` `↓` `PgUp` `PgDn` `Home` `End` | select a socket; the inspector below explains it |
| `Tab` / `Shift+Tab` | switch view: All · Threats · Inbound · Listening · Outbound · Alerts · Rules |
| type | filter by what the table shows – process, address, port, direction, reason, country, city, network owner, program path or package; every word must match (`Backspace`, `Ctrl+U` or `✕` to clear) |
| click an event | inspect it in the timeline, even after its connection closed |
| `Esc` | back to the table, clear the filter, then close |

The **inspector** tells the whole story of a socket or event:

- **score**: a gauge with the level, and whether the socket is whitelisted (`✓`) or a
  known pattern from the baseline (`≈`);
- **process**: path, user, start time, parent chain (`sh › curl › cron`), systemd unit,
  the package it came from (or *not from any package*), and for warnings and alerts the
  command line with secrets masked;
- **other end**: address and country, location, network owner (ASN), host name, service,
  when it was first seen; **Copy IP** and **Look up online** (opens ipinfo.io in your
  browser – only when you click it);
- **firewall** (outbound, with the firewall on): what the rules decide – *Allowed*,
  *Blocked* or *No rule* – and by which rule; **Allow** / **Block** for this address or
  anywhere changes it from now on (a rule in `50-local.json` that replaces your earlier
  one for the same program and destination);
- **why this score**: every point with its reason and a plain explanation, then what to
  check.

Nothing is cut short: text wraps, and a column with more than fits scrolls with the
wheel (a fade at its bottom says there is more).

**Alerts**: the red count in the threat card (or in the HUD) opens the alert list – the
last 50 alerts with time, level, program, destination, network owner and every reason;
pick one to see it whole in the inspector.

**Rules** (with the firewall on): every rule in force, filtered by the same text box.
Yours – `50-local.json` and answers "until restart" – can be flipped to Allow/Block or
deleted (`Delete` or the button, twice to confirm); system rule files stay read-only.
Rules that cover every program of a user to any address are marked **BROAD**.
**Delete my rules** clears all of yours (twice to confirm) and keeps a copy – **Undo**
stays for a minute, `sudo ssguard-pro rules restore` brings them back later.
When DNS gave the address a name, prompts and the inspector offer "this name" first, so
the rule follows the host across its addresses.

The sidebar has the threat gauge with the stats, the activity of the last minutes and
the event timeline. In the HUD, clicking a threat or an event opens the console on it.

## Install

The repository root is the plugin folder (it holds `manifest.json`), so Omarchy can
install it straight from git:

```bash
omarchy plugin add https://github.com/fitnessptuk-spec/SSGuard-Pro.git --enable
cd ~/.config/omarchy/plugins/snax2.ssguard-pro
make service        # the daemon, as a systemd service (asks for sudo)
```

From a checkout instead: `make service && make plugin`. `make plugin` copies the
manifest and this folder to `~/.config/omarchy/plugins/snax2.ssguard-pro` and puts the
widget on the bar. Omarchy won't load a plugin folder that is a symlink, so the plugin
is always copied. `make plugin-remove` takes it off again.

The hotkey goes in `~/.config/hypr/bindings.lua`:

```lua
o.bind("SUPER + CTRL + G", "SSGuard Pro console", { panel = "snax2.ssguard-pro" })
```

Without a binding the console opens with `omarchy-shell shell toggle snax2.ssguard-pro`, or
with the HUD's Console button.

To update: `omarchy plugin update snax2.ssguard-pro`, then run `make service` again in the
plugin folder so the daemon is updated too.

## Where the data comes from

Locations and network owners come from the daemon's offline DB-IP Lite databases
(`sudo ssguard-pro --update-geo`, refreshed monthly by the service): IP geolocation by
[DB-IP](https://db-ip.com), CC BY 4.0. The plugin itself makes no network requests.

The plugin watches `/run/ssguard-pro/state.json` (the root service) and
`$XDG_RUNTIME_DIR/ssguard-pro/state.json` (an `ssguard-pro` you run yourself), and shows
whichever is newer. The service's file is readable only by the `ssguard-pro` group, so
your user must be in it (`install.sh --service` adds you; log in again afterwards). A file that stops updating counts as offline after
`max(15 s, 6 × interval)`.

Everything in that file is treated as untrusted. Process names and reasons come from
the programs being watched, which means they can come from an intruder. `Model.js`
type-checks and clamps every field, strips control characters, limits lengths and caps
the lists. All text is rendered with `Text.PlainText` (`Label.qml`), so a process called
`<img src=…>` shows up as exactly that and is never interpreted as markup.

## Files

| File | |
|---|---|
| `BarWidget.qml` | the shield and the HUD card |
| `Hud.qml` | the HUD card's content |
| `Console.qml` | the console's full-screen overlay window and keyboard |
| `ConsoleView.qml` | the console's content, views, filter and selection |
| `GuardState.qml` | reads and validates the daemon's state (shared) |
| `Inspector.qml` | the console's inspector for a socket or event |
| `Model.js` | pure logic: parsing, validation, status, views, filtering, history |
| `RingGauge.qml`, `Sparkline.qml`, `Card.qml`, `Chip.qml`, `ActionChip.qml`, `Field.qml` | the look: gauge, activity chart, cards, tags, actions |
| `Label.qml`, `SectionTitle.qml`, `StatTile.qml` | shared pieces of the look |
| `i18n/` | strings: English, Polish |

## Languages

English, with a Polish translation (`i18n/pl.json`). The plugin follows the language
picked in Omarchy. To add a language, add `i18n/<code>.json` with the same keys. Threat
reasons come from the daemon and stay in English.

## Tests

```bash
node --test tests/plugin     # from the repository root; also part of `make test`
make lint                    # qmllint against the installed Omarchy shell (Qt 6.12)
```
