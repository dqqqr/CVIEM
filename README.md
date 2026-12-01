# CVIEM Threat Monitor

CVIEM is a SIEM-style cybersecurity dashboard. It takes in attack logs from many source IPs, shows where the attacks come from on a heatmap, ranks every event by how urgent it is, and shows mitigation steps when you open an event.

Built as a group project for the Human & Computer Interaction course at BINUS University.

**Live demo:** https://dqqqr.github.io/CVIEM/cviem.html

## Team

| Name | NIM |
|---|---|
| Garrick Julianta Arihta | 2802420435 |
| Joseph Elnathan Wibowo | 2802420441 |
| Jovan Dave | 2802396871 |
| Jovin Valianta | 2802434876 |

## Running it

There is nothing to install or build. Download or clone the whole repository and open `cviem.html` in a browser (Chrome, Edge or Firefox), or use Live Server in VS Code. Keep the `css/` and `js/` folders next to `cviem.html`, because the page loads its styles and scripts from them.

The map, heatmap and fonts load from a CDN, so the page needs an internet connection. Offline, the map shows a short notice, and the log, scoring and mitigation still work.

By default the dashboard runs on a simulated attack feed so there is always something to look at.

## What it does

- **Attack origins map.** A heatmap of where attacks come from (yellow = few, deep red = many), with animated lines from the attacker to your network. Click a hot spot to see the attacker IPs in that area.
- **Priority score (0–100)** for every event, with the full breakdown shown in the event panel.
- **Priority queue** of unhandled threats, grouped by threat and source IP, most urgent first.
- **Threat log** with search, an "Important only" filter (score 70+), classification filter, time window and sorting.
- **Event panel** that opens with a plain-language summary and the "do now" mitigation steps first. The score breakdown, CVE / OWASP / ATT&CK classification, source details and hardening tips are folded underneath.
- **Block IP** and **Acknowledge** actions, both with Undo.
- **Statistics** card with tabs for events per minute, top countries, OWASP Top 10:2025 categories and CVEs. Clicking a bar filters the dashboard.
- **Ingest** your own logs as JSON or NDJSON (paste or upload), or connect a WebSocket stream.
- Three color themes (Slate, Graphite, Light) and a calm mode that turns off attack-line animations and blinking.

### How the priority score works

| Factor | Points |
|---|---|
| CVSS base score | CVSS × 6 |
| No CVE: severity baseline | critical 65, high 50, medium 35, low 15 |
| On the CISA KEV list (exploited in the wild) | +15 |
| Used in ransomware campaigns | +5 |
| OWASP Top 10:2025 category | (11 − rank) × 1.5 |
| Repeat source IP | +1 per earlier hit, up to +10 |
| Request was not blocked | +8 |
| Blocked at the edge | −10 |

The total is capped at 100. Severity tiers: **Critical** 85+, **High** 70+, **Medium** 45+, **Low** below 45.

## Keyboard shortcuts

| Key | Action |
|---|---|
| `/` | Jump to search |
| `F` | Open the most urgent threat ("Show me what to fix first") |
| `Enter` | Open the focused log row, queue item or chart bar |
| `Esc` | Close the event panel or a dialog |
| `?` | Open help |
| `←` `→` | Switch tabs in the Statistics card |

## Design notes (HCI)

- **Visibility and feedback.** A one-line situation summary sits above the fold, the filter bar states what the map, log and charts are showing, and every action (block, acknowledge, ingest) gets a confirmation toast.
- **Safety.** Block and Acknowledge can be undone. Clearing all data is tucked inside the data-source dialog and asks for confirmation.
- **Attention and choice overload.** The header has four controls. Rarely used settings live in a settings dialog, and the event panel uses progressive disclosure so the mitigation steps come first.
- **Mapping.** Severity colors mean the same thing everywhere: red is critical, orange is high, yellow is medium. Blue, cyan and purple are only used for the interface itself.
- **Recognition over recall.** Tooltips explain CVE, KEV, OWASP and ATT&CK terms, shortcuts are printed on the buttons, and the help dialog opens on the first visit.
- **Accessibility.** Everything works with the keyboard, focus is always visible, text contrast is at least 4.5:1, and animations stop when the OS "reduce motion" setting is on.

## Ingesting your own logs

Open **Sumber data → Ingest log** and paste a JSON array, a single JSON object, or one JSON event per line:

```json
[{"ts":"2026-11-28T10:15:00Z","src_ip":"203.0.113.7","country":"NL","cve":"CVE-2026-20131","action":"blocked"}]
```

Accepted fields: `ts`, `src_ip`, `lat`, `lon`, `country` (ISO-2 code), `city`, `cve`, `cvss`, `kev`, `owasp` (A01–A10), `technique` (MITRE ATT&CK ID), `name`, `severity`, `action` (blocked / detected / allowed), `method`, `path`, `port`.

Known CVEs are filled in automatically from the built-in catalog (CVSS, KEV status, OWASP category and mitigation). From the browser console you can also call `window.cviem.ingest(eventOrArray)`.

## Project structure

```
cviem.html        page layout and dialogs
css/style.css     all styling, including the three color themes
js/data.js        reference data: OWASP Top 10:2025, MITRE ATT&CK, CVE catalog, cities
js/engine.js      helpers, app state, event building, priority scoring, simulated feed, filters
js/map.js         Leaflet map, heatmap, attack arcs, toasts
js/render.js      KPIs, situation brief, threat log, priority queue, statistics
js/drawer.js      event detail panel
js/main.js        event listeners, dialogs, keyboard shortcuts and startup (loaded last)
```

The scripts are plain `<script>` tags loaded in this order, not ES modules, so the page also works when opened straight from disk.

## Built with

Plain HTML, CSS and JavaScript with no build step, plus:

- [Leaflet](https://leafletjs.com/) 1.9.4 for the map
- [Leaflet.heat](https://github.com/Leaflet/Leaflet.heat) 0.2.0 for the heatmap
- Esri World Dark Gray Base map tiles
- Inter and JetBrains Mono from Google Fonts

## Note

This is a course project. The default feed is simulated, and the IP addresses and attack events it shows are randomly generated.
