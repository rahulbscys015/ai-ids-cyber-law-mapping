# Local dashboard and one-click operation

## One-click start (Windows)

Double-click `START_LOCAL_DASHBOARD.bat` in the project root. It sets
`PYTHONPATH`, installs Scapy if missing, starts the local server on port 8765
and opens the dashboard in the default browser.

Cross-platform equivalent:

```powershell
python scripts/one_click_local.py --port 8765
```

Or directly:

```powershell
python -m ai_ids local --port 8765 --open
```

Open `http://127.0.0.1:8765/` if the browser does not open automatically. If
you run the server on a different port, append `?backend=1` to the URL so the
static-facing UI enables local APIs. Use Ctrl+C in the terminal to stop the
server; active sniffing is stopped and the last capture is flushed before exit.

## Static GitHub Pages view

The private `ai-ids-dashboard` repository contains the same static UI. Its
intended Pages URL is `https://rahulbscys015.github.io/ai-ids-dashboard/`, but
it is unavailable while the source repository is private on this account. You
can preview the same files locally with any static server. The Sample, Real and
Live buttons switch between data embedded in `dashboard/data.js`. Sniffing,
block-rule management, analysis and report generation require the local server
because a browser cannot capture packets or write files.

## Dashboard modes

| Mode | Button | Data | Typical use |
| --- | --- | --- | --- |
| Sample | Sample | `data/sample_traffic.csv` | Reproducible demonstration and original held-out metrics |
| Real | Real | `data/real_traffic.csv` | NSL-KDD evaluation with honest real-dataset metrics |
| Live local | Live local | `data/live_traffic.csv` | Packets captured from the current machine |

The source selector updates KPIs, charts, alert feed and the Wireshark-style
traffic table together. Sample and Real payloads are cached by the local server
and rebuilt only when their CSV, saved reports or block rules change, so
switching sources after the first load is fast.

## Traffic analysis view

The traffic table shows:

- flow number and UTC timestamp;
- source and destination IP:port;
- protocol, service and TCP flag context;
- total length in bytes;
- compact packet/flow `info` text;
- dataset label, alert severity when an alert exists, and block state.

Filters are available for free-text search, protocol, ground-truth label,
severity and blocked-only flows. Page size can be changed between 50, 100 and
250 rows. Clicking a row opens a drawer with all 21 exact model inputs,
matched block rules and the linked alert explanation when present.

Additional charts show protocol distribution and top talkers alongside the
original traffic, category, severity, framework, performance and confusion
matrix views.

## Start and stop local sniffing

1. You can stay on **Sample** or **Real**; starting a capture automatically
   switches the dashboard to **Live local**. Starting a capture clears previous
   live rows and stale live reports so you only see the current run.
2. Choose a capture interface from the suggestions or leave it blank for
   Scapy's default. Windows friendly names such as `Wi-Fi` and `Ethernet` are
   accepted and resolved to the correct Npcap interface automatically. The
   interface list is loaded in the background; **Start sniffing** becomes
   available as soon as the backend status is confirmed, without waiting for
   that scan to finish.
3. Optionally enter a BPF filter, for example `tcp port 443` or `udp port 53`.
4. Set **Seconds** to the capture window (default `15`) and **Max packets** to
   `0` for no packet limit or a positive limit to stop earlier.
5. Click **Start sniffing**. This works from Sample, Real or Live local; the
   dashboard switches to **Live local** automatically before showing results.
   The traffic table, KPIs and charts refresh from the in-memory capture every
   two seconds while sniffing is active, so rows appear before the capture is
   stopped. Local controls remain clickable in static view and explain that the
   Python backend must be started first.
6. Click **Stop**, or let the seconds/packet limit end the run automatically.
   The final snapshot is written to `data/live_traffic.csv`, scored with the
   saved model, and reflected in the dashboard and one-click report.

To generate traffic for a test, browse a website, run `ping`, or send DNS
requests while the capture is active. If no packets arrive, the dashboard says
so instead of leaving an empty table unexplained.

Normal local traffic rarely crosses the fixed model threshold. Live mode
therefore adds **bounded relative triage**: the most anomalous flows in the
current capture are flagged, capped by `live_triage_top_n` and
`live_triage_percent` in `config/detection.json`. These alerts are labelled
`relative_live` in the dataset line and alert feed. They are a review queue,
not calibrated detections, and are separate from the held-out metrics shown for
Sample and Real modes.

On Windows, raw capture needs Npcap and usually administrator rights. If the
driver is missing, the dashboard shows the Scapy/Npcap error and remains usable
in Sample and Real modes. Loopback-only capture can be attempted with the BPF
filter `loopback` where supported.

## Analyse and one-click report

- **Analyse** rescores the selected source and writes source-specific reports.
- **Generate report** writes a timestamped folder under `outputs/reports/`
  containing the JSON, Markdown and HTML alert reports, scored flows CSV,
  evaluation JSON, block log, generated firewall commands and a text summary.
  It also creates a ZIP next to the folder and enables the **Download** button.
- Equivalent CLI:

```powershell
python -m ai_ids analyze --source live
python -m ai_ids report --source live
```

## Saved graph files

Static graphs are saved under `docs/graphs/` and embedded in the README:

| Prefix | Source |
| --- | --- |
| no prefix | Sample/demo run |
| `real_` | NSL-KDD real run |
| `live_` | Generated after a live capture using `python scripts/build_live_graphs.py` |

Regenerate sample and live graphs with:

```powershell
python scripts/build_graph_images.py
python scripts/build_live_graphs.py
python scripts/build_dashboard_data.py
```

`build_dashboard_data.py` refreshes `dashboard/data.js` for all three modes.
