# Block rules

## What a rule does

A block rule is stored in `config/block_rules.json` and matched against every
flow in the dashboard and every new packet in a local capture. It has five
meaningful fields:

| Field | Example | Meaning |
| --- | --- | --- |
| `field` | `dst_port`, `protocol`, `key` | Field to inspect |
| `operator` | `equals`, `contains`, `prefix` | Comparison method |
| `value` | `23`, `tcp`, `scan` | Value to compare |
| `action` | `block`, `alert` | Block inside the capture, or alert only |
| `enabled` | `true` | Whether the rule is active |

`key` searches the joined text of all flow fields, so it can match an IP, port,
service, TCP flag or a phrase in the packet `info` text.

Example:

```json
{
  "id": "BR-TELNET",
  "field": "dst_port",
  "operator": "equals",
  "value": "23",
  "action": "block",
  "enabled": true,
  "created_at": "2026-11-27T00:00:00+00:00"
}
```

## Dashboard workflow

1. Start the local server (`START_LOCAL_DASHBOARD.bat`).
2. Open the **Block rules** panel.
3. Choose a field, operator, value and action, then click **Add rule**.
4. Matching existing flows are highlighted immediately as `BLOCKED`; new
   capture packets are written to `outputs/block_log.jsonl`. Adding or removing
   a rule invalidates the cached Sample/Real payloads, so the dashboard refreshes
   without a server restart.
5. Choose Windows or Linux in **Generate firewall commands**, click
   **Generate firewall commands**, review the output, then copy it if desired.

## API equivalents

```powershell
# Add a rule
POST /api/block/add  {"field":"protocol","value":"tcp","action":"block"}

# Test a flow
POST /api/block/test {"flow":{"protocol":"tcp","dst_port":23}}

# Generate reviewable commands
POST /api/block/firewall {"rule":{...},"platform":"windows"}

# Remove a rule
POST /api/block/remove {"id":"BR-XXXXXX"}
```

## Generated commands

Windows (netsh, administrator shell):

```text
netsh advfirewall firewall add rule name="AI-IDS BR-XXXX dst_port 23" dir=in action=block enable=yes protocol=TCP localport=23
```

Linux (iptables, root shell):

```text
sudo iptables -A INPUT -p tcp --dport 23 -j DROP
```

The server only returns command text. It never executes it. This is deliberate:
host firewall changes need explicit authority, change control and a rollback
plan.

## Scope and limitations

- Captured traffic blocking affects the local analysis view, not the network.
- Encrypted traffic can be filtered by endpoint, port or protocol but payload
  content is not inspected.
- Rules with `contains` on `key` are broad; prefer precise fields where possible.
- Generated iptables rules are INPUT-chain examples. Forwarded traffic may need
  a FORWARD-chain rule adapted to the host's topology.
- Legal and privacy implications of blocking must be reviewed by the operating
  organisation. See [LAW_MAPPING.md](LAW_MAPPING.md).
