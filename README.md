# wazuh-atlassian

Ingest **Atlassian Organizations audit events** into [Wazuh](https://wazuh.com/) via the
[Atlassian Events API](https://developer.atlassian.com/cloud/admin/organization/rest/api-group-events/),
with a collision-safe decoder, a layered detection ruleset, and a ready-to-import
OpenSearch Dashboards dashboard.

- **Integration** — a dependency-free (stdlib only) Python poller run as a Wazuh `command` wodle.
- **Enrichment** — every event is tagged with its **product**, **action category**, human-readable
  **display name**, and a **known/uncatalogued** flag, pulled from the tenant's `/event-actions` catalog.
- **Ruleset** — 125000–125099, layered so **no event is ever missed** while security-relevant actions
  are elevated.
- **Dashboard** — 45 panels: volume/product/category trends, security detections, authentication,
  export/DLP correlation, an uncatalogued-action canary, and a rule reference.

---

## How it works

```
Atlassian admin/v1/orgs/{orgId}/events-stream
        │  (Bearer API key, cursor pagination)
        ▼
atlassian_events.py  ──►  /var/ossec/logs/atlassian/atlassian-events.json   (one JSON line / event)
   (command wodle, 1 min)          │
                                   ▼  <localfile log_format=json>
                          atlassian-json decoder  ──►  ruleset 125000-125099  ──►  alerts / OpenSearch
```

The poller keeps a **cursor** in `/var/ossec/queue/atlassian/atlassian-events-state.json`, so each run
resumes exactly where the last one stopped (no gaps, no duplicates). On first run it backfills
`ATLASSIAN_BACKFILL_HOURS` (default 24). It also caches the `/event-actions` catalog
(`atlassian-event-actions.json`, refreshed weekly) to enrich events.

Everything is emitted as flat, collision-safe `atl_*` fields — nothing is written under reserved names
like `action` or `location`, which avoids the field-mapping conflicts that otherwise drop documents from
the shared `wazuh-alerts-*` indices.

### Event fields

| Field | Example | Notes |
|---|---|---|
| `data.atl_action` | `api_token_created` | raw action id (primary match field) |
| `data.atl_action_display` | `Created admin API key` | from `/event-actions` catalog |
| `data.atl_action_category` | `SECURITY POLICIES` | drives layer-2 severity tiers |
| `data.atl_product` | `jira` \| `confluence` \| `bitbucket` \| `jsm` \| `rovo` \| `guard` \| `compass` \| `loom` | derived from category / prefix |
| `data.atl_action_known` | `true` \| `false` | `false` ⇒ not in catalog ⇒ canary rule 125080 |
| `data.atl_actor_email` / `_name` / `_id` | | who performed the action |
| `data.atl_site_name` / `_site_host` | `efellows` | container site |
| `data.atl_context_type(s)` / `atl_container_type(s)` | | event scope |
| `data.atl_src_ip`, `atl_location_*` | | only present on events carrying a `location` block |
| `data.atl_message` | | human-readable event message |

---

## Requirements

- Wazuh **4.x** manager (tested on 4.14).
- An Atlassian organization with **Atlassian Guard Standard** (or higher) — the audit Events API and the
  level of detail returned depend on your licence.
- An **organization API key** with access to org events.

### Create the API key

1. Go to <https://admin.atlassian.com> → **Settings → API keys** → *Create API key*.
2. Note the **Organization ID** — it's the UUID in the admin URL
   `https://admin.atlassian.com/o/<ORG_ID>/...`.
3. Copy the **API key** (used as a `Bearer` token).

Quick test:

```bash
curl -s -H "Authorization: Bearer <API_KEY>" -H "Accept: application/json" \
  "https://api.atlassian.com/admin/v1/orgs/<ORG_ID>/events-stream?limit=1"
```

> **Auth note:** the org events endpoint takes the **Org ID in the URL path** and the **API key as a
> Bearer token**. The `from` query parameter is **epoch milliseconds** (not ISO 8601), and `limit` maxes
> out at **500**. The endpoint is rate-limited to **10 requests/min per path**.

---

## Installation

Paths below assume a standard package install. All commands run on the Wazuh **manager**.

**1. Integration script**

```bash
sudo install -o root -g wazuh -m 0750 integration/atlassian_events.py \
  /var/ossec/integrations/atlassian_events.py
sudo install -d -o wazuh -g wazuh -m 0750 /var/ossec/logs/atlassian /var/ossec/queue/atlassian
```

**2. Configuration / secrets**

```bash
sudo cp config/atlassian-events.env.example /var/ossec/etc/atlassian-events.env
sudo chown root:wazuh /var/ossec/etc/atlassian-events.env
sudo chmod 0640 /var/ossec/etc/atlassian-events.env
# then edit and set ATLASSIAN_ORG_ID and ATLASSIAN_API_KEY
sudo -e /var/ossec/etc/atlassian-events.env
```

**3. Decoder + rules**

```bash
sudo cp ruleset/125-atlassian_decoders.xml /var/ossec/etc/decoders/
sudo cp ruleset/125-atlassian_rules.xml    /var/ossec/etc/rules/
sudo chown wazuh:wazuh /var/ossec/etc/decoders/125-atlassian_decoders.xml \
                       /var/ossec/etc/rules/125-atlassian_rules.xml
sudo chmod 0660 /var/ossec/etc/decoders/125-atlassian_decoders.xml \
                /var/ossec/etc/rules/125-atlassian_rules.xml
```

**4. ossec.conf** — add the two blocks from [`config/ossec.conf.snippet`](config/ossec.conf.snippet)
inside `<ossec_config>`. Edit with a tool that preserves the file's `wazuh:wazuh` ownership (e.g. `sudo -e`
or `sed -i`) — some editors rewrite it as `root:root`, after which `analysisd` can't read it.

**5. Test and restart**

```bash
# dry-run the poller (writes events, prints debug to stderr)
sudo -u wazuh ATLASSIAN_DEBUG=true /var/ossec/integrations/atlassian_events.py

# confirm decode + rules
head -n1 /var/ossec/logs/atlassian/atlassian-events.json | sudo /var/ossec/bin/wazuh-logtest

sudo systemctl restart wazuh-manager
```

---

## Dashboard

Import [`dashboard/atlassian.ndjson`](dashboard/atlassian.ndjson) into OpenSearch Dashboards:

- **UI:** *Dashboards Management → Saved Objects → Import* (enable *overwrite*), or
- **API:**
  ```bash
  curl -k -u '<user>:<pass>' -H 'osd-xsrf: true' \
    -F file=@dashboard/atlassian.ndjson \
    'https://<your-dashboards-host>/api/saved_objects/_import?overwrite=true'
  ```

The dashboard is titled **"Atlassian Audit Events"** and is scoped to `data.atl_integration:atlassian`.
Regenerate the NDJSON with `python3 dashboard/gen_atlassian_dashboard.py` if you want to tweak panels.

---

## Ruleset design (no event missed)

Rules live in `125-atlassian_rules.xml` (IDs **125000–125099**), organised in layers. When several rules
match one event, Wazuh reports the **highest level**, so a specific detection always wins over its
category tier. No rule uses level 0 — nothing is silently dropped.

| Layer | Rules | Purpose |
|---|---|---|
| **Base** | `125000` (L3) | Matches **every** Atlassian event — guarantees nothing is missed. |
| **1 — action-specific** | `125010`–`125070` | High-signal detections on the raw action string via `pcre2`. **Enrichment-independent**, so they fire even if the catalog fetch fails. |
| **2 — category tiers** | `125090` / `125091` / `125092` | Classify all catalogued actions into L10 (security/governance), L8 (identity/config), L6 (admin) via `atl_action_category`. |
| **3 — anomaly** | `125080`, `125081` | Uncatalogued-action canary and bulk export/download DLP correlation. |

### Detection reference

| Rule | Level | Meaning |
|---|---|---|
| 125000 | 3 | Base — every Atlassian event (no-miss catch-all) |
| 125010 / 125011 | 4 / 8 | Sign-in success / failure |
| 125020 | **12** | Two-step verification (MFA) disabled/removed |
| 125021 | 6 | Password reset / change |
| 125030 / 125031 | 10 / 6 | Admin/privilege granted / revoked |
| 125032 | **12** | Impersonation / act-as-user |
| 125033 | **12** | Atlassian Guard / Beacon threat detection |
| 125040 / 125041 | 8 / 5 | API token/key created / revoked |
| 125042 | 8 | SSH key / webhook / tunnel / IP allowlist change |
| 125050–125053 | 5–6 | User & group lifecycle |
| 125060 | 8 | Data export / download / migration |
| 125070 | 5 | Product access change |
| 125090 / 125091 / 125092 | 10 / 8 / 6 | Category tiers |
| 125080 | 8 | Uncatalogued action canary |
| 125081 | **12** | DLP: bulk export/download by one actor (freq 10 / 5 min) |

High-volume **Rovo/MCP tool invocations** (`ROVO MCP USER ACTIONS`) are intentionally kept at base
level 3 as normal activity. DLP thresholds and the canary level are tunable in the rules file.

---

## Configuration reference

All settings live in `/var/ossec/etc/atlassian-events.env` (see
[`config/atlassian-events.env.example`](config/atlassian-events.env.example)):

| Variable | Default | Description |
|---|---|---|
| `ATLASSIAN_ORG_ID` | — | Organization UUID (required) |
| `ATLASSIAN_API_KEY` | — | Admin API key / Bearer token (required); or `ATLASSIAN_API_KEY_FILE` |
| `ATLASSIAN_BASE_URL` | `https://api.atlassian.com` | API base |
| `ATLASSIAN_BACKFILL_HOURS` | `24` | First-run backfill window |
| `ATLASSIAN_LIMIT` | `500` | Events per page (max 500) |
| `ATLASSIAN_MAX_PAGES` | `5` | Pages per run (keep ≤10 for the rate limit) |
| `ATLASSIAN_ACTIONS_REFRESH_DAYS` | `7` | How often to refresh the `/event-actions` catalog |
| `ATLASSIAN_ENRICH_ACTIONS` | `true` | Enable catalog enrichment |
| `ATLASSIAN_DEBUG` | `false` | Verbose logging to stderr |

---

## License

MIT — see [LICENSE](LICENSE).

## Acknowledgements

Detection ideas (action-catalog enrichment, uncatalogued-action canary, and bulk-export DLP correlation)
were inspired by [avanwouwe/wazuh-atlassian](https://github.com/avanwouwe/wazuh-atlassian).
