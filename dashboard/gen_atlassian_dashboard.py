#!/usr/bin/env python3
"""Generate the 'Atlassian Audit Events' dashboard NDJSON for OpenSearch Dashboards 2.19.

Scope: dashboard-level filter pins data.atl_integration:atlassian so every panel inherits it.
Source: custom Atlassian Organizations events-stream integration
(/var/ossec/integrations/atlassian_events.py) -> atlassian-json decoder -> ruleset 125000-125099.

Enrichment fields (from the /event-actions catalog) power the product/category panels:
  data.atl_product          jira|confluence|bitbucket|jsm|rovo|guard|compass|loom
  data.atl_action_category  e.g. "SECURITY POLICIES", "JIRA ADMIN ACTIONS"
  data.atl_action_display   human-readable action name
  data.atl_action_known     true|false (false => uncatalogued, canary rule 125080)

Index pattern: wazuh-alerts-*  (saved-object id == title).
"""
import json

IDX = "wazuh-alerts-*"
IDXREF = "kibanaSavedObjectMeta.searchSourceJSON.index"
D = "data."
objects = []


def idx_reference():
    return [{"name": IDXREF, "type": "index-pattern", "id": IDX}]


def viz(vid, title, vis_state, extra_filters=None):
    refs = idx_reference()
    filters = []
    if extra_filters:
        for i, (f, _field) in enumerate(extra_filters):
            ref_name = f"kibanaSavedObjectMeta.searchSourceJSON.filter[{i}].meta.index"
            f = json.loads(json.dumps(f))
            f["meta"]["indexRefName"] = ref_name
            filters.append(f)
            refs.append({"name": ref_name, "type": "index-pattern", "id": IDX})
    ss = {"query": {"query": "", "language": "kuery"}, "filter": filters, "indexRefName": IDXREF}
    objects.append({
        "id": vid, "type": "visualization",
        "attributes": {
            "title": title, "visState": json.dumps(vis_state), "uiStateJSON": "{}",
            "description": "", "version": 1,
            "kibanaSavedObjectMeta": {"searchSourceJSON": json.dumps(ss)},
        },
        "references": refs,
    })


# ---- filters ----------------------------------------------------------------
def level_gte(n, alias):
    return ({"meta": {"alias": alias, "disabled": False, "negate": False, "type": "range",
                      "key": "rule.level", "params": {"gte": n}},
             "range": {"rule.level": {"gte": n}}, "$state": {"store": "appState"}}, "rule.level")


def phrase(field, value, alias=None, negate=False):
    return ({"meta": {"alias": alias or value, "disabled": False, "negate": negate, "type": "phrase",
                      "key": field, "params": {"query": value}},
             "query": {"match_phrase": {field: value}}, "$state": {"store": "appState"}}, field)


def kql(query, alias):
    return ({"meta": {"alias": alias, "disabled": False, "negate": False, "type": "custom", "key": "query"},
             "query": {"query_string": {"query": query}}, "$state": {"store": "appState"}}, "query")


# ---- agg builders -----------------------------------------------------------
def count_metric():
    return {"id": "1", "enabled": True, "type": "count", "schema": "metric", "params": {}}


def cardinality(field, label, gid="1"):
    return {"id": gid, "enabled": True, "type": "cardinality", "schema": "metric",
            "params": {"field": field, "customLabel": label}}


def terms(field, size, schema="segment", label=None, gid="2", order_field="1"):
    p = {"field": field, "orderBy": order_field, "order": "desc", "size": size,
         "otherBucket": False, "otherBucketLabel": "Other",
         "missingBucket": False, "missingBucketLabel": "Missing"}
    if label:
        p["customLabel"] = label
    return {"id": gid, "enabled": True, "type": "terms", "schema": schema, "params": p}


def bucket(field, size, label, gid, order_field="1"):
    return terms(field, size, "bucket", label, gid, order_field)


def filters_agg(buckets, schema="segment", gid="2"):
    return {"id": gid, "enabled": True, "type": "filters", "schema": schema,
            "params": {"filters": [{"input": {"language": "kuery", "query": q}, "label": lab}
                                    for lab, q in buckets]}}


# ---- viz factories ----------------------------------------------------------
def metric(vid, title, agg, color_to=2000000, filt=None):
    viz(vid, title, {
        "title": title, "type": "metric",
        "params": {"addTooltip": True, "addLegend": False, "type": "metric",
                   "metric": {"percentageMode": False, "useRanges": False, "colorSchema": "Green to Red",
                              "metricColorMode": "None", "colorsRange": [{"from": 0, "to": color_to}],
                              "labels": {"show": True}, "invertColors": False,
                              "style": {"bgColor": False, "labelColor": False, "subText": "", "fontSize": 36}}},
        "aggs": [agg]}, extra_filters=filt)


def pie(vid, title, field, label, size=10, filt=None):
    viz(vid, title, {
        "title": title, "type": "pie",
        "params": {"type": "pie", "addTooltip": True, "addLegend": True,
                   "legendPosition": "right", "isDonut": True,
                   "labels": {"show": True, "values": True, "last_level": True, "truncate": 100}},
        "aggs": [count_metric(), terms(field, size, "segment", label)]}, extra_filters=filt)


def pie_filters(vid, title, buckets, filt=None):
    viz(vid, title, {
        "title": title, "type": "pie",
        "params": {"type": "pie", "addTooltip": True, "addLegend": True,
                   "legendPosition": "right", "isDonut": True,
                   "labels": {"show": True, "values": True, "last_level": True, "truncate": 100}},
        "aggs": [count_metric(), filters_agg(buckets, "segment")]}, extra_filters=filt)


def table(vid, title, bucket_aggs, perPage=10, filt=None, metric_agg=None):
    viz(vid, title, {
        "title": title, "type": "table",
        "params": {"perPage": perPage, "showPartialRows": False, "showMetricsAtAllLevels": False,
                   "showTotal": True, "totalFunc": "sum", "percentageCol": "", "showToolbar": True},
        "aggs": [metric_agg or count_metric()] + bucket_aggs}, extra_filters=filt)


def _bar_axes(pos_cat, pos_val):
    return {"grid": {"categoryLines": False},
            "categoryAxes": [{"id": "CategoryAxis-1", "type": "category", "position": pos_cat,
                              "show": True, "scale": {"type": "linear"},
                              "labels": {"show": True, "filter": False, "truncate": 200}, "title": {}}],
            "valueAxes": [{"id": "ValueAxis-1", "name": "LeftAxis-1", "type": "value", "position": pos_val,
                           "show": True, "scale": {"type": "linear", "mode": "normal"},
                           "labels": {"show": True, "rotate": 0, "filter": True, "truncate": 100},
                           "title": {"text": "Count"}}],
            "seriesParams": [{"show": True, "type": "histogram", "mode": "stacked",
                              "data": {"label": "Count", "id": "1"}, "valueAxis": "ValueAxis-1",
                              "drawLinesBetweenPoints": True, "showCircles": True}],
            "addTooltip": True, "addLegend": False, "legendPosition": "right",
            "times": [], "addTimeMarker": False, "labels": {}}


def hbar(vid, title, field, label, size=15, filt=None):
    p = _bar_axes("left", "bottom"); p["type"] = "horizontal_bar"
    viz(vid, title, {"title": title, "type": "horizontal_bar", "params": p,
                     "aggs": [count_metric(), terms(field, size, "segment", label)]}, extra_filters=filt)


def timeline_filters(vid, title, buckets, filt=None):
    p = _bar_axes("bottom", "left"); p["type"] = "histogram"
    p["addLegend"] = True
    viz(vid, title, {"title": title, "type": "histogram", "params": p,
                     "aggs": [count_metric(),
                              {"id": "2", "enabled": True, "type": "date_histogram", "schema": "segment",
                               "params": {"field": "timestamp", "useNormalizedEsInterval": True,
                                          "interval": "auto", "drop_partials": False,
                                          "min_doc_count": 1, "extended_bounds": {}}},
                              filters_agg(buckets, "group", gid="3")]}, extra_filters=filt)


def markdown(vid, title, md):
    viz(vid, title, {"title": title, "type": "markdown",
                     "params": {"fontSize": 12, "openLinksInNewTab": False, "markdown": md},
                     "aggs": []})


# ---- shared bucket sets -----------------------------------------------------
PRODUCTS = [("Jira", f"{D}atl_product:jira"), ("Confluence", f"{D}atl_product:confluence"),
            ("Bitbucket", f"{D}atl_product:bitbucket"), ("JSM", f"{D}atl_product:jsm"),
            ("Rovo/AI", f"{D}atl_product:rovo"), ("Guard", f"{D}atl_product:guard"),
            ("Compass", f"{D}atl_product:compass"), ("Loom", f"{D}atl_product:loom")]

DETECTIONS = [("Failed sign-in (125011)", "rule.id:125011"),
              ("MFA disabled (125020)", "rule.id:125020"),
              ("Privilege granted (125030)", "rule.id:125030"),
              ("Impersonation (125032)", "rule.id:125032"),
              ("Guard/Beacon threat (125033)", "rule.id:125033"),
              ("API token created (125040)", "rule.id:125040"),
              ("Trust/integration (125042)", "rule.id:125042"),
              ("Export/Download (125060)", "rule.id:125060"),
              ("Unknown action (125080)", "rule.id:125080"),
              ("DLP burst (125081)", "rule.id:125081")]

SEVERITY = [("Critical/High (L≥10)", "rule.level >= 10"),
            ("Medium (L6-9)", "rule.level >= 6 and rule.level < 10"),
            ("Low/Informational (L<6)", "rule.level < 6")]

# ============================================================================
# PANELS
# ============================================================================
markdown("atl-header", "ATL — Header",
         "## 🟦 Atlassian Audit Events\n"
         "Organization audit events from the Atlassian **Events API** (`events-stream`), collected by the "
         "custom `atlassian_events.py` integration (polled every minute) → `atlassian-json` decoder → "
         "ruleset **125000-125099** (`wazuh-alerts-*`, scoped to `data.atl_integration:atlassian`). "
         "Every event is flattened to collision-safe `atl_*` fields and enriched from the tenant's "
         "`/event-actions` catalog with **product**, **category**, and a **known/uncatalogued** flag.")

# ---- Overview / KPIs -------------------------------------------------------
markdown("atl-md-overview", "ATL — md Overview", "### 📊 Overview")
metric("atl-total", "ATL — Total Events", count_metric())
metric("atl-actors", "ATL — Distinct Actors", cardinality(f"{D}atl_actor_email", "Actors"), color_to=500)
metric("atl-actions", "ATL — Distinct Actions", cardinality(f"{D}atl_action", "Actions"), color_to=300)
metric("atl-products", "ATL — Products Active", cardinality(f"{D}atl_product", "Products"), color_to=10)
metric("atl-high", "ATL — High Severity (L≥10)", count_metric(), color_to=50,
       filt=[level_gte(10, "L>=10")])
metric("atl-unknown", "ATL — Uncatalogued Actions (125080)", count_metric(), color_to=50,
       filt=[phrase("rule.id", "125080", "unknown action")])

timeline_filters("atl-timeline", "ATL — Events Over Time (by product)", PRODUCTS)
pie("atl-product", "ATL — Product Distribution", f"{D}atl_product", "Product", 10)
hbar("atl-category", "ATL — Category Distribution", f"{D}atl_action_category", "Category", 20)
pie_filters("atl-severity", "ATL — Severity Distribution", SEVERITY)

# ---- Activity detail -------------------------------------------------------
markdown("atl-md-activity", "ATL — md Activity",
         "### 🧭 Activity Detail  \n_Who did what, most active actions and actors, and which rules fired._")
table("atl-top-actions", "ATL — Top Actions (action · display name · category)",
      [bucket(f"{D}atl_action", 30, "Action", "2"),
       bucket(f"{D}atl_action_display", 1, "Display name", "3"),
       bucket(f"{D}atl_action_category", 1, "Category", "4")], 15)
table("atl-top-actors", "ATL — Top Actors (email · name)",
      [bucket(f"{D}atl_actor_email", 25, "Actor email", "2"),
       bucket(f"{D}atl_actor_name", 1, "Name", "3")], 10)
hbar("atl-actor-bar", "ATL — Most Active Actors", f"{D}atl_actor_email", "Actor", 15)
table("atl-rules", "ATL — Rules Fired (ID · Description · Level)",
      [bucket("rule.id", 40, "Rule ID", "2"),
       bucket("rule.description", 1, "Description", "3"),
       bucket("rule.level", 1, "Level", "4")], 15)
table("atl-sites", "ATL — Sites / Workspaces (data.atl_site_name)",
      [bucket(f"{D}atl_site_name", 15, "Site", "2"),
       bucket(f"{D}atl_site_host", 1, "Host", "3")], 10)

# ---- Security & detections -------------------------------------------------
markdown("atl-md-sec", "ATL — md Security",
         "### 🚨 Security & Detections  \n_High-signal detections from ruleset layer 1 (action-specific) "
         "and layer 3 (anomaly/DLP). The KPI row counts each detection; the table lists every event at "
         "**level ≥ 8**._")
metric("atl-sec-authfail", "Failed sign-in (125011)", count_metric(), color_to=100,
       filt=[phrase("rule.id", "125011", "auth failed")])
metric("atl-sec-mfa", "MFA/2SV disabled (125020)", count_metric(), color_to=10,
       filt=[phrase("rule.id", "125020", "mfa disabled")])
metric("atl-sec-priv", "Privilege granted (125030)", count_metric(), color_to=25,
       filt=[phrase("rule.id", "125030", "priv granted")])
metric("atl-sec-imp", "Impersonation (125032)", count_metric(), color_to=10,
       filt=[phrase("rule.id", "125032", "impersonation")])
metric("atl-sec-token", "API token created (125040)", count_metric(), color_to=25,
       filt=[phrase("rule.id", "125040", "api token")])
metric("atl-sec-dlp", "DLP export burst (125081)", count_metric(), color_to=10,
       filt=[phrase("rule.id", "125081", "dlp burst")])
timeline_filters("atl-sec-timeline", "ATL — Detections Over Time", DETECTIONS)
pie_filters("atl-sec-pie", "ATL — Detection Mix", DETECTIONS)
table("atl-sec-table", "ATL — High-Severity Events (L≥8): actor · action · description",
      [bucket(f"{D}atl_actor_email", 30, "Actor", "2"),
       bucket(f"{D}atl_action", 1, "Action", "3"),
       bucket("rule.description", 1, "Detection", "4"),
       bucket("rule.level", 1, "Level", "5")], 20, filt=[level_gte(8, "L>=8")])

# ---- Authentication --------------------------------------------------------
markdown("atl-md-auth", "ATL — md Auth",
         "### 🔑 Authentication  \n_Sign-in successes vs failures. Source IP/geo is only present on "
         "events that carry a `location` block (typically Guard/login events); if empty, this tenant's "
         "current events do not include location data._")
timeline_filters("atl-auth-timeline", "ATL — Sign-in Success vs Failure",
                 [("Success (125010)", "rule.id:125010"), ("Failure (125011)", "rule.id:125011")])
table("atl-auth-fail", "ATL — Failed Sign-ins (actor · action · src IP)",
      [bucket(f"{D}atl_actor_email", 20, "Actor", "2"),
       bucket(f"{D}atl_action", 1, "Action", "3"),
       bucket(f"{D}atl_src_ip", 1, "Source IP", "4")], 10,
      filt=[phrase("rule.id", "125011", "failed sign-in")])
table("atl-src-ip", "ATL — Source IPs (when present)",
      [bucket(f"{D}atl_src_ip", 20, "Source IP", "2"),
       bucket(f"{D}atl_actor_email", 1, "Top actor", "3")], 10)

# ---- Data access / DLP -----------------------------------------------------
markdown("atl-md-dlp", "ATL — md DLP",
         "### 📤 Data Access & DLP  \n_Export / download / migration activity (rule 125060) and the "
         "correlation rule 125081 that fires on bulk activity by a single actor (≥10 in 5 min)._")
metric("atl-dlp-total", "Export/Download/Migration events (125060)", count_metric(), color_to=200,
       filt=[phrase("rule.id", "125060", "export/download")])
metric("atl-dlp-bursts", "DLP bursts (125081)", count_metric(), color_to=10,
       filt=[phrase("rule.id", "125081", "dlp burst")])
timeline_filters("atl-dlp-timeline", "ATL — Export/Download Over Time",
                 [("Export/Download/Migration (125060)", "rule.id:125060"),
                  ("DLP burst (125081)", "rule.id:125081")])
table("atl-dlp-actor", "ATL — Export/Download by Actor",
      [bucket(f"{D}atl_actor_email", 20, "Actor", "2"),
       bucket(f"{D}atl_action", 1, "Action", "3")], 10,
      filt=[phrase("rule.id", "125060", "export/download")])

# ---- Products & categories -------------------------------------------------
markdown("atl-md-prod", "ATL — md Products",
         "### 🧩 Products & Categories  \n_Event volume by Atlassian product and the finer "
         "`atl_action_category` taxonomy that drives the layer-2 severity tiers._")
hbar("atl-prod-bar", "ATL — Events by Product", f"{D}atl_product", "Product", 12)
table("atl-prod-cat", "ATL — Category by Product",
      [bucket(f"{D}atl_product", 12, "Product", "2"),
       bucket(f"{D}atl_action_category", 3, "Top categories", "3")], 15)
table("atl-cat-tbl", "ATL — Categories (with sample action)",
      [bucket(f"{D}atl_action_category", 30, "Category", "2"),
       bucket(f"{D}atl_action_display", 1, "Sample action", "3")], 15)

# ---- Anomaly (uncatalogued actions) ----------------------------------------
markdown("atl-md-anom", "ATL — md Anomaly",
         "### 🕵️ Uncatalogued Actions (Canary)  \n_Actions **not** present in the tenant's "
         "`/event-actions` catalog (rule 125080). Expect occasional hits when Atlassian introduces new "
         "actions between weekly catalog refreshes — a sustained spike of a novel action is the signal._")
timeline_filters("atl-anom-timeline", "ATL — Uncatalogued Actions Over Time",
                 [("Uncatalogued (125080)", "rule.id:125080")])
table("atl-anom-table", "ATL — Uncatalogued Actions (action · actor)",
      [bucket(f"{D}atl_action", 30, "Action", "2"),
       bucket(f"{D}atl_actor_email", 1, "Top actor", "3")], 15,
      filt=[phrase("rule.id", "125080", "uncatalogued")])

# ---- Coverage reference ----------------------------------------------------
markdown("atl-coverage", "ATL — Coverage Reference",
         "### 🗺️ Rule & Coverage Reference\n"
         "Layered ruleset — the base rule guarantees **no event is missed**; specific detections override "
         "their category tier (highest level wins).\n\n"
         "| Rule | Level | Meaning |\n|---|---|---|\n"
         "| **125000** | 3 | Base — every Atlassian event (no-miss catch-all) |\n"
         "| **125010 / 125011** | 4 / 8 | Sign-in success / failure |\n"
         "| **125020** | **12** | Two-step verification (MFA) disabled/removed |\n"
         "| **125021** | 6 | Password reset / change |\n"
         "| **125030 / 125031** | 10 / 6 | Admin / privilege granted / revoked |\n"
         "| **125032** | **12** | Impersonation / act-as-user |\n"
         "| **125033** | **12** | Atlassian Guard / Beacon threat detection |\n"
         "| **125040 / 125041** | 8 / 5 | API token/key created / revoked |\n"
         "| **125042** | 8 | SSH key / webhook / tunnel / IP allowlist change |\n"
         "| **125050-125053** | 5-6 | User & group lifecycle |\n"
         "| **125060** | 8 | Data export / download / migration |\n"
         "| **125070** | 5 | Product access change |\n"
         "| **125090 / 125091 / 125092** | 10 / 8 / 6 | Category tiers (security-gov / identity-config / admin) |\n"
         "| **125080** | 8 | Uncatalogued action canary |\n"
         "| **125081** | **12** | DLP: bulk export/download by one actor (freq 10 / 5 min) |\n\n"
         "**Notes for this tenant:**\n"
         "- High-volume **Rovo/MCP tool invocations** (`ROVO MCP USER ACTIONS`) are intentionally left at "
         "base level 3 as normal activity — they dominate raw volume but carry low security signal.\n"
         "- **No GeoIP** — org events currently carry no `location`, so `data.atl_src_ip` and the source-IP "
         "panels are usually empty; they populate automatically if Guard/login events with location arrive.\n"
         "- The **DLP** (125081) thresholds and the **canary** (125080) level are tunable in "
         "`125-atlassian_rules.xml`.")

# ============================================================================
# DASHBOARD LAYOUT  (48-col grid)
# ============================================================================
layout = [
    ("atl-header",          0,   0, 48, 5),
    # Overview
    ("atl-md-overview",     0,   5, 48, 2),
    ("atl-total",           0,   7, 8,  8),
    ("atl-actors",          8,   7, 8,  8),
    ("atl-actions",        16,   7, 8,  8),
    ("atl-products",       24,   7, 8,  8),
    ("atl-high",           32,   7, 8,  8),
    ("atl-unknown",        40,   7, 8,  8),
    ("atl-timeline",        0,  15, 32, 13),
    ("atl-product",        32,  15, 16, 13),
    ("atl-category",        0,  28, 32, 14),
    ("atl-severity",       32,  28, 16, 14),
    # Activity
    ("atl-md-activity",     0,  42, 48, 2),
    ("atl-top-actions",     0,  44, 24, 15),
    ("atl-top-actors",     24,  44, 24, 15),
    ("atl-actor-bar",       0,  59, 24, 13),
    ("atl-rules",          24,  59, 24, 13),
    ("atl-sites",           0,  72, 48, 11),
    # Security
    ("atl-md-sec",          0,  83, 48, 3),
    ("atl-sec-authfail",    0,  86, 8,  8),
    ("atl-sec-mfa",         8,  86, 8,  8),
    ("atl-sec-priv",       16,  86, 8,  8),
    ("atl-sec-imp",        24,  86, 8,  8),
    ("atl-sec-token",      32,  86, 8,  8),
    ("atl-sec-dlp",        40,  86, 8,  8),
    ("atl-sec-timeline",    0,  94, 32, 13),
    ("atl-sec-pie",        32,  94, 16, 13),
    ("atl-sec-table",       0, 107, 48, 16),
    # Authentication
    ("atl-md-auth",         0, 123, 48, 3),
    ("atl-auth-timeline",   0, 126, 48, 12),
    ("atl-auth-fail",       0, 138, 24, 12),
    ("atl-src-ip",         24, 138, 24, 12),
    # DLP
    ("atl-md-dlp",          0, 150, 48, 3),
    ("atl-dlp-total",       0, 153, 12, 8),
    ("atl-dlp-bursts",     12, 153, 12, 8),
    ("atl-dlp-timeline",   24, 153, 24, 11),
    ("atl-dlp-actor",       0, 164, 48, 12),
    # Products
    ("atl-md-prod",         0, 176, 48, 3),
    ("atl-prod-bar",        0, 179, 24, 12),
    ("atl-prod-cat",       24, 179, 24, 12),
    ("atl-cat-tbl",         0, 191, 48, 14),
    # Anomaly
    ("atl-md-anom",         0, 205, 48, 3),
    ("atl-anom-timeline",   0, 208, 24, 12),
    ("atl-anom-table",     24, 208, 24, 12),
    # Coverage
    ("atl-coverage",        0, 220, 48, 22),
]

panels, references = [], []
for i, (vid, x, y, w, h) in enumerate(layout, start=1):
    pid = str(i)
    panels.append({"version": "2.19.5", "gridData": {"x": x, "y": y, "w": w, "h": h, "i": pid},
                   "panelIndex": pid, "embeddableConfig": {}, "panelRefName": f"panel_{i}"})
    references.append({"name": f"panel_{i}", "type": "visualization", "id": vid})

# dashboard-level scope filter: data.atl_integration:atlassian
scope_filter = {
    "meta": {"alias": "atlassian", "disabled": False, "negate": False, "type": "phrase",
             "key": "data.atl_integration", "params": {"query": "atlassian"},
             "indexRefName": "kibanaSavedObjectMeta.searchSourceJSON.filter[0].meta.index"},
    "query": {"match_phrase": {"data.atl_integration": "atlassian"}},
    "$state": {"store": "appState"}}
references.append({"name": "kibanaSavedObjectMeta.searchSourceJSON.filter[0].meta.index",
                   "type": "index-pattern", "id": IDX})

objects.append({
    "id": "atlassian-audit-events-dashboard", "type": "dashboard",
    "attributes": {
        "title": "Atlassian Audit Events",
        "hits": 0,
        "description": "Atlassian Organizations events-stream monitoring (data.atl_integration:atlassian): "
                       "volume & product/category trends, top actions/actors, security detections "
                       "(MFA-disable, privilege grant, impersonation, Guard/Beacon, API tokens), "
                       "authentication, export/DLP correlation, uncatalogued-action canary, and a "
                       "rule/coverage reference. Ruleset 125000-125099.",
        "panelsJSON": json.dumps(panels),
        "optionsJSON": json.dumps({"useMargins": True, "hidePanelTitles": False}),
        "version": 1, "timeRestore": True, "timeTo": "now", "timeFrom": "now-7d",
        "refreshInterval": {"pause": True, "value": 0},
        "kibanaSavedObjectMeta": {"searchSourceJSON": json.dumps(
            {"query": {"query": "", "language": "kuery"}, "filter": [scope_filter]})},
    },
    "references": references,
})

with open("/root/atlassian-dashboards/atlassian.ndjson", "w") as f:
    for o in objects:
        f.write(json.dumps(o) + "\n")
nv = sum(1 for o in objects if o["type"] == "visualization")
print(f"Wrote {len(objects)} saved objects ({nv} visualizations + 1 dashboard), {len(layout)} panels")
