#!/usr/bin/env python3
"""
Atlassian Organizations "Events" API -> Wazuh local JSON ingestion

Polls the Atlassian admin audit events-stream endpoint and appends one JSON
line per event to a local file that Wazuh ingests via a <localfile> block.

  API:    GET https://api.atlassian.com/admin/v1/orgs/{orgId}/events-stream
  Auth:   Authorization: Bearer <api_key>   (org admin API key)
  Docs:   https://developer.atlassian.com/cloud/admin/organization/rest/api-group-events/

Writes JSON lines to:
  /var/ossec/logs/atlassian/atlassian-events.json

State file (persists the pagination cursor for incremental polling):
  /var/ossec/queue/atlassian/atlassian-events-state.json

Config (KEY=VALUE) is read from:
  /var/ossec/etc/atlassian-events.env

Recommended execution:
  sudo -u wazuh /var/ossec/integrations/atlassian_events.py

Design notes
------------
Every emitted event is FLATTENED into collision-safe top-level "atl_*" scalar
fields. The shared wazuh-alerts-* indices reject documents when a field is an
object in one source and a keyword in another (e.g. data.action, data.location).
Atlassian events natively carry action/actor/context/container/location objects,
so nothing is emitted under those reserved names -- only atl_* aliases.
"""

import json
import os
import sys
import time
import tempfile
import urllib.error
import urllib.parse
import urllib.request
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple


# ---------------------------------------------------------------------
# Defaults
# ---------------------------------------------------------------------

DEFAULT_ENV_FILE = "/var/ossec/etc/atlassian-events.env"
DEFAULT_STATE_FILE = "/var/ossec/queue/atlassian/atlassian-events-state.json"
DEFAULT_OUTPUT_FILE = "/var/ossec/logs/atlassian/atlassian-events.json"
DEFAULT_ACTIONS_FILE = "/var/ossec/queue/atlassian/atlassian-event-actions.json"
DEFAULT_ACTIONS_REFRESH_DAYS = 7

DEFAULT_BASE_URL = "https://api.atlassian.com"
DEFAULT_BACKFILL_HOURS = 24
DEFAULT_LIMIT = 500
DEFAULT_MAX_PAGES = 5            # <= 10 req/min/path API rate limit, leave headroom
DEFAULT_HTTP_TIMEOUT = 60
DEFAULT_SLEEP_BETWEEN_PAGES = 1.0

STREAM_KEY = "events"            # single logical stream from events-stream


# ---------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------

def utc_now() -> datetime:
    return datetime.now(timezone.utc)


def to_rfc3339(dt: datetime) -> str:
    return dt.astimezone(timezone.utc).replace(microsecond=0).isoformat().replace("+00:00", "Z")


def to_epoch_millis(dt: datetime) -> int:
    return int(dt.timestamp() * 1000)


def eprint(message: str) -> None:
    print(message, file=sys.stderr)


def parse_bool(value: Optional[str], default: bool = True) -> bool:
    if value is None:
        return default
    return value.strip().lower() in {"1", "yes", "true", "on", "enabled"}


def parse_int(value: Optional[str], default: int, minimum: Optional[int] = None, maximum: Optional[int] = None) -> int:
    try:
        result = int(str(value).strip()) if value is not None else default
    except ValueError:
        result = default

    if minimum is not None:
        result = max(minimum, result)
    if maximum is not None:
        result = min(maximum, result)

    return result


def load_env_file(path: str) -> None:
    """Load simple KEY=VALUE lines into os.environ if not already present."""
    env_path = Path(path)
    if not env_path.exists():
        return

    for raw_line in env_path.read_text(encoding="utf-8").splitlines():
        line = raw_line.strip()
        if not line or line.startswith("#") or "=" not in line:
            continue

        key, value = line.split("=", 1)
        key = key.strip()
        value = value.strip().strip("'").strip('"')

        if key and key not in os.environ:
            os.environ[key] = value


def get_config() -> Dict[str, Any]:
    env_file = os.environ.get("ATLASSIAN_ENV_FILE", DEFAULT_ENV_FILE)
    load_env_file(env_file)

    token = os.environ.get("ATLASSIAN_API_KEY", "").strip()
    token_file = os.environ.get("ATLASSIAN_API_KEY_FILE", "").strip()
    if not token and token_file:
        token = Path(token_file).read_text(encoding="utf-8").strip()
    if token.lower().startswith("bearer "):
        token = token[7:].strip()

    config = {
        "env_file": env_file,
        "org_id": os.environ.get("ATLASSIAN_ORG_ID", "").strip(),
        "token": token,
        "base_url": os.environ.get("ATLASSIAN_BASE_URL", DEFAULT_BASE_URL).rstrip("/"),
        "state_file": os.environ.get("ATLASSIAN_STATE_FILE", DEFAULT_STATE_FILE),
        "output_file": os.environ.get("ATLASSIAN_OUTPUT_FILE", DEFAULT_OUTPUT_FILE),
        "actions_file": os.environ.get("ATLASSIAN_ACTIONS_FILE", DEFAULT_ACTIONS_FILE),
        "actions_refresh_days": parse_int(
            os.environ.get("ATLASSIAN_ACTIONS_REFRESH_DAYS"), DEFAULT_ACTIONS_REFRESH_DAYS, minimum=0, maximum=365,
        ),
        "enrich": parse_bool(os.environ.get("ATLASSIAN_ENRICH_ACTIONS"), default=True),
        "backfill_hours": parse_int(
            os.environ.get("ATLASSIAN_BACKFILL_HOURS"), DEFAULT_BACKFILL_HOURS, minimum=1, maximum=24 * 90,
        ),
        "limit": parse_int(
            os.environ.get("ATLASSIAN_LIMIT"), DEFAULT_LIMIT, minimum=1, maximum=500,
        ),
        "max_pages": parse_int(
            os.environ.get("ATLASSIAN_MAX_PAGES"), DEFAULT_MAX_PAGES, minimum=1, maximum=50,
        ),
        "http_timeout": parse_int(
            os.environ.get("ATLASSIAN_HTTP_TIMEOUT"), DEFAULT_HTTP_TIMEOUT, minimum=5, maximum=300,
        ),
        "sleep_between_pages": float(os.environ.get("ATLASSIAN_SLEEP_BETWEEN_PAGES", DEFAULT_SLEEP_BETWEEN_PAGES)),
        "debug": parse_bool(os.environ.get("ATLASSIAN_DEBUG"), default=False),
    }
    return config


def ensure_paths(state_file: str, output_file: str) -> None:
    Path(state_file).parent.mkdir(parents=True, exist_ok=True)
    Path(output_file).parent.mkdir(parents=True, exist_ok=True)
    Path(state_file).parent.chmod(0o750)
    Path(output_file).parent.chmod(0o750)
    if not Path(output_file).exists():
        Path(output_file).touch(mode=0o640, exist_ok=True)


def load_state(state_file: str) -> Dict[str, Any]:
    path = Path(state_file)
    if not path.exists():
        return {"version": 1, "stream": {}}
    try:
        with path.open("r", encoding="utf-8") as f:
            state = json.load(f)
        if not isinstance(state, dict):
            return {"version": 1, "stream": {}}
        state.setdefault("version", 1)
        state.setdefault("stream", {})
        return state
    except Exception as exc:
        broken = f"{state_file}.broken.{int(time.time())}"
        try:
            path.rename(broken)
        except Exception:
            pass
        eprint(f"Atlassian: state file was unreadable, moved aside if possible: {exc}")
        return {"version": 1, "stream": {}}


def save_state(state_file: str, state: Dict[str, Any]) -> None:
    path = Path(state_file)
    path.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp_name = tempfile.mkstemp(prefix=path.name + ".", suffix=".tmp", dir=str(path.parent), text=True)
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as f:
            json.dump(state, f, separators=(",", ":"), sort_keys=True)
            f.write("\n")
        os.chmod(tmp_name, 0o640)
        os.replace(tmp_name, state_file)
    finally:
        if os.path.exists(tmp_name):
            try:
                os.unlink(tmp_name)
            except OSError:
                pass


def http_get_json(url: str, token: str, timeout: int, debug: bool = False) -> Tuple[int, Dict[str, Any], str]:
    headers = {
        "Authorization": f"Bearer {token}",
        "Accept": "application/json",
        "User-Agent": "wazuh-atlassian-events/1.0",
    }
    if debug:
        eprint(f"Atlassian DEBUG: GET {url}")

    request = urllib.request.Request(url=url, headers=headers, method="GET")
    try:
        with urllib.request.urlopen(request, timeout=timeout) as response:
            raw = response.read().decode("utf-8", errors="replace")
            status = response.getcode()
    except urllib.error.HTTPError as exc:
        raw = exc.read().decode("utf-8", errors="replace")
        status = exc.code
    except urllib.error.URLError as exc:
        raise RuntimeError(f"Network error calling {url}: {exc}") from exc

    if not raw.strip():
        return status, {}, raw
    try:
        parsed = json.loads(raw)
    except json.JSONDecodeError:
        parsed = {"raw_response": raw}
    return status, parsed, raw


def _first(seq: Any) -> Optional[Dict[str, Any]]:
    if isinstance(seq, list) and seq and isinstance(seq[0], dict):
        return seq[0]
    return None


# Map an Atlassian action to a product. Category (groupDisplayNames) is the most
# reliable signal and covers the majority of the ~1600 actions; the action-id
# prefix is a fallback for anything the category does not resolve.
_CATEGORY_PRODUCT_HINTS = [
    ("jira service management", "jsm"),
    ("jsm", "jsm"),
    ("confluence", "confluence"),
    ("bitbucket", "bitbucket"),
    ("compass", "compass"),
    ("loom", "loom"),
    ("guard", "guard"),
    ("rovo", "rovo"),
    ("jira", "jira"),
]
_PREFIX_PRODUCT_HINTS = [
    ("jira_service", "jsm"),
    ("jsm", "jsm"),
    ("confluence", "confluence"),
    ("bitbucket", "bitbucket"),
    ("compass", "compass"),
    ("loom", "loom"),
    ("beacon", "guard"),
    ("guard", "guard"),
    ("rovo", "rovo"),
    ("mcp", "rovo"),
    ("jira", "jira"),
]


def derive_product(action_id: str, category: Optional[str]) -> Optional[str]:
    cat = (category or "").lower()
    for needle, product in _CATEGORY_PRODUCT_HINTS:
        if needle in cat:
            return product
    aid = (action_id or "").lower()
    for prefix, product in _PREFIX_PRODUCT_HINTS:
        if aid.startswith(prefix):
            return product
    return None


def load_or_fetch_actions(config: Dict[str, Any]) -> Dict[str, Dict[str, str]]:
    """
    Return {action_id: {"category": <str>, "display": <str>}} for the tenant.

    Cached to config['actions_file'] and refreshed at most every
    actions_refresh_days. On fetch failure with no cache, returns {} so the
    "unknown action" canary stays disabled (avoids false-positive storms).
    """
    if not config.get("enrich"):
        return {}

    cache_path = Path(config["actions_file"])
    fresh = False
    if cache_path.exists():
        try:
            age_days = (time.time() - cache_path.stat().st_mtime) / 86400.0
            fresh = age_days < config["actions_refresh_days"]
        except OSError:
            fresh = False

    body: Optional[Dict[str, Any]] = None
    if not fresh:
        url = f"{config['base_url']}/admin/v1/orgs/{config['org_id']}/event-actions"
        try:
            status, fetched, raw = http_get_json(url, config["token"], config["http_timeout"], config["debug"])
            if status == 200 and isinstance(fetched.get("data"), list):
                body = fetched
                save_state(str(cache_path), fetched)  # atomic tmp+replace, 0640
                if config["debug"]:
                    eprint(f"Atlassian DEBUG: refreshed event-actions cache ({len(fetched['data'])} actions)")
            else:
                eprint(f"Atlassian: could not refresh event-actions (HTTP {status}); using cache if present.")
        except Exception as exc:
            eprint(f"Atlassian: event-actions fetch error: {exc}; using cache if present.")

    if body is None and cache_path.exists():
        try:
            body = json.loads(cache_path.read_text(encoding="utf-8"))
        except Exception as exc:
            eprint(f"Atlassian: event-actions cache unreadable: {exc}")
            body = None

    actions: Dict[str, Dict[str, str]] = {}
    if isinstance(body, dict):
        for entry in body.get("data", []) or []:
            if not isinstance(entry, dict):
                continue
            aid = entry.get("id")
            if not aid:
                continue
            attrs = entry.get("attributes") or {}
            groups = attrs.get("groupDisplayNames") or []
            category = groups[0] if isinstance(groups, list) and groups else ""
            actions[aid] = {
                "category": str(category),
                "display": str(attrs.get("displayName") or ""),
            }
    return actions


def flatten_event(item: Dict[str, Any], actions: Optional[Dict[str, Dict[str, str]]] = None) -> Dict[str, Any]:
    """
    Convert a raw Atlassian event into a flat, collision-safe atl_* record.
    Nothing is emitted under reserved names (action/location/actor/context...).
    """
    out: Dict[str, Any] = {
        "atl_integration": "atlassian",
        "atl_event_type": STREAM_KEY,
        "atl_ingested_at": to_rfc3339(utc_now()),
    }

    ev_id = item.get("id")
    if ev_id:
        out["atl_event_id"] = ev_id

    attrs = item.get("attributes") or {}
    if isinstance(attrs, dict):
        if attrs.get("time"):
            out["atl_event_time"] = attrs["time"]
        if attrs.get("processedAt"):
            out["atl_processed_at"] = attrs["processedAt"]
        if attrs.get("action"):
            out["atl_action"] = attrs["action"]

        actor = attrs.get("actor")
        if isinstance(actor, dict):
            if actor.get("id"):
                out["atl_actor_id"] = actor["id"]
            if actor.get("name"):
                out["atl_actor_name"] = actor["name"]
            if actor.get("email"):
                out["atl_actor_email"] = actor["email"]

        # context / container are arrays of objects: keep a joined list of types
        # plus the primary (first) entry's identifying fields.
        context = attrs.get("context")
        if isinstance(context, list) and context:
            ctx_types = sorted({c.get("type") for c in context if isinstance(c, dict) and c.get("type")})
            if ctx_types:
                out["atl_context_types"] = ",".join(ctx_types)
            primary_ctx = _first(context)
            if primary_ctx:
                if primary_ctx.get("type"):
                    out["atl_context_type"] = primary_ctx["type"]
                if primary_ctx.get("id"):
                    out["atl_context_id"] = primary_ctx["id"]

        container = attrs.get("container")
        if isinstance(container, list) and container:
            cont_types = sorted({c.get("type") for c in container if isinstance(c, dict) and c.get("type")})
            if cont_types:
                out["atl_container_types"] = ",".join(cont_types)
            for c in container:
                if not isinstance(c, dict):
                    continue
                cattrs = c.get("attributes") or {}
                if isinstance(cattrs, dict):
                    if cattrs.get("siteName") and "atl_site_name" not in out:
                        out["atl_site_name"] = cattrs["siteName"]
                    if cattrs.get("siteHostName") and "atl_site_host" not in out:
                        out["atl_site_host"] = cattrs["siteHostName"]
            primary_cont = _first(container)
            if primary_cont and primary_cont.get("type"):
                out["atl_container_type"] = primary_cont["type"]

        # location (present on some events, e.g. logins) -> flat scalars only
        location = attrs.get("location")
        if isinstance(location, dict):
            if location.get("ip"):
                out["atl_src_ip"] = location["ip"]
            if location.get("city"):
                out["atl_location_city"] = location["city"]
            if location.get("countryName"):
                out["atl_location_country"] = location["countryName"]
            if location.get("regionName"):
                out["atl_location_region"] = location["regionName"]

    message = item.get("message")
    if isinstance(message, dict) and message.get("content"):
        out["atl_message"] = message["content"]

    # Enrichment from the /event-actions catalog. Only emit atl_action_known
    # when we actually have a populated catalog, so a fetch failure can never
    # mass-flag every event as unknown.
    action_id = out.get("atl_action")
    if action_id and isinstance(actions, dict) and actions:
        meta = actions.get(action_id)
        if meta:
            out["atl_action_known"] = "true"
            if meta.get("category"):
                out["atl_action_category"] = meta["category"]
            if meta.get("display"):
                out["atl_action_display"] = meta["display"]
            product = derive_product(action_id, meta.get("category"))
        else:
            out["atl_action_known"] = "false"
            product = derive_product(action_id, None)
        if product:
            out["atl_product"] = product

    return out


def event_sort_time(item: Dict[str, Any]) -> Optional[str]:
    attrs = item.get("attributes") or {}
    if isinstance(attrs, dict):
        t = attrs.get("time")
        if isinstance(t, str) and t:
            return t
    return None


def emit_event(output_file: str, item: Dict[str, Any], actions: Optional[Dict[str, Dict[str, str]]] = None) -> None:
    record = flatten_event(item, actions)
    with open(output_file, "a", encoding="utf-8") as f:
        f.write(json.dumps(record, separators=(",", ":"), ensure_ascii=False) + "\n")


def build_first_url(config: Dict[str, Any]) -> str:
    from_ms = to_epoch_millis(utc_now() - timedelta(hours=config["backfill_hours"]))
    params = {
        "from": str(from_ms),
        "limit": str(config["limit"]),
        "sortOrder": "asc",
    }
    return (
        f"{config['base_url']}/admin/v1/orgs/{config['org_id']}/events-stream"
        f"?{urllib.parse.urlencode(params)}"
    )


def poll(config: Dict[str, Any], state: Dict[str, Any]) -> int:
    stream_state = state.setdefault("stream", {})
    actions = load_or_fetch_actions(config)
    if config["debug"]:
        eprint(f"Atlassian DEBUG: enrichment catalog size={len(actions)}")
    total = 0
    pages = 0

    # Resume from persisted cursor URL (links.next) if we have one; otherwise
    # start a time-bounded backfill.
    next_url = stream_state.get("next_url")
    url = next_url if next_url else build_first_url(config)

    while pages < config["max_pages"] and url:
        pages += 1
        status, body, raw = http_get_json(url, config["token"], config["http_timeout"], config["debug"])

        if status == 401:
            eprint("Atlassian: HTTP 401 Unauthorized. Check ATLASSIAN_API_KEY and org admin API key scope (read:events:admin).")
            eprint(raw)
            break
        if status == 403:
            eprint("Atlassian: HTTP 403 Forbidden. The API key lacks access to org events.")
            eprint(raw)
            break
        if status == 400:
            eprint("Atlassian: HTTP 400 Bad Request.")
            eprint(f"Atlassian: URL={url}")
            eprint(raw)
            # A bad persisted cursor should not wedge us forever: drop it.
            if next_url and pages == 1:
                eprint("Atlassian: dropping persisted cursor and restarting from backfill window next run.")
                stream_state.pop("next_url", None)
                save_state(config["state_file"], state)
            break
        if status == 429:
            eprint("Atlassian: HTTP 429 rate limited. Stopping this run; will resume next interval.")
            break
        if status < 200 or status >= 300:
            eprint(f"Atlassian: HTTP {status}: {raw}")
            break

        data = body.get("data", [])
        if not isinstance(data, list):
            eprint(f"Atlassian: unexpected response, missing data array: {raw[:500]}")
            break

        for item in data:
            if isinstance(item, dict):
                emit_event(config["output_file"], item, actions)
                total += 1

        # events-stream returns links.next (full URL) and meta.next (cursor token).
        links = body.get("links") or {}
        new_next = links.get("next") if isinstance(links, dict) else None

        if new_next:
            stream_state["next_url"] = new_next
        stream_state["last_success_at"] = to_rfc3339(utc_now())
        stream_state["last_items_count"] = len(data)
        last_ts = None
        for item in data:
            if isinstance(item, dict):
                ts = event_sort_time(item)
                if ts:
                    last_ts = ts
        if last_ts:
            stream_state["last_event_time"] = last_ts
        save_state(config["state_file"], state)

        if config["debug"]:
            eprint(f"Atlassian DEBUG: page={pages} items={len(data)} has_next={bool(new_next)}")

        # Empty page => caught up. Keep the cursor for next run and stop.
        if not data:
            break
        # If the server did not advance the cursor, stop to avoid a loop.
        if not new_next or new_next == next_url:
            break

        next_url = new_next
        url = new_next
        time.sleep(config["sleep_between_pages"])

    return total


def main() -> int:
    config = get_config()

    if not config["org_id"]:
        eprint(f"Atlassian: missing ATLASSIAN_ORG_ID in {config['env_file']}.")
        return 2
    if not config["token"]:
        eprint(f"Atlassian: missing ATLASSIAN_API_KEY in {config['env_file']} (or ATLASSIAN_API_KEY_FILE).")
        return 2

    ensure_paths(config["state_file"], config["output_file"])
    state = load_state(config["state_file"])

    try:
        total = poll(config, state)
    except Exception as exc:
        eprint(f"Atlassian: unhandled error: {exc}")
        return 1

    if config["debug"]:
        eprint(f"Atlassian DEBUG: emitted_total={total}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
