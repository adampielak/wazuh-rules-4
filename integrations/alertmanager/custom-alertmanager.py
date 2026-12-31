#!/var/ossec/framework/python/bin/python3
"""
Wazuh custom integration: push alerts to Prometheus Alertmanager.

Invoked by Wazuh integrator as:
    custom-alertmanager <alert_file_path> <api_key> <hook_url>

argv[1] = path to a JSON file containing exactly one Wazuh alert
argv[2] = api_key (unused by this integration — Alertmanager has no auth here)
argv[3] = hook_url, e.g. http://alertmanager.example.com:9093/api/v2/alerts

Keyed on <level> in ossec.conf, NOT <rule_id> — Wazuh 4.14.6 upstream bug
#35834 means rule_id-keyed integrations silently do not fire on chained
(if_sid) rules. Per-rule_id routing is done inside Alertmanager instead
(route.group_by / route.routes.match), not here.

stdlib only — Wazuh integrations run under /var/ossec/framework/python and
external dependencies are not guaranteed to be present.
"""

import json
import re
import sqlite3
import sys
import urllib.request
from datetime import datetime, timedelta, timezone

LOG_FILE = "/var/ossec/logs/integrations.log"
GLOBAL_DB = "/var/ossec/queue/db/global.db"

# Wazuh alerts are point-in-time events, not self-resolving states (unlike
# Prometheus alerts). Without an explicit endsAt, Alertmanager defaults to
# startsAt + global.resolve_timeout (5m here) — that works by accident and
# silently changes if resolve_timeout is ever retuned. Decouple alert
# lifetime from that global setting with an explicit TTL.
ALERT_TTL_HOURS = 6


def log_error(msg):
    """Append a timestamped error line to integrations.log. Never raises."""
    try:
        with open(LOG_FILE, "a") as f:
            f.write("%s custom-alertmanager: %s\n" % (
                datetime.now(timezone.utc).isoformat(), msg))
    except Exception:
        pass


def severity_from_level(level):
    if level >= 13:
        return "critical"
    if level >= 10:
        return "high"
    if level >= 7:
        return "warning"
    return "info"


def sanitize_alertname(text):
    """Collapse whitespace; keep it simple so Alertmanager doesn't choke."""
    if not text:
        return ""
    return re.sub(r"\s+", " ", text).strip()


def first_present(data, paths):
    """Return the first non-empty value found by walking a list of dotted paths."""
    for path in paths:
        cur = data
        try:
            for part in path.split("."):
                cur = cur[part]
            if cur not in (None, ""):
                return cur
        except (KeyError, TypeError, IndexError):
            continue
    return None


def parse_timestamp(raw):
    """Parse a Wazuh alert timestamp into an aware UTC datetime.

    Wazuh emits ISO8601 with a bare offset, e.g. "2026-07-11T13:34:08.123+0000"
    (no colon in the offset) — datetime.fromisoformat() rejects that on
    Python versions before 3.11. Normalize by inserting the colon. Falls back
    to now(UTC) on missing field, bad format, or any parse error, so a
    malformed timestamp never breaks alert delivery.
    """
    if not raw:
        return datetime.now(timezone.utc)
    try:
        normalized = re.sub(r"([+-]\d{2})(\d{2})$", r"\1:\2", raw)
        dt = datetime.fromisoformat(normalized)
        if dt.tzinfo is None:
            dt = dt.replace(tzinfo=timezone.utc)
        return dt.astimezone(timezone.utc)
    except (ValueError, TypeError):
        return datetime.now(timezone.utc)


def agent_groups(agent_id):
    """Look up the agent's Wazuh groups from the local global.db (read-only).

    Returns a comma-separated string, or '' on any failure — never raises,
    never blocks the alert. Deliberately NOT an API call: this runs per-alert.
    """
    if not agent_id:
        return ""
    try:
        aid = int(agent_id)
    except (TypeError, ValueError):
        return ""

    try:
        con = sqlite3.connect("file:%s?mode=ro" % GLOBAL_DB, uri=True, timeout=2)
        try:
            cur = con.execute("SELECT `group` FROM agent WHERE id=?", (aid,))
            row = cur.fetchone()
            return row[0] if row and row[0] else ""
        finally:
            con.close()
    except Exception as e:
        log_error("agent_groups lookup failed for agent_id=%s: %s" % (agent_id, e))
        return ""


def build_alert(alert):
    rule = alert.get("rule", {}) or {}
    agent = alert.get("agent", {}) or {}
    data = alert.get("data", {}) or {}

    level = rule.get("level", 0)
    try:
        level = int(level)
    except (TypeError, ValueError):
        level = 0

    labels = {}

    def add_label(key, value):
        if value is None:
            return
        value = str(value).strip()
        if value == "":
            return
        labels[key] = value

    add_label("alertname", sanitize_alertname(rule.get("description")))
    add_label("rule_id", rule.get("id"))
    add_label("level", level)
    add_label("severity", severity_from_level(level))
    add_label("agent_name", agent.get("name"))
    add_label("agent_id", agent.get("id"))
    add_label("srcip", first_present(alert, ["data.srcip", "data.src_ip", "data.source.ip"]))
    add_label("location", alert.get("location"))
    add_label("source", "wazuh")
    add_label("rule_groups", ",".join(rule.get("groups") or []))
    add_label("agent_groups", agent_groups(agent.get("id")))

    annotations = {}

    def add_annotation(key, value):
        if value is None:
            return
        value = str(value).strip()
        if value == "":
            return
        annotations[key] = value

    add_annotation("description", rule.get("description"))

    full_log = alert.get("full_log")
    if full_log:
        add_annotation("full_log", str(full_log)[:2000])

    agent_ip = first_present(alert, ["agent.ip", "data.srcip"])
    add_annotation("agent_ip", agent_ip)

    mitre = rule.get("mitre")
    if mitre:
        ids = mitre.get("id", []) if isinstance(mitre, dict) else []
        techniques = mitre.get("technique", []) if isinstance(mitre, dict) else []
        combined = ", ".join(filter(None, list(ids) + list(techniques)))
        add_annotation("mitre", combined)

    starts_at = parse_timestamp(alert.get("timestamp"))
    ends_at = starts_at + timedelta(hours=ALERT_TTL_HOURS)

    return {
        "labels": labels,
        "annotations": annotations,
        "startsAt": starts_at.isoformat(timespec="seconds"),
        "endsAt": ends_at.isoformat(timespec="seconds"),
    }


def main():
    if len(sys.argv) < 4:
        log_error("missing arguments: expected <alert_file> <api_key> <hook_url>")
        return

    alert_file_path = sys.argv[1]
    hook_url = sys.argv[3]

    try:
        with open(alert_file_path, "r") as f:
            alert = json.load(f)
    except Exception as e:
        log_error("failed to read/parse alert file %s: %s" % (alert_file_path, e))
        return

    try:
        payload = [build_alert(alert)]
        body = json.dumps(payload).encode("utf-8")
        req = urllib.request.Request(
            hook_url,
            data=body,
            headers={"Content-Type": "application/json"},
            method="POST",
        )
        with urllib.request.urlopen(req, timeout=10) as resp:
            status = getattr(resp, "status", resp.getcode())
            if not (200 <= status < 300):
                log_error("non-2xx response from %s: %s" % (hook_url, status))
    except Exception as e:
        log_error("failed to POST alert to %s: %s" % (hook_url, e))
        return


if __name__ == "__main__":
    main()
