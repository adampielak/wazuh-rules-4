#!/var/ossec/framework/python/bin/python3
#
# new_agent_detector.py
# Alerts when an agent ID appears in the Wazuh manager's agent list that this
# script has not seen before - i.e. a newly registered agent. State is a SET
# of known agent IDs (not a high-water mark), so a reused / recycled agent ID
# is still caught as new. First run seeds the set silently: installing the
# detector must not alert on all existing agents.
#
# Rewrite of github.com/wazuh/integrations/integrations/detect_new_agents:
# stdlib only (no requests), credentials from an env file (never inlined),
# id-set state (not max-id heuristic).
#
# Usage: new_agent_detector.py

import base64
import json
import logging
import os
import ssl
import sys
import urllib.error
import urllib.request
from datetime import datetime, timezone

API_URL = os.environ.get("NAD_API_URL", "https://127.0.0.1:55000")
API_USER = os.environ.get("NAD_API_USER", "wazuh")
API_PASSWORD = os.environ.get("NAD_API_PASSWORD", "CHANGE_ME")

STATE_FILE = os.environ.get("NAD_STATE_FILE", "/var/ossec/var/run/known_agents.json")
OUTPUT_LOG = os.environ.get("NAD_OUTPUT_LOG", "/var/ossec/logs/new_agents.json")
SCRIPT_LOG = os.environ.get("NAD_SCRIPT_LOG", "/var/ossec/logs/new_agent_detector.log")

VERIFY_SSL = os.environ.get("NAD_VERIFY_SSL", "no").lower() in ("yes", "true", "1")
PAGE_SIZE = 500
HTTP_TIMEOUT = 30

_LOG_ARGS = {"format": "%(asctime)s %(levelname)s %(message)s",
             "datefmt": "%Y-%m-%dT%H:%M:%S", "level": logging.INFO}
try:
    logging.basicConfig(filename=SCRIPT_LOG, filemode="a", **_LOG_ARGS)
except OSError:
    logging.basicConfig(stream=sys.stderr, **_LOG_ARGS)

SSL_CONTEXT = ssl.create_default_context()
if not VERIFY_SSL:
    SSL_CONTEXT.check_hostname = False
    SSL_CONTEXT.verify_mode = ssl.CERT_NONE


def http_json(url, method="GET", token=None, basic=None):
    req = urllib.request.Request(url, method=method)
    req.add_header("Content-Type", "application/json")
    if token:
        req.add_header("Authorization", f"Bearer {token}")
    if basic:
        raw = base64.b64encode(f"{basic[0]}:{basic[1]}".encode()).decode()
        req.add_header("Authorization", f"Basic {raw}")
    with urllib.request.urlopen(req, timeout=HTTP_TIMEOUT, context=SSL_CONTEXT) as resp:
        return json.loads(resp.read().decode())


def get_token():
    url = f"{API_URL}/security/user/authenticate"
    return http_json(url, method="POST", basic=(API_USER, API_PASSWORD))["data"]["token"]


def fetch_agents(token):
    agents, offset = [], 0
    fields = "id,name,ip,registerIP,dateAdd,node_name,os.name,os.version,os.platform,status"
    while True:
        url = (f"{API_URL}/agents?limit={PAGE_SIZE}&offset={offset}"
               f"&sort=%2Bid&select={fields}")
        data = http_json(url, token=token).get("data", {})
        agents.extend(a for a in data.get("affected_items", []) if a.get("id") != "000")
        offset += PAGE_SIZE
        if offset >= data.get("total_affected_items", 0):
            break
    return agents


def load_known():
    try:
        with open(STATE_FILE) as f:
            return set(json.load(f).get("known_ids", []))
    except FileNotFoundError:
        return None            # signal: first run, seed silently
    except (OSError, ValueError) as err:
        logging.error("Could not read state '%s': %s. Treating as first run.", STATE_FILE, err)
        return None


def save_known(ids):
    tmp = f"{STATE_FILE}.tmp"
    with open(tmp, "w") as f:
        json.dump({"known_ids": sorted(ids),
                   "updated": datetime.now(timezone.utc).isoformat()}, f, indent=2)
    os.replace(tmp, STATE_FILE)


def build_record(agent):
    os_info = agent.get("os", {}) or {}
    return {
        "integration": "new-agent-detector",
        "seen": datetime.now(timezone.utc).isoformat(),
        "agent_id": agent.get("id"),
        "agent_name": agent.get("name", "unknown"),
        "agent_ip": agent.get("ip", "unknown"),
        "register_ip": agent.get("registerIP", "unknown"),
        "date_add": agent.get("dateAdd", "unknown"),
        "node_name": agent.get("node_name", "unknown"),
        "agent_status": agent.get("status", "unknown"),
        "os_name": os_info.get("name", ""),
        "os_version": os_info.get("version", ""),
        "os_platform": os_info.get("platform", ""),
        "message": (f"Agent {agent.get('name', 'unknown')} (ID {agent.get('id')}) "
                    f"registered from {agent.get('registerIP', 'unknown')} "
                    f"on node {agent.get('node_name', 'unknown')}."),
    }


def append_records(records):
    with open(OUTPUT_LOG, "a") as f:
        for r in records:
            f.write(json.dumps(r, ensure_ascii=False) + "\n")


def main():
    try:
        token = get_token()
        agents = fetch_agents(token)
    except (urllib.error.URLError, OSError, KeyError, ValueError) as err:
        logging.error("Wazuh API query failed: %s", err)
        sys.exit(1)

    if not agents:
        logging.error("Agent list came back empty - refusing to touch state.")
        sys.exit(1)

    current_ids = {a["id"] for a in agents}
    known = load_known()

    if known is None:
        save_known(current_ids)
        logging.info("First run: seeded %d known agent IDs, no alerts.", len(current_ids))
        print(f"First run: seeded {len(current_ids)} known agent IDs.")
        return

    new_ids = current_ids - known
    if new_ids:
        records = [build_record(a) for a in agents if a["id"] in new_ids]
        append_records(records)
        for r in records:
            logging.info("New agent: ID %s name %s registerIP %s",
                         r["agent_id"], r["agent_name"], r["register_ip"])

    # Replace, not union: an ID whose agent was removed has to leave the set, or
    # its later reuse would not read as new.
    save_known(current_ids)

    logging.info("Checked %d agents: %d new.", len(agents), len(new_ids))
    print(f"Checked {len(agents)} agents: {len(new_ids)} new "
          f"({len(new_ids)} record(s) written to {OUTPUT_LOG}).")


if __name__ == "__main__":
    main()
