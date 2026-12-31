#!/var/ossec/framework/python/bin/python3
# Wazuh-MISP integration - IOC enrichment via MISP REST API
# Fail-open: the original alert is never altered or dropped.
# Sends enriched events back to Wazuh manager via Unix socket
import sys
import os
import json
import time
import ipaddress
import re
import random
import fcntl
from socket import socket, AF_UNIX, SOCK_DGRAM

# requests is imported on first HTTP use only: the import costs about 0.9 s on a loaded
# manager, and most invocations end without a request (no IOC, or a cache hit). integratord
# waits for each script, so this cost delayed every later integration on the node.
requests = None

def _load_requests():
    global requests
    if requests is None:
        import requests as _requests
        from requests.packages.urllib3.exceptions import InsecureRequestWarning
        _requests.packages.urllib3.disable_warnings(InsecureRequestWarning)
        requests = _requests

WAZUH_PATH = os.path.dirname(os.path.dirname(os.path.realpath(__file__)))
SOCKET_ADDR = f"{WAZUH_PATH}/queue/sockets/queue"
LOG_FILE = f"{WAZUH_PATH}/logs/integrations.log"
# integratord passes <hook_url> as the third argument; MISP_URL is used for manual runs.
MISP_URL = (sys.argv[3] if len(sys.argv) > 3 and sys.argv[3].startswith("http")
            else os.environ.get("MISP_URL", "https://misp.example.com")).rstrip("/")
KEY_FILE = os.path.join(os.path.dirname(os.path.realpath(__file__)), "misp.key")

def load_key():
    try:
        with open(KEY_FILE) as f:
            return f.read().strip()
    except OSError:
        return os.environ.get("MISP_KEY", "")

MISP_KEY = load_key()
MISP_HEADERS = {
    "Authorization": MISP_KEY,
    "Accept": "application/json",
    "Content-Type": "application/json",
}
now = time.strftime("%Y-%m-%d %H:%M:%S")

# Public DNS resolvers and public NTP servers to skip (avoid false positive query loop)
PUBLIC_IP_WHITELIST = {
    "1.1.1.1", "1.0.0.1",
    "8.8.8.8", "8.8.4.4",
    "9.9.9.9",
    "208.67.222.222", "208.67.220.220",  # OpenDNS
}

# Protected address space (canonical prefix file next to this script).
# Fail-closed: if it cannot be loaded every IP hit is reported as protected (alert stays, no ar_block).
sys.path.insert(0, os.path.dirname(os.path.realpath(__file__)))
try:
    from protected_prefixes import load as load_prefixes, is_protected
    PROTECTED = load_prefixes(os.path.join(os.path.dirname(os.path.realpath(__file__)), "protected-prefixes.txt"))
except (ImportError, OSError, ValueError):
    PROTECTED = None

def ip_protected(ip):
    return PROTECTED is None or is_protected(ip, PROTECTED)

def log(msg):
    try:
        with open(LOG_FILE, "a") as f:
            f.write(f"{now} custom-misp: {msg}\n")
    except Exception:
        pass

def send_event(msg, agent=None):
    if not agent or agent.get("id") == "000":
        string = f"1:misp:{json.dumps(msg)}"
    else:
        agent_id = agent.get("id", "000")
        agent_name = agent.get("name", "unknown")
        agent_ip = agent.get("ip", "any")
        string = f"1:[{agent_id}] ({agent_name}) {agent_ip}->misp:{json.dumps(msg)}"
    try:
        sock = socket(AF_UNIX, SOCK_DGRAM)
        sock.connect(SOCKET_ADDR)
        sock.send(string.encode())
        sock.close()
    except Exception as e:
        log(f"send_event error: {e}")

# Flat-file negative cache, TTL 3600s. Stops a chatty rule (e.g. sFlow
# egress) from re-querying MISP for the same value every minute. Upgrade to redis
# only if the cache file contention shows up in integrations.log.
CACHE_FILE = f"{WAZUH_PATH}/logs/misp_ioc_cache.json"
CACHE_TTL = 3600

def _cache_load():
    try:
        with open(CACHE_FILE) as f:
            return json.load(f)
    except Exception:
        return {}

def _cache_get(value):
    ent = _cache_load().get(value)
    if ent and (time.time() - ent["t"]) < CACHE_TTL:
        return ent["hits"]
    return None

def _cache_put(value, hits):
    c = _cache_load()
    now_ts = time.time()
    c = {k: v for k, v in c.items() if (now_ts - v["t"]) < CACHE_TTL}
    c[value] = {"t": now_ts, "hits": hits}
    try:
        tmp = f"{CACHE_FILE}.{os.getpid()}"
        with open(tmp, "w") as f:
            json.dump(c, f)
        os.replace(tmp, CACHE_FILE)
    except Exception as e:
        log(f"cache write error: {e}")

def misp_search(value, ioc_type="any", deadline=None):
    """Search MISP for IOC (IP exact + CIDR, hash, domain, URL). Returns (status, hits)."""
    cached = _cache_get(value)
    if cached is not None:
        return ("MATCH" if cached else "NO_MATCH"), cached
    payload = {
        "returnFormat": "json",
        "value": value,
        "limit": 5,
        # False: MISP's default warninglists mark Tor-exit / known-scanner IPs
        # as "known infra" and enforceWarninglist=True suppresses THOSE exact
        # hits (for example a Tor exit listed in the IPsum feed,
        # returns 0 attributes with True, the real IPsum hit with False) -
        # the opposite of what reputation lookups need. PUBLIC_IP_WHITELIST
        # above already covers the real false-positive case (public resolvers).
        "enforceWarninglist": False,
        "includeEventTags": True,
        "includeContext": True,
        # Skip the daily "Wazuh detections" events that custom-wazuh-to-misp
        # writes from these same alerts (event tag source:wazuh): without this
        # an address matches its own earlier detections and those hits fill
        # the 5-result limit ahead of independent feed hits.
        "tags": ["!source:wazuh"],
    }
    # For IPs also search CIDR ranges
    if ioc_type == "ip":
        payload["type"] = ["ip-dst", "ip-src", "ip-dst|port", "ip-src|port",
                           "domain|ip", "ip-dst/32", "ip-src/32"]
        payload["cidr"] = True
    elif ioc_type == "sha256":
        payload["type"] = ["sha256", "filename|sha256", "sha256|ssdeep"]
    elif ioc_type == "md5":
        payload["type"] = ["md5", "filename|md5"]
    elif ioc_type == "sha1":
        payload["type"] = ["sha1", "filename|sha1"]
    elif ioc_type == "domain":
        payload["type"] = ["domain", "hostname", "domain|ip"]
    elif ioc_type == "url":
        payload["type"] = ["url", "uri"]
    status, hits = lookup(payload, ioc_type, deadline)
    if status == "MATCH" or status == "NO_MATCH":
        _cache_put(value, hits)
    return status, hits

# --- Resilience layer -------------------------------------------------------
# One deadline per alert is shared by every lookup (and every retry) of that alert.
# Transient failures (connection, 429, 502, 503, 504) are retried with exponential
# backoff and jitter; timeouts, other 5xx and malformed replies are not retried but
# still count against the circuit breaker; other 4xx are permanent (no retry, and
# the server is reachable, so they do not trip the breaker).
# Breaker state, a per-node concurrency limit and metrics live in small flock-guarded
# files, because integratord starts one process per alert.
ALERT_DEADLINE_S = 8.0
REQ_TIMEOUT_S = 5.0
MIN_ATTEMPT_S = 0.5
MAX_ATTEMPTS = 3
BACKOFF_BASE_S = 0.25
BACKOFF_CAP_S = 1.0
RETRY_AFTER_CAP_S = 2.0
RETRYABLE_STATUS = {429, 502, 503, 504}
FAIL_THRESHOLD = 5
OPEN_S = 30.0
PROBE_TTL_S = 10.0
MAX_PARALLEL = 4
SLOT_WAIT_S = 2.0
LAT_BUCKETS_MS = (100, 250, 500, 1000, 2500, 5000, 8000)

STATE_FILE = f"{WAZUH_PATH}/logs/misp_state.json"
LOCK_FILE = f"{WAZUH_PATH}/logs/misp_state.lock"
SLOT_PREFIX = f"{WAZUH_PATH}/logs/misp_slot"
PROM_FILE = f"{WAZUH_PATH}/logs/misp_integration.prom"

_mono = time.monotonic
_wall = time.time
_sleep = time.sleep

def _blank_state():
    return {
        "breaker": {"state": "CLOSED", "fails": 0, "opened_at": 0.0, "probe_at": 0.0},
        "metrics": {"lookups": {}, "errors": {}, "lat_sum_ms": 0, "lat_count": 0,
                    "lat_buckets": {}, "trans": {}, "last_ok": 0.0},
    }

def _state_update(fn):
    """Run fn(state) under an exclusive lock and persist it. Returns fn's result, None if state is unusable (fail-open)."""
    try:
        with open(LOCK_FILE, "a+") as lk:
            t_end = _mono() + 0.5
            while True:
                try:
                    fcntl.flock(lk, fcntl.LOCK_EX | fcntl.LOCK_NB)
                    break
                except BlockingIOError:
                    if _mono() >= t_end:
                        return None
                    _sleep(0.01)
            try:
                with open(STATE_FILE) as f:
                    st = json.load(f)
                st["breaker"]["state"], st["metrics"]["lookups"]
            except Exception:
                st = _blank_state()
            res = fn(st)
            tmp = f"{STATE_FILE}.{os.getpid()}"
            with open(tmp, "w") as f:
                json.dump(st, f)
            os.replace(tmp, STATE_FILE)
            _write_prom(st)
            return res
    except Exception as e:
        log(f"state error: {e}")
        return None

BREAKER_CODE = {"CLOSED": 0, "HALF_OPEN": 1, "OPEN": 2}

def _write_prom(st):
    m, b = st["metrics"], st["breaker"]
    out = ["# TYPE wazuh_custom_misp_lookups_total counter"]
    out += [f'wazuh_custom_misp_lookups_total{{status="{k}"}} {v}' for k, v in sorted(m["lookups"].items())]
    out.append("# TYPE wazuh_custom_misp_errors_total counter")
    out += [f'wazuh_custom_misp_errors_total{{reason="{k}"}} {v}' for k, v in sorted(m["errors"].items())]
    out.append("# TYPE wazuh_custom_misp_lookup_duration_ms histogram")
    cum = 0
    for le in LAT_BUCKETS_MS:
        cum += m["lat_buckets"].get(str(le), 0)
        out.append(f'wazuh_custom_misp_lookup_duration_ms_bucket{{le="{le}"}} {cum}')
    out.append(f'wazuh_custom_misp_lookup_duration_ms_bucket{{le="+Inf"}} {m["lat_count"]}')
    out.append(f'wazuh_custom_misp_lookup_duration_ms_sum {m["lat_sum_ms"]}')
    out.append(f'wazuh_custom_misp_lookup_duration_ms_count {m["lat_count"]}')
    out.append("# TYPE wazuh_custom_misp_breaker_state gauge")
    out.append(f'wazuh_custom_misp_breaker_state {BREAKER_CODE[b["state"]]}')
    out.append("# TYPE wazuh_custom_misp_breaker_transitions_total counter")
    out += [f'wazuh_custom_misp_breaker_transitions_total{{to="{k}"}} {v}' for k, v in sorted(m["trans"].items())]
    out.append(f'wazuh_custom_misp_last_success_timestamp_seconds {int(m["last_ok"])}')
    tmp = f"{PROM_FILE}.{os.getpid()}"
    with open(tmp, "w") as f:
        f.write("\n".join(out) + "\n")
    os.chmod(tmp, 0o644)
    os.replace(tmp, PROM_FILE)

def _trans(st, to):
    st["breaker"]["state"] = to
    st["metrics"]["trans"][to] = st["metrics"]["trans"].get(to, 0) + 1

def _breaker_gate():
    """Return (allowed, is_probe, state). OPEN blocks until OPEN_S passed, then one probe at a time (HALF_OPEN)."""
    def f(st):
        b, t = st["breaker"], _wall()
        if b["state"] == "CLOSED":
            return True, False, "CLOSED"
        if b["state"] == "OPEN":
            if t - b["opened_at"] < OPEN_S:
                return False, False, "OPEN"
            _trans(st, "HALF_OPEN")
            b["probe_at"] = t
            return True, True, "HALF_OPEN"
        if t - b["probe_at"] < PROBE_TTL_S:
            return False, False, "HALF_OPEN"
        b["probe_at"] = t
        return True, True, "HALF_OPEN"
    return _state_update(f) or (True, False, "CLOSED")

def _record(outcome, status, reason, ms):
    """outcome: ok (server reachable) | fail (transient) | local (no request made, breaker untouched)."""
    def f(st):
        b, m, t = st["breaker"], st["metrics"], _wall()
        m["lookups"][status] = m["lookups"].get(status, 0) + 1
        if reason:
            m["errors"][reason] = m["errors"].get(reason, 0) + 1
        if outcome != "local":
            m["lat_sum_ms"] += ms
            m["lat_count"] += 1
            for le in LAT_BUCKETS_MS:
                if ms <= le:
                    m["lat_buckets"][str(le)] = m["lat_buckets"].get(str(le), 0) + 1
                    break
        if outcome == "ok":
            b["fails"] = 0
            if status != "LOOKUP_FAILED":
                m["last_ok"] = t
            if b["state"] != "CLOSED":
                _trans(st, "CLOSED")
        elif outcome == "fail":
            if b["state"] == "HALF_OPEN":
                b["opened_at"] = t
                _trans(st, "OPEN")
            else:
                b["fails"] += 1
                if b["state"] == "CLOSED" and b["fails"] >= FAIL_THRESHOLD:
                    b["opened_at"] = t
                    _trans(st, "OPEN")
        return b["state"]
    return _state_update(f) or "UNKNOWN"

def _acquire_slot(deadline):
    """Take one of MAX_PARALLEL per-node request slots. Returns fd, False when all stay busy, None if slots are unusable (fail-open)."""
    t_end = min(_mono() + SLOT_WAIT_S, deadline - MIN_ATTEMPT_S)
    while True:
        for i in range(MAX_PARALLEL):
            try:
                fd = open(f"{SLOT_PREFIX}.{i}", "a+")
            except OSError:
                return None
            try:
                fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
                return fd
            except BlockingIOError:
                fd.close()
        if _mono() >= t_end:
            return False
        _sleep(random.uniform(0.02, 0.08))

def _retry_delay(resp, attempt):
    ra = resp.headers.get("Retry-After") if resp is not None else None
    try:
        return max(0.0, min(float(ra), RETRY_AFTER_CAP_S))
    except (TypeError, ValueError):
        ceil = min(BACKOFF_CAP_S, BACKOFF_BASE_S * 2 ** (attempt - 1))
        return ceil / 2 + random.uniform(0, ceil / 2)

def _klass(reason):
    if reason in ("no_key", "breaker_open", "concurrency", "deadline"):
        return "local"
    if reason.startswith("http_4") and reason != "http_429":
        return "permanent"
    return "transient"

def lookup(payload, ioc_type, deadline=None):
    """Return (MATCH|NO_MATCH|LOOKUP_FAILED, hits). A failed lookup is never reported as NO_MATCH."""
    t0 = _mono()
    if deadline is None:
        deadline = t0 + ALERT_DEADLINE_S
    attempts = 0
    reason = "unknown"
    outcome = "local"
    bstate = "CLOSED"

    def fail():
        ms = int((_mono() - t0) * 1000)
        st = _record(outcome, "LOOKUP_FAILED", reason, ms)
        log(f"lookup status=LOOKUP_FAILED reason={reason} class={_klass(reason)} type={ioc_type} "
            f"attempts={attempts} ms={ms} breaker={st}")
        return "LOOKUP_FAILED", []

    if not MISP_KEY:
        reason = "no_key"
        return fail()
    allowed, _probe, bstate = _breaker_gate()
    if not allowed:
        reason = "breaker_open"
        return fail()
    _load_requests()
    while attempts < MAX_ATTEMPTS:
        remaining = deadline - _mono()
        if remaining <= MIN_ATTEMPT_S:
            if attempts == 0:
                reason = "deadline"
            break
        slot = _acquire_slot(deadline)
        if slot is False:
            if attempts == 0:
                reason = "concurrency"
            break
        attempts += 1
        resp = None
        try:
            resp = requests.post(
                f"{MISP_URL}/attributes/restSearch",
                headers=MISP_HEADERS,
                json=payload,
                verify=False,
                timeout=min(REQ_TIMEOUT_S, remaining),
            )
        except requests.exceptions.Timeout:
            reason, outcome = "timeout", "fail"
            break
        except requests.exceptions.ConnectionError:
            reason, outcome = "connection", "fail"
        except requests.exceptions.RequestException:
            reason, outcome = "request_error", "fail"
            break
        else:
            if resp.status_code == 200:
                try:
                    hits = resp.json().get("response", {}).get("Attribute", [])
                except ValueError:
                    hits = None
                if not isinstance(hits, list):
                    reason, outcome = "bad_json", "fail"
                    break
                status = "MATCH" if hits else "NO_MATCH"
                _record("ok", status, "", int((_mono() - t0) * 1000))
                return status, hits
            reason = f"http_{resp.status_code}"
            if resp.status_code in RETRYABLE_STATUS:
                outcome = "fail"
            else:
                outcome = "ok" if 400 <= resp.status_code < 500 else "fail"
                break
        finally:
            if slot:
                slot.close()
        if attempts < MAX_ATTEMPTS:
            delay = _retry_delay(resp, attempts)
            if delay > deadline - _mono() - MIN_ATTEMPT_S:
                break
            _sleep(delay)
    return fail()

def extract_iocs(alert):
    iocs = []
    data = alert.get("data", {})
    # External IPs - skip RFC1918/loopback and whitelisted public IPs
    for field in ["srcip", "dstip", "src_ip", "dst_ip", "ip_src", "ip_dst"]:
        v = data.get(field) or alert.get(field, "")
        if v:
            try:
                addr = ipaddress.ip_address(v)
                if addr.is_global and v not in PUBLIC_IP_WHITELIST:
                    iocs.append(("ip", v))
            except ValueError:
                pass
    # Sysmon Windows destination IPs
    try:
        dst = alert["data"]["win"]["eventdata"].get("destinationIp", "")
        if dst and dst not in PUBLIC_IP_WHITELIST:
            addr = ipaddress.ip_address(dst)
            if addr.is_global:
                iocs.append(("ip", dst))
    except (KeyError, ValueError, AttributeError):
        pass
    # File hashes - SHA256 (64 hex), SHA1 (40 hex), MD5 (32 hex)
    sha256_re = re.compile(r"\b[0-9a-fA-F]{64}\b")
    sha1_re   = re.compile(r"\b[0-9a-fA-F]{40}\b")
    md5_re    = re.compile(r"\b[0-9a-fA-F]{32}\b")
    hash_found = False
    for field in ["hashes", "sha256", "hash", "sha1", "md5"]:
        v = data.get(field, "")
        if not v:
            try:
                v = alert["data"]["win"]["eventdata"].get(field, "")
            except (KeyError, AttributeError):
                pass
        if v:
            m = sha256_re.search(v)
            if m:
                iocs.append(("sha256", m.group(0)))
                hash_found = True
                break
            m = sha1_re.search(v)
            if m:
                iocs.append(("sha1", m.group(0)))
                hash_found = True
                break
            m = md5_re.search(v)
            if m:
                iocs.append(("md5", m.group(0)))
                hash_found = True
                break
    if not hash_found:
        syscheck_sha256 = data.get("syscheck", {}).get("sha256_after", "")
        if syscheck_sha256:
            iocs.append(("sha256", syscheck_sha256))
    # Domains/URLs
    for field in ["url", "hostname", "domain"]:
        v = data.get(field, "") or data.get("http", {}).get(field, "")
        if v and "." in v and len(v) > 4:
            # distinguish URL from domain
            if v.startswith("http"):
                iocs.append(("url", v))
            else:
                iocs.append(("domain", v))
    return iocs

def main():
    if len(sys.argv) < 2:
        log("No alert file argument provided")
        sys.exit(1)
    try:
        with open(sys.argv[1]) as f:
            alert = json.load(f)
    except Exception as e:
        log(f"Cannot parse alert file: {e}")
        sys.exit(1)
    agent = alert.get("agent", {})
    iocs = extract_iocs(alert)
    if not iocs:
        sys.exit(0)
    all_hits = []
    prot_hits = []
    prot_ip = ""
    failed = 0
    deadline = _mono() + ALERT_DEADLINE_S
    for ioc_type, ioc_value in iocs:
        status, hits = misp_search(ioc_value, ioc_type, deadline)
        if status == "LOOKUP_FAILED":
            failed += 1
        if hits:
            log(f"MATCH {ioc_type}={ioc_value} -> {len(hits)} attrs in {len({h.get('event_id') for h in hits})} events")
            if ioc_type == "ip" and ip_protected(ioc_value):
                prot_hits.extend(hits)
                prot_ip = prot_ip or ioc_value
            else:
                all_hits.extend(hits)
    protected = not all_hits
    if protected:
        all_hits = prot_hits
    if failed:
        log(f"alert rule={alert.get('rule', {}).get('id', '?')}: {failed}/{len(iocs)} lookups failed, enrichment partial")
    if not all_hits:
        sys.exit(0)
    # Wazuh's JSON decoder does not support arrays of objects (confirmed via wazuh-logtest),
    # so the top hit is flattened to misp.hit_* for rules 102270/102272.
    # misp.protected=true: only protected addresses matched, the rule must not bind ar_block.
    top_hit = all_hits[0]
    misp_result = {
        "integration": "misp",
        "misp": {
            "event_count": len({h.get("event_id") for h in all_hits}),
            "attribute_count": len(all_hits),
            "hit_value": top_hit.get("value", ""),
            "hit_type": top_hit.get("type", ""),
            "hit_category": top_hit.get("category", ""),
            "hit_event_id": top_hit.get("event_id", ""),
            "hit_timestamp": top_hit.get("timestamp", ""),
            "hit_tags": ",".join(t.get("name", "") for t in top_hit.get("Tag", [])),
            "protected": "true" if protected else "false",
            "protected_ip": prot_ip,
        },
        "rule": alert.get("rule", {}),
        "location": alert.get("location", ""),
    }
    send_event(misp_result, agent)
    log(f"Enrichment sent: {len(all_hits)} MISP hits protected={protected} for alert rule={alert.get('rule', {}).get('id', '?')}")

if __name__ == "__main__":
    try:
        main()
    except Exception as e:
        log(f"unexpected error, alert left untouched: {type(e).__name__}")
        sys.exit(0)
