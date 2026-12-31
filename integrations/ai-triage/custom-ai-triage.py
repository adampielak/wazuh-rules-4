#!/var/ossec/framework/python/bin/python3

import json
import os
import sys
import time
from socket import socket, AF_UNIX, SOCK_DGRAM

try:
    import requests
except Exception:
    print("No module 'requests' found. Install: pip install requests")
    sys.exit(1)

DEBUG_ENABLED = True
PWD = os.path.dirname(os.path.dirname(os.path.realpath(__file__)))
NOW = time.strftime("%a %b %d %H:%M:%S %Z %Y")
LOG_FILE = f"{PWD}/logs/integrations.log"
SOCKET_ADDR = f"{PWD}/queue/sockets/queue"

# integratord passes <hook_url> as the third argument; any OpenAI-compatible endpoint works.
API_URL = (sys.argv[3] if len(sys.argv) > 3 and sys.argv[3].startswith("http")
           else os.environ.get("AI_TRIAGE_URL", "https://llm.example.com/v1/chat/completions"))
# Comma-separated; the next model is tried when the previous one fails.
MODELS = [m.strip() for m in os.environ.get("AI_TRIAGE_MODEL", "change-me").split(",") if m.strip()]
# Models that emit reasoning tokens need headroom here, otherwise the answer comes back
# empty with finish_reason=length.
MAX_TOKENS = 2500

INTEGRATION_NAME = "custom-ai-triage"
ALLOWED_SEVERITIES = {"INFO", "LOW", "MEDIUM", "HIGH", "CRITICAL"}
ALLOWED_VERDICTS = {"TRUE_POSITIVE", "FALSE_POSITIVE"}
DEFAULT_ANALYSIS = "No valid JSON answer from the model."
DEFAULT_SEVERITY = "INFO"
DEFAULT_VERDICT = "FALSE_POSITIVE"
MAX_FULL_LOG_LEN = 500
MAX_DATA_LEN = 800
REQUEST_TIMEOUT = (35, 300)


def debug(msg):
    line = f"{NOW}: {msg}\n" if DEBUG_ENABLED else f"{msg}\n"
    print(line, end="")
    with open(LOG_FILE, "a") as f:
        f.write(line)


def is_self_generated_alert(alert):
    if alert.get("integration") == INTEGRATION_NAME:
        return True

    full_log = str(alert.get("full_log", ""))
    if f'"integration": "{INTEGRATION_NAME}"' in full_log:
        return True
    if f'"integration":"{INTEGRATION_NAME}"' in full_log:
        return True
    if f"integration: {INTEGRATION_NAME}" in full_log:
        return True

    data = alert.get("data", {})
    if isinstance(data, dict):
        if data.get("integration") == INTEGRATION_NAME:
            return True
        ai_triage = data.get("ai_triage")
        if isinstance(ai_triage, dict):
            return True

    return False


def normalize_value(value, allowed_values, default_value):
    normalized = str(value or default_value).strip().upper()
    return normalized if normalized in allowed_values else default_value


def strip_code_fence(text):
    # Models wrap JSON in a markdown fence (```json ... ```); unwrap it so the
    # payload can be parsed as JSON downstream.
    text = (text or "").strip()
    if not text.startswith("```"):
        return text
    lines = text.splitlines()
    lines = lines[1:]  # drop opening ``` / ```json
    if lines and lines[-1].strip().startswith("```"):
        lines = lines[:-1]
    return "\n".join(lines).strip()


def parse_model_content(raw_content):
    raw_content = strip_code_fence(raw_content)
    try:
        parsed = json.loads(raw_content)
    except Exception:
        parsed = {
            "analysis": raw_content if raw_content else DEFAULT_ANALYSIS,
            "severity": DEFAULT_SEVERITY,
            "verdict": DEFAULT_VERDICT,
        }

    return {
        "content": parsed.get("analysis", raw_content or DEFAULT_ANALYSIS),
        "severity": normalize_value(parsed.get("severity"), ALLOWED_SEVERITIES, DEFAULT_SEVERITY),
        "verdict": normalize_value(parsed.get("verdict"), ALLOWED_VERDICTS, DEFAULT_VERDICT),
    }


def build_context(alert):
    # Structured signal already extracted by decoders, forwarded alongside the
    # raw log line so the model doesn't have to re-derive it from free text.
    rule = alert.get("rule", {}) if isinstance(alert.get("rule"), dict) else {}
    agent = alert.get("agent", {}) if isinstance(alert.get("agent"), dict) else {}
    labels = agent.get("labels", {}) if isinstance(agent.get("labels"), dict) else {}
    data = alert.get("data", {}) if isinstance(alert.get("data"), dict) else {}

    data_json = json.dumps(data, separators=(",", ":"), ensure_ascii=False, default=str)[:MAX_DATA_LEN]

    return {
        "rule_groups": rule.get("groups", []),
        "rule_mitre": rule.get("mitre"),
        "rule_firedtimes": rule.get("firedtimes"),
        "agent_context": {
            "name": agent.get("name"),
            "group": labels.get("group"),
            "severity_lvl": labels.get("severity_lvl"),
        },
        "structured_data": data_json,
    }


def build_payload(full_log, model, context):
    safe_full_log = str(full_log)[:MAX_FULL_LOG_LEN]
    user_content = (
        f"Rule groups: {context['rule_groups']}\n"
        f"MITRE: {context['rule_mitre']}\n"
        f"Rule fired {context['rule_firedtimes']} times recently\n"
        f"Agent: {context['agent_context']}\n"
        f"Structured data: {context['structured_data']}\n"
        f"Raw log: {safe_full_log}"
    )
    return {
        "model": model,
        "temperature": 0,
        "top_p": 1,
        "max_tokens": MAX_TOKENS,
        "response_format": {"type": "json_object"},
        "messages": [
            {
                "role": "system",
                "content": (
                    "You are a cybersecurity expert helping a SOC team using Wazuh SIEM/XDR. "
                    "You receive a Wazuh alert plus optional enrichment data and you must: "
                    "Return ONLY valid JSON with exactly three keys: analysis, severity, verdict. "
                    "analysis must be a short paragraph in English. "
                    "severity must be one of: INFO, LOW, MEDIUM, HIGH, CRITICAL. "
                    "verdict must be one of: TRUE_POSITIVE, FALSE_POSITIVE. "
                    "Assess severity strictly from an IT Security perspective only. "
                    "Do not increase severity for operational, availability, capacity, maintenance, or generic system issues "
                    "such as low disk space, no disk space, CPU or memory pressure, service restarts, backup failures, "
                    "filesystem warnings, or generic errors unless there is clear security impact. "
                    "If the event is not a clear security incident, set severity to INFO and verdict to FALSE_POSITIVE. "
                    "In analysis briefly describe security impact, recommended mitigation, and whether a ticket for the security team should be created. "
                    "You now receive additional structured fields alongside the raw log: rule_groups (Wazuh rule "
                    "taxonomy), rule_mitre (MITRE ATT&CK mapping if any), rule_firedtimes (how many times this rule "
                    "recently fired — a high count on the same rule is a strong signal of a noisy, FP-prone rule and "
                    "should lower your confidence in TRUE_POSITIVE), agent_context (asset name and criticality labels "
                    "if present), structured_data (fields already decoded by Wazuh from the raw log — trust these over "
                    "the raw log line if they conflict), and full_log (raw reference only, now shorter). If "
                    "structured_data contains an HTTP status/response code indicating the request was blocked, "
                    "rejected, or completed with a normal success code, factor that into severity: a request that "
                    "failed or completed benignly is lower-risk than one that succeeded maliciously."
                ),
            },
            {
                "role": "user",
                "content": f"Analyze this Wazuh alert:\n{user_content}",
            },
        ],
    }


def send_event(msg, agent=None):
    if not agent or agent.get("id") == "000":
        payload = f"1:ai_triage:{json.dumps(msg, ensure_ascii=False)}"
    else:
        payload = "1:[{0}] ({1}) {2}->ai_triage:{3}".format(
            agent.get("id"),
            agent.get("name"),
            agent.get("ip", "any"),
            json.dumps(msg, ensure_ascii=False),
        )

    debug(payload)

    sock = socket(AF_UNIX, SOCK_DGRAM)
    sock.connect(SOCKET_ADDR)
    sock.send(payload.encode())
    sock.close()


def query_api(full_log, apikey, context):
    headers = {
        "Authorization": f"Bearer {apikey}",
        "Content-Type": "application/json",
    }

    last_error = None
    last_response = None

    for model in MODELS:
        debug(f"# Trying model: {model}")

        try:
            response = requests.post(
                API_URL,
                headers=headers,
                json=build_payload(full_log, model, context),
                timeout=REQUEST_TIMEOUT,
            )
            last_response = response
        except requests.RequestException as e:
            last_error = str(e)
            debug(f"# Error: Request to ai_triage failed for model {model}")
            debug(last_error)
            continue

        if response.status_code != 200:
            try:
                json_response = response.json()
                error_detail = json_response.get("errors", [{}])[0].get("detail", response.text)
            except Exception:
                error_detail = response.text

            last_error = f"model={model}, status={response.status_code}, error={error_detail}"
            debug("# Error: The ai_triage encountered an error")
            debug(last_error)
            continue

        try:
            raw_content = response.json()["choices"][0]["message"].get("content", "")
        except Exception as e:
            debug("# Error: Invalid JSON response structure")
            debug(str(e))
            raw_content = ""

        parsed = parse_model_content(raw_content)
        parsed["full_log"] = full_log
        parsed["model"] = model
        return parsed

    send_event({
        "ai_triage": {
            "error": "all_models_failed",
            "description": last_error or "No response from configured models",
            "last_status_code": last_response.status_code if last_response else None,
        },
        "integration": INTEGRATION_NAME,
    })
    sys.exit(0)


def request_ai_triage_info(alert, apikey):
    if is_self_generated_alert(alert):
        debug("# Skipping self-generated custom-ai-triage alert")
        return None

    full_log = alert.get("full_log", "")
    context = build_context(alert)
    data = query_api(full_log, apikey, context)

    alert_output = {
        "ai_triage": {
            "found": 1 if data.get("full_log") else 0,
            "source": {
                "alert_id": alert.get("id"),
                "rule": alert.get("rule", {}).get("id"),
                "description": alert.get("rule", {}).get("description"),
            },
        },
        "integration": INTEGRATION_NAME,
    }

    if alert_output["ai_triage"]["found"] == 1:
        alert_output["ai_triage"]["choices"] = data.get("content", "")
        alert_output["ai_triage"]["severity"] = data.get("severity", DEFAULT_SEVERITY)
        alert_output["ai_triage"]["verdict"] = data.get("verdict", DEFAULT_VERDICT)
        alert_output["ai_triage"]["model"] = data.get("model", "")
        debug(alert_output)

    return alert_output


def main(args):
    debug("# Starting")

    alert_file_location = args[1]
    apikey = args[2]

    debug("# API Key: [REDACTED]")
    debug("# File location")
    debug(alert_file_location)

    with open(alert_file_location) as alert_file:
        json_alert = json.load(alert_file)

    debug("# Processing alert")
    debug(json_alert)

    msg = request_ai_triage_info(json_alert, apikey)
    if msg:
        send_event(msg, json_alert.get("agent"))


if __name__ == "__main__":
    try:
        bad_arguments = False

        if len(sys.argv) >= 4:
            msg = "{0} {1} [REDACTED] {2} {3}".format(
                NOW,
                sys.argv[1],
                sys.argv[3],
                sys.argv[4] if len(sys.argv) > 4 else "",
            )
            DEBUG_ENABLED = len(sys.argv) > 4 and sys.argv[4] == "debug"
        else:
            msg = f"{NOW} Wrong arguments"
            bad_arguments = True

        with open(LOG_FILE, "a") as f:
            f.write(f"{msg}\n")

        if bad_arguments:
            debug("# Exiting: Bad arguments.")
            sys.exit(1)

        main(sys.argv)

    except Exception as e:
        debug(str(e))
        raise
