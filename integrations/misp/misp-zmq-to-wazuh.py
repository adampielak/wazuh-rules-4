#!/usr/bin/env python3
"""MISP ZMQ subscriber → Wazuh Unix socket forwarder.

Subscribes to MISP ZeroMQ publisher (port 50000) and forwards
event/attribute notifications to the Wazuh manager via Unix socket.

Run as: python3 misp-zmq-to-wazuh.py
Service:  /etc/systemd/system/misp-zmq-wazuh.service
"""

import json
import logging
import os
import signal
import socket
import sys
import time

import zmq

MISP_ZMQ_HOST = os.environ.get("MISP_ZMQ_HOST", "misp.example.com")
MISP_ZMQ_PORT = int(os.environ.get("MISP_ZMQ_PORT", "50000"))
WAZUH_SOCKET = os.environ.get("WAZUH_SOCKET", "/var/ossec/queue/sockets/queue")
RECONNECT_DELAY = 5
LOG_LEVEL = os.environ.get("LOG_LEVEL", "INFO")

logging.basicConfig(
    format="%(asctime)s [misp-zmq] %(levelname)s %(message)s",
    datefmt="%Y-%m-%dT%H:%M:%S",
    level=getattr(logging, LOG_LEVEL, logging.INFO),
)
log = logging.getLogger(__name__)

running = True


def handle_signal(signum, frame):
    global running
    log.info("signal %d received — shutting down", signum)
    running = False


signal.signal(signal.SIGTERM, handle_signal)
signal.signal(signal.SIGINT, handle_signal)


def send_to_wazuh(payload: dict) -> None:
    msg = json.dumps({"integration": "misp-zmq", "misp": payload}, ensure_ascii=False)
    # Wazuh queue format: 1:<location>:<message>
    packet = f"1:misp-zmq:{msg}".encode("utf-8")
    try:
        sock = socket.socket(socket.AF_UNIX, socket.SOCK_DGRAM)
        sock.connect(WAZUH_SOCKET)
        sock.send(packet)
        sock.close()
    except OSError as exc:
        log.warning("wazuh socket error: %s", exc)


def classify_topic(topic: str) -> str:
    if "attribute" in topic:
        return "attribute"
    if "event" in topic:
        return "event"
    return topic


def process_message(topic: bytes, payload: bytes) -> None:
    try:
        data = json.loads(payload.decode("utf-8", errors="replace"))
    except json.JSONDecodeError as exc:
        log.debug("json decode error: %s", exc)
        return

    kind = classify_topic(topic.decode("utf-8", errors="replace"))

    # extract threat level and category for routing decision
    threat_level = None
    if kind == "attribute" and isinstance(data, dict):
        attr = data.get("Attribute", data)
        threat_level = attr.get("to_ids")
        category = attr.get("category", "")
        value = attr.get("value", "")[:120]
        log.info("attribute [%s] %s = %s ids=%s", category, attr.get("type", ""), value, threat_level)
    elif kind == "event" and isinstance(data, dict):
        event = data.get("Event", data)
        log.info("event [%s] threat=%s attr_count=%s",
                 event.get("info", "")[:60],
                 event.get("threat_level_id"),
                 event.get("attribute_count", "?"))

    send_to_wazuh({"topic": kind, "data": data})


def subscribe_loop() -> None:
    ctx = zmq.Context()
    endpoint = f"tcp://{MISP_ZMQ_HOST}:{MISP_ZMQ_PORT}"
    log.info("connecting to MISP ZMQ at %s", endpoint)

    while running:
        sub = ctx.socket(zmq.SUB)
        sub.setsockopt(zmq.RCVTIMEO, 5000)
        sub.setsockopt_string(zmq.SUBSCRIBE, "misp_json")
        sub.connect(endpoint)
        log.info("subscribed to %s topics: misp_json*", endpoint)

        try:
            while running:
                try:
                    parts = sub.recv_multipart()
                    if len(parts) >= 2:
                        process_message(parts[0], parts[1])
                except zmq.Again:
                    pass  # timeout — normal, keep polling
        except zmq.ZMQError as exc:
            log.warning("zmq error: %s — reconnecting in %ds", exc, RECONNECT_DELAY)
        finally:
            sub.close()

        if running:
            time.sleep(RECONNECT_DELAY)

    ctx.term()
    log.info("shutdown complete")


if __name__ == "__main__":
    log.info("misp-zmq-to-wazuh starting (MISP=%s:%d)", MISP_ZMQ_HOST, MISP_ZMQ_PORT)
    subscribe_loop()
