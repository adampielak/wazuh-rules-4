#!/var/ossec/framework/python/bin/python3

import argparse
import json
import urllib.request
import urllib.parse
import sys
import os
import logging
from datetime import datetime, timedelta
from socket import socket, AF_UNIX, SOCK_DGRAM

# --- SSL fix imports ---
import ssl
try:
    import certifi
except Exception:
    certifi = None

# --- Build a safe SSL context once and reuse it ---
def build_ssl_context():
    """
    Create an SSL context that trusts a modern CA bundle.
    Preference order:
      1) certifi bundle (if installed)
      2) system default context
      3) if env SSL_VERIFY=false -> unverified context (NOT recommended)
    """
    verify_env = os.getenv("SSL_VERIFY", "true").lower()
    if verify_env in ("0", "false", "no"):
        # Optional escape hatch for lab use only
        ctx = ssl._create_unverified_context()
        return ctx

    try:
        if certifi is not None:
            # Use certifi's CA bundle
            ctx = ssl.create_default_context(cafile=certifi.where())
        else:
            # Fallback to system defaults
            ctx = ssl.create_default_context()
        # Harden a bit
        ctx.check_hostname = True
        ctx.verify_mode = ssl.CERT_REQUIRED
        return ctx
    except Exception as e:
        # Last resort: still try default context
        return ssl.create_default_context()

TLS_CTX = build_ssl_context()

def urlopen_with_tls(req_or_url, data=None, timeout=30):
    """
    Wrapper over urllib.request.urlopen that always passes our TLS context.
    Accepts either a Request object or a URL string.
    """
    if isinstance(req_or_url, urllib.request.Request):
        return urllib.request.urlopen(req_or_url, timeout=timeout, context=TLS_CTX)
    else:
        return urllib.request.urlopen(req_or_url, data=data, timeout=timeout, context=TLS_CTX)

# --------------------------------------------------------------------

tenantId = os.environ.get("ENTRA_TENANT_ID", "")
appId = os.environ.get("ENTRA_CLIENT_ID", "")
appSecret = os.environ.get("ENTRA_CLIENT_SECRET", "")

# Wazuh manager analisysd socket address
socketAddr = '/var/ossec/queue/sockets/queue'

parser = argparse.ArgumentParser(description='Office Defender Non Alerts information.')
args = parser.parse_args()

# Send event to Wazuh manager
def send_event(msg):
    logging.debug('Sending {} to {} socket.'.format(msg, socketAddr))
    string = '1:office_defender:{}'.format(msg)
    sock = socket(AF_UNIX, SOCK_DGRAM)
    sock.connect(socketAddr)
    sock.send(string.encode())
    sock.close()

# Request Token
url = "https://login.microsoftonline.com/%s/oauth2/token" % (tenantId)

resourceAppIdUri = 'https://api.securitycenter.microsoft.com'

body = {
    'resource' : resourceAppIdUri,
    'client_id' : appId,
    'client_secret' : appSecret,
    'grant_type' : 'client_credentials'
}

data = urllib.parse.urlencode(body).encode("utf-8")

# Read Access Token
try:
    req = urllib.request.Request(url, data)
    response = urlopen_with_tls(req)
    jsonResponse = json.loads(response.read())
    aadToken = jsonResponse["access_token"]
except Exception as e:
    # Emit a clear error to Wazuh and stderr, then exit non-zero
    err = {"stage": "token_request", "error": str(e)}
    send_event(json.dumps({"office_defender_error": err}))
    print("TLS/HTTP error during token request:", e, file=sys.stderr)
    sys.exit(1)

#build get-alerts API
filterTime = datetime.now() - timedelta(hours = 1)          #If you want to include alerts from longer then an hour, change here (days, weeks)
filterTime = filterTime.strftime("%Y-%m-%dT%H:%M:%SZ")

def do_get(url, token):
    headers = {
        'Content-Type' : 'application/json',
        'Accept' : 'application/json',
        'Authorization' : "Bearer " + token
    }
    req = urllib.request.Request(url, headers=headers)
    return urlopen_with_tls(req)

## Get Machines ##############################################################
try:
    url = "https://api.securitycenter.microsoft.com/api/machines"
    response = do_get(url, aadToken)
    jsonResponse = json.loads(response.read())
    for alert in jsonResponse.get("value", []):
        office_defender_event = {}
        office_defender_event['office_defender'] = alert
        office_defender_event['query'] = 'machines'
        send_event(json.dumps(office_defender_event))
except Exception as e:
    send_event(json.dumps({"office_defender_error": {"stage":"machines", "error": str(e)}}))
