#!/usr/bin/python3

import argparse
import json
import os
import urllib.request
import urllib.parse
import sys
import logging
from socket import socket, AF_UNIX, SOCK_DGRAM
from datetime import datetime, timedelta, timezone

tenantId = os.environ.get("ENTRA_TENANT_ID", "")
appId = os.environ.get("ENTRA_CLIENT_ID", "")
appSecret = os.environ.get("ENTRA_CLIENT_SECRET", "")

# Wazuh manager analisysd socket address
socketAddr = '/var/ossec/queue/sockets/queue'

parser = argparse.ArgumentParser(description='Office Defender Alerts and Indicators information.')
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
req = urllib.request.Request(url, data)
response = urllib.request.urlopen(req, timeout=30)
jsonResponse = json.loads(response.read())
aadToken = jsonResponse["access_token"]


#build get-alerts API
#filterTime = datetime.utcnow() - timedelta(hours = 168)          #If you want to include alerts from longer then an hour, change here (days, weeks)
filterTime = datetime.now(timezone.utc) - timedelta(minutes=65)
filterTime = filterTime.strftime("%Y-%m-%dT%H:%M:%SZ")

## Get Alerts #########################################################
url = "https://api.securitycenter.microsoft.com/api/alerts?$filter=alertCreationTime+ge+{}".format(filterTime)
headers = {
    'Content-Type' : 'application/json',
    'Accept' : 'application/json',
    'Authorization' : "Bearer " + aadToken
}


req = urllib.request.Request(url, headers=headers)
response = urllib.request.urlopen(req, timeout=30)
jsonResponse = json.loads(response.read())
for alert in jsonResponse["value"]:
        office_defender_event = {}
        office_defender_event['office_defender'] = alert
        office_defender_event['query'] = 'alerts'
        send_event(json.dumps(office_defender_event))

## Get Indicators#################################################################
url = "https://api.securitycenter.microsoft.com/api/indicators"
headers = {
    'Content-Type' : 'application/json',
    'Accept' : 'application/json',
    'Authorization' : "Bearer " + aadToken
}


req = urllib.request.Request(url, headers=headers)
response = urllib.request.urlopen(req, timeout=30)
jsonResponse = json.loads(response.read())
for alert in jsonResponse["value"]:
        office_defender_event = {}
        office_defender_event['office_defender'] = alert
        office_defender_event['query'] = 'indicators'
        send_event(json.dumps(office_defender_event))
