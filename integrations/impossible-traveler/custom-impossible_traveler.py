#!/var/ossec/framework/python/bin/python3

import sys
import json
import time
import os
from socket import socket, AF_UNIX, SOCK_DGRAM
from datetime import datetime
from geopy.distance import geodesic
import requests
import sqlite3

SOCKET_ADDR = '/var/ossec/queue/sockets/queue'
DB_PATH = '/var/ossec/var/db/impossible_traveller.db'

def send_to_wazuh(msg):
    sock = socket(AF_UNIX, SOCK_DGRAM)
    sock.connect(SOCKET_ADDR)
    sock.send(msg.encode())
    sock.close()

def query_api(ip):
    try:
        response = requests.get(f"http://ip-api.com/json/{ip}", timeout=5)
    except requests.RequestException:
        return None
    if response.status_code == 200:
        data = response.json()
        return {
            'lat': data.get('lat'),
            'lon': data.get('lon'),
            'country': data.get('country'),
            'city': data.get('city'),
            'regionName': data.get('regionName')
        }
    else:
        return None

def is_possible_travel(prev_event, curr_event, prev_time, curr_time):

# Calculate distance
    prev_coords = (prev_event['lat'], prev_event['lon'])
    curr_coords = (curr_event['lat'], curr_event['lon'])
    distance = geodesic(prev_coords, curr_coords).km

# Calculate time difference in hours
    t1 = datetime.strptime(prev_time, "%Y-%m-%dT%H:%M:%S")
    t2 = datetime.strptime(curr_time, "%Y-%m-%dT%H:%M:%S")
    hours = abs((t2 - t1).total_seconds()) / 3600

# Assume 800 km/h as max travel speed (airplane)
    return hours >= (distance / 800.0)

def main():
    alert_file = open(sys.argv[1])
    alert_json = json.loads(alert_file.read())
    alert_file.close()

# Extract user and source IP
    user = alert_json['data'].get('dstuser')
    srcip = None
    for key in ['srcip', 'src_ip', 'remip']:
        if key in alert_json['data']:
            srcip = alert_json['data'][key]
            break
    timestamp = alert_json['timestamp'][:19]
# e.g., "2024-06-24T10:00:00"

    if not user or not srcip:
        return

# Get geolocation
    geo = query_api(srcip)
    if not geo or not geo['lat'] or not geo['lon']:
        return

# Connect to DB
    conn = sqlite3.connect(DB_PATH)
    cursor = conn.cursor()
    cursor.execute("CREATE TABLE IF NOT EXISTS vpn_connections (user TEXT, timestamp TEXT, srcip TEXT, lat REAL, lon REAL, country TEXT, city TEXT, regionName TEXT)")

    try:
# Check previous event for user
        cursor.execute("SELECT timestamp, lat, lon, country, city, regionName, srcip FROM vpn_connections WHERE user=? ORDER BY timestamp DESC LIMIT 1", (user,))
        row = cursor.fetchone()
        alert_needed = False

        if row:
            prev_time, prev_lat, prev_lon, prev_country, prev_city, prev_region, prev_srcip = row
            prev_event = {'lat': prev_lat, 'lon': prev_lon}
            curr_event = {'lat': geo['lat'], 'lon': geo['lon']}
            if not is_possible_travel(prev_event, curr_event, prev_time, timestamp):

# Impossible travel detected
                msg = {
                    "event": "Impossible Traveler Detected",
                    "user": user,
                    "from": {"ip": prev_srcip, "country": prev_country, "city": prev_city, "region": prev_region, "lat": prev_lat, "lon": prev_lon, "timestamp": prev_time},
                    "to": {"ip": srcip, "country": geo['country'], "city": geo['city'], "region": geo['regionName'], "lat": geo['lat'], "lon": geo['lon'], "timestamp": timestamp}
                }
                send_to_wazuh(json.dumps(msg))
                alert_needed = True


# Insert new event
        cursor.execute("INSERT INTO vpn_connections (user, timestamp, srcip, lat, lon, country, city, regionName) VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
                       (user, timestamp, srcip, geo['lat'], geo['lon'], geo['country'], geo['city'], geo['regionName']))
        conn.commit()
    finally:
        conn.close()

if __name__ == "__main__":
    main()
