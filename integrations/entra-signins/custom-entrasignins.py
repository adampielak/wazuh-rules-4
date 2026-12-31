import sys
import os
import logging
from datetime import datetime, timedelta, timezone  # timezone is defined here
import requests
import msal
from dateutil import parser as date_parser
import argparse

# =============================
# **CONFIGURATION SECTION**
# =============================
# Azure AD Application Credentials
TENANT_ID = os.environ.get("ENTRA_TENANT_ID", "")
CLIENT_ID = os.environ.get("ENTRA_CLIENT_ID", "")
CLIENT_SECRET = os.environ.get("ENTRA_CLIENT_SECRET", "")
# Log File Settings (Full Path)
LOG_FILE = '/var/ossec/logs/EntraID-signIns.log' #change_me
ERR_LOG = '/var/ossec/logs/EntraErrors.log'
# Last Processed Timestamp File (Full Path)
LAST_PROCESSED_FILE = '/var/ossec/logs/last_processed_timestamp.txt' #change_me
# =============================
# **LOGGING SETTINGS**
# =============================

# Set the logging level to WARNING to log only WARNING and ERROR level messages
logging.basicConfig(
    filename=LOG_FILE,
    level=logging.WARNING,  # Lower the level to only log WARNING and above
    format='%(asctime)s EntraIDSignIns=%(message)s',
    datefmt='%b %d %H:%M:%S'
)

logger = logging.getLogger(__name__)

# =============================
# **ARGUMENT PARSING**
# =============================

def get_args():
    parser = argparse.ArgumentParser(description='Export Microsoft Entra ID sign-in logs in syslog format.')
    parser.add_argument('--RiskySignInsOnly', action='store_true', help='Export only risky sign-in attempts.')
    parser.add_argument('--GuestUserSignInsOnly', action='store_true', help='Export only guest user sign-ins.')
    parser.add_argument('--Success', action='store_true', help='Export only successful sign-ins.')
    parser.add_argument('--Failure', action='store_true', help='Export only failed sign-ins.')
    parser.add_argument('--InteractiveOnly', action='store_true', help='Export only interactive sign-ins.')
    parser.add_argument('--NonInteractiveOnly', action='store_true', help='Export only non-interactive sign-ins.')
    parser.add_argument('--CAPNotAppliedOnly', action='store_true', help='Export sign-ins where Conditional Access Policies were not applied.')
    parser.add_argument('--CAPAppliedOnly', action='store_true', help='Export sign-ins where Conditional Access Policies were applied.')
    parser.add_argument('--CAPSuccessOnly', action='store_true', help='Export sign-ins where Conditional Access Policies were successfully applied.')
    parser.add_argument('--CAPFailedOnly', action='store_true', help='Export sign-ins where Conditional Access Policies failed.')
    parser.add_argument('--UserPrincipalName', nargs='*', help='Filter by specific user(s) based on UPN.')
    parser.add_argument('--selftest', action='store_true', help='Run built-in checks and exit.')
    parser.add_argument('--dry-run', action='store_true', help='Print log lines to stdout, write no log/state.')
    parser.add_argument('--since-hours', type=float, help='Override the start of the fetch window (use with --dry-run).')
    parser.add_argument('--no-noninteractive', action='store_true', help='Skip the beta non-interactive feed.')
    return parser.parse_args()

# =============================
# **AUTHENTICATION**
# =============================

def authenticate():
    authority = f"https://login.microsoftonline.com/{TENANT_ID}"
    scope = ["https://graph.microsoft.com/.default"]

    app = msal.ConfidentialClientApplication(
        client_id=CLIENT_ID,
        client_credential=CLIENT_SECRET,
        authority=authority
    )

    result = app.acquire_token_for_client(scopes=scope)

    if "access_token" in result:
        return result['access_token']
    else:
        logger.error(f"Authentication failed: {result.get('error')} - {result.get('error_description')}")
        sys.exit(1)
import json
import math
import fcntl
import ipaddress

# =============================
# **DETECTION SETTINGS**
# =============================

STATE_FILE = '/var/ossec/logs/entra-signins-state.json'
LOCK_FILE = '/var/ossec/logs/entra-signins.lock'
TRUSTED_IPS_FILE = '/var/ossec/etc/lists/trusted-ips'
GRAPH = 'https://graph.microsoft.com/'
# MFA / interrupt codes that are not credential failures
INTERRUPT_CODES = {50074, 50076, 50072, 50079, 50140}
# Non-interactive failures worth logging (credential, lockout, CA block); the rest is token refresh noise
NONINT_FAIL_CODES = {50126, 50053, 50034, 50057, 53003, 530032, 530035, 53000, 53004, 500121}
TRAVEL_MIN_KM = 500
TRAVEL_MIN_KMH = 900
OVERLAP_MIN = 30
SEEN_TTL_S = 3 * 3600
USER_TTL_S = 7 * 86400

# =============================
# **FETCHING SIGN-IN LOGS**
# =============================

def fetch_sign_ins(token, start_time, non_interactive=False):
    headers = {'Authorization': f'Bearer {token}'}
    flt = f"createdDateTime ge {start_time.strftime('%Y-%m-%dT%H:%M:%SZ')}"
    if non_interactive:
        # beta only: v1.0 has no signInEventTypes filter
        url = GRAPH + 'beta/auditLogs/signIns'
        params = {'$filter': flt + " and signInEventTypes/any(t: t eq 'nonInteractiveUser')", '$top': 999}
    else:
        # beta: v1.0 has no autonomousSystemNumber; beta without signInEventTypes filter returns interactive sign-ins only
        url = GRAPH + 'beta/auditLogs/signIns'
        params = {'$filter': flt, '$orderby': 'createdDateTime asc', '$top': 999}
    sign_ins = []
    while url:
        response = requests.get(url, headers=headers, params=params, timeout=120)
        if response.status_code != 200:
            logger.error(f"Failed to fetch sign-ins ({'beta non-interactive' if non_interactive else 'beta interactive'}): {response.status_code} - {response.text[:300]}")
            return None
        data = response.json()
        sign_ins.extend(data.get('value', []))
        url = data.get('@odata.nextLink', None)
        params = {}  # @odata.nextLink already contains all necessary parameters
    return sign_ins

# =============================
# **FILTERING SIGN-IN LOGS**
# =============================

def filter_sign_ins(sign_ins, args):
    filtered = []
    for sign_in in sign_ins:
        # Status Filtering
        error_code = (sign_in.get('status') or {}).get('errorCode')
        status = 'Success' if error_code == 0 else 'Failed'
        if args.Success and status != 'Success':
            continue
        if args.Failure and status != 'Failed':
            continue

        # Conditional Access Filters
        ca_status = (sign_in.get('conditionalAccessStatus') or 'unknown').lower()
        if args.CAPAppliedOnly and ca_status == 'notapplied':
            continue
        if args.CAPNotAppliedOnly and ca_status != 'notapplied':
            continue
        if args.CAPSuccessOnly and ca_status != 'success':
            continue
        if args.CAPFailedOnly and ca_status != 'failure':
            continue

        # Risky Sign-Ins
        risk_detail = (sign_in.get('riskDetail') or 'none').lower()
        if args.RiskySignInsOnly and risk_detail == 'none':
            continue

        # Guest Users
        user_type = (sign_in.get('userType') or 'member').lower()
        if args.GuestUserSignInsOnly and user_type == 'member':
            continue

        # Specific Users
        if args.UserPrincipalName:
            if sign_in.get('userPrincipalName') not in args.UserPrincipalName:
                continue

        # Interactive Filters
        is_interactive = sign_in.get('isInteractive', False)
        if args.InteractiveOnly and not is_interactive:
            continue
        if args.NonInteractiveOnly and is_interactive:
            continue

        filtered.append(sign_in)
    return filtered
# =============================
# **HELPERS**
# =============================

def to_epoch(value):
    dt = date_parser.parse(value)
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=timezone.utc)
    return dt.timestamp()

def tok(value):
    # unquoted token: no whitespace
    s = '_'.join(str(value).split()) if value not in (None, '') else '-'
    return s

def qv(value, limit=160):
    # single-quoted value: no quotes / newlines
    s = str(value) if value not in (None, '') else '-'
    return ' '.join(s.replace("'", '').split())[:limit]

def haversine_km(lat1, lon1, lat2, lon2):
    p1, p2 = math.radians(lat1), math.radians(lat2)
    a = math.sin((p2 - p1) / 2) ** 2 + math.cos(p1) * math.cos(p2) * math.sin(math.radians(lon2 - lon1) / 2) ** 2
    return 2 * 6371.0088 * math.asin(math.sqrt(a))

def travel(prev, cur):
    km = haversine_km(prev['lat'], prev['lon'], cur['lat'], cur['lon'])
    hours = max(abs(cur['t'] - prev['t']), 60) / 3600.0
    kmh = km / hours
    # same ASN = same network/provider, a geolocation difference there is GeoIP noise, not travel
    same_asn = prev.get('asn') is not None and prev.get('asn') == cur.get('asn')
    return km, kmh, (km >= TRAVEL_MIN_KM and kmh >= TRAVEL_MIN_KMH and not same_asn)

def load_trusted_nets():
    nets = []
    try:
        with open(TRUSTED_IPS_FILE) as f:
            for line in f:
                key = line.split(':', 1)[0].strip()
                if key and not key.startswith('#'):
                    try:
                        nets.append(ipaddress.ip_network(key, strict=False))
                    except ValueError:
                        pass
    except OSError as e:
        logger.error(f"Cannot read trusted-ips: {e}")
    return nets

def is_trusted(ip, nets):
    try:
        addr = ipaddress.ip_address(ip)
    except ValueError:
        return False
    return any(addr in n for n in nets)

def load_state():
    try:
        with open(STATE_FILE) as f:
            st = json.load(f)
    except (OSError, ValueError):
        st = {}
    st.setdefault('users', {})
    st.setdefault('seen', {})
    return st

def save_state(st):
    tmp = STATE_FILE + '.tmp'
    with open(tmp, 'w') as f:
        json.dump(st, f)
    os.chmod(tmp, 0o640)
    os.replace(tmp, STATE_FILE)

def write_last_processed_time(latest_time):
    try:
        with open(LAST_PROCESSED_FILE, 'w') as f:
            f.write(latest_time.strftime('%Y-%m-%dT%H:%M:%SZ'))
    except Exception as e:
        logger.error(f"An error occurred while writing to last_processed_timestamp.txt: {str(e)}")

# =============================
# **CREATING LOGS IN SYSLOG FORMAT**
# =============================

def classify(code):
    if code == 0:
        return 'Success'
    if code in INTERRUPT_CODES:
        return 'Interrupted'
    return 'Failed'

def auth_detail(sign_in):
    for step in sign_in.get('authenticationDetails') or []:
        if step.get('succeeded') is False and step.get('authenticationStepResultDetail'):
            return step['authenticationStepResultDetail']
    return (sign_in.get('status') or {}).get('additionalDetails')

def format_syslog(sign_in, trv):
    status_obj = sign_in.get('status') or {}
    code = status_obj.get('errorCode') or 0
    location = sign_in.get('location') or {}
    device_detail = sign_in.get('deviceDetail') or {}
    applied = sign_in.get('appliedConditionalAccessPolicies') or []
    applied_names = ", ".join([p.get('displayName') or 'Unknown' for p in applied if (p.get('result') or '').lower() in ['success', 'failed']]) or "None"
    risk_events = sign_in.get('riskEventTypes_v2') or sign_in.get('riskEventTypes') or []
    t = trv or {}
    return (f"OK User={tok(sign_in.get('userPrincipalName') or 'Unknown')} "
            f"Situation={classify(code)} IP={tok(sign_in.get('ipAddress') or 'Unknown')} "
            f"Location={qv(location.get('city') or 'Unknown')} {tok(location.get('countryOrRegion') or 'Unknown')} "
            f"Device={tok(device_detail.get('displayName') or 'Unknown')} Browser='{qv(device_detail.get('browser') or 'Unknown')}' "
            f"OS={tok(device_detail.get('operatingSystem') or 'Unknown')} "
            f"UserType={tok(sign_in.get('userType') or 'member')} AuthReq={tok(sign_in.get('authenticationRequirement') or 'Unknown')} "
            f"RiskDetail={tok(sign_in.get('riskDetail') or 'none')} RiskState={tok(sign_in.get('riskState') or 'unknown')} "
            f"CAStatus={tok(sign_in.get('conditionalAccessStatus') or 'unknown')} AppliedPolicies='{qv(applied_names)}' "
            f"Application='{qv(sign_in.get('appDisplayName') or 'Unknown')}' Interactive={bool(sign_in.get('isInteractive', False))} "
            f"EventTime={tok(sign_in.get('createdDateTime'))} SignInId={tok(sign_in.get('id'))} ErrorCode={code} "
            f"FailureReason='{qv(status_obj.get('failureReason'))}' AuthDetail='{qv(auth_detail(sign_in))}' "
            f"ClientApp='{qv(sign_in.get('clientAppUsed'))}' RiskLevel={tok(sign_in.get('riskLevelDuringSignIn'))} "
            f"RiskAgg={tok(sign_in.get('riskLevelAggregated'))} RiskEvents='{qv(','.join(risk_events) or 'none')}' "
            f"ImpossibleTravel={'yes' if t.get('flag') else 'no'} TravelKm={t.get('km', 0):.0f} TravelKmh={t.get('kmh', 0):.0f} "
            f"PrevCountry={tok(t.get('cc'))} PrevAddr={tok(t.get('ip'))} PrevTime={tok(t.get('time'))} ASN={tok(sign_in.get('autonomousSystemNumber'))}")

# =============================
# **SELFTEST**
# =============================

def selftest():
    d = haversine_km(40.7128, -74.006, 38.9072, -77.0369)  # New York - Washington
    assert 320 < d < 335, d
    nyc = {'lat': 40.7128, 'lon': -74.006, 't': 0}
    lon = {'lat': 51.5074, 'lon': -0.1278, 't': 3600}
    dca = {'lat': 38.9072, 'lon': -77.0369, 't': 3600}
    assert travel(nyc, lon)[2] is True
    assert travel(nyc, dca)[2] is False
    assert travel(dict(nyc, asn=64500), dict(lon, asn=64500))[2] is False
    assert travel(dict(nyc, asn=64500), dict(lon, asn=64501))[2] is True
    assert travel(dict(nyc, asn=None), dict(lon, asn=None))[2] is True
    nets = [ipaddress.ip_network('10.0.0.0/8')]
    assert is_trusted('10.1.2.3', nets) and not is_trusted('8.8.8.8', nets) and not is_trusted('bad', nets)
    assert classify(0) == 'Success' and classify(50074) == 'Interrupted' and classify(50126) == 'Failed'
    assert qv("a'b\nc") == 'ab c' and tok('x y') == 'x_y' and tok(None) == '-'
    line = format_syslog({'userPrincipalName': 'user@example.com', 'id': 'abc', 'status': {'errorCode': 50126}}, None)
    assert 'Situation=Failed' in line and 'ErrorCode=50126' in line and 'ImpossibleTravel=no' in line
    print('selftest ok')

# =============================
# **MAIN FUNCTION**
# =============================

def main():
    args = get_args()
    if args.selftest:
        selftest()
        return
    dry = args.dry_run
    lock = None
    if not dry:
        lock = open(LOCK_FILE, 'a')
        try:
            fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError:
            sys.exit(0)

    try:
        token = authenticate()
    except Exception as e:
        logger.error(f"Authentication failed: {str(e)}")
        sys.exit(1)

    now = datetime.now(timezone.utc).timestamp()
    state = load_state()
    nets = load_trusted_nets()

    if args.since_hours:
        start_i = start_n = now - args.since_hours * 3600
    else:
        try:
            legacy = to_epoch(open(LAST_PROCESSED_FILE).read().strip())
        except Exception:
            legacy = now - 300
        start_i = state.get('wm_i', legacy) - OVERLAP_MIN * 60
        start_n = state.get('wm_n', now - 300) - OVERLAP_MIN * 60

    try:
        feeds = [(False, fetch_sign_ins(token, datetime.fromtimestamp(start_i, timezone.utc), False))]
        if not args.no_noninteractive:
            feeds.append((True, fetch_sign_ins(token, datetime.fromtimestamp(start_n, timezone.utc), True)))

        events = []
        new_wm = {}
        for non_int, raw in feeds:
            if raw is None:
                continue
            key = 'wm_n' if non_int else 'wm_i'
            if raw and not dry and not args.since_hours:
                new_wm[key] = max(to_epoch(s['createdDateTime']) for s in raw)
            for s in filter_sign_ins(raw, args):
                events.append((to_epoch(s['createdDateTime']), non_int, s))
        events.sort(key=lambda e: e[0])

        emitted = 0
        for ts, non_int, s in events:
            sid = s.get('id')
            if sid in state['seen']:
                continue
            state['seen'][sid] = now
            try:
                code = (s.get('status') or {}).get('errorCode') or 0
                ip = s.get('ipAddress') or ''
                user = (s.get('userPrincipalName') or '').lower()
                loc = s.get('location') or {}
                geo = loc.get('geoCoordinates') or {}
                cc = loc.get('countryOrRegion') or ''
                trv = None
                if code == 0 and user and geo.get('latitude') is not None and geo.get('longitude') is not None and not is_trusted(ip, nets):
                    cur = {'lat': geo['latitude'], 'lon': geo['longitude'], 't': ts, 'cc': cc, 'ip': ip, 'asn': s.get('autonomousSystemNumber')}
                    prev = state['users'].get(user)
                    if prev and prev['ip'] != ip:
                        km, kmh, flag = travel(prev, cur)
                        trv = {'flag': flag, 'km': km, 'kmh': kmh, 'cc': prev['cc'], 'ip': prev['ip'],
                               'time': datetime.fromtimestamp(prev['t'], timezone.utc).strftime('%Y-%m-%dT%H:%M:%SZ')}
                    state['users'][user] = cur
                if non_int:
                    risk = s.get('riskEventTypes_v2') or s.get('riskEventTypes') or []
                    keep = (code in NONINT_FAIL_CODES) or (code == 0 and (
                        (trv and trv['flag']) or risk or (s.get('riskLevelDuringSignIn') or 'none') not in ('none', 'hidden')))
                    if not keep:
                        continue
                line = format_syslog(s, trv)
                if dry:
                    print(line)
                else:
                    logger.warning(line)
                emitted += 1
            except Exception as e:
                logger.error(f"Event processing error for SignInId={sid}: {str(e)}")
                continue

        if dry:
            print(f"# dry-run events={len(events)} emitted={emitted}", file=sys.stderr)
            return

        state.update(new_wm)
        state['seen'] = {k: v for k, v in state['seen'].items() if now - v < SEEN_TTL_S}
        state['users'] = {k: v for k, v in state['users'].items() if now - v['t'] < USER_TTL_S}
        save_state(state)
        if 'wm_i' in state:
            write_last_processed_time(datetime.fromtimestamp(state['wm_i'], timezone.utc))
    except Exception as e:
        logger.error(f"An error occurred during sign-in processing: {str(e)}")
        if not dry:
            try:
                save_state(state)
            except Exception:
                pass
        sys.exit(1)

if __name__ == "__main__":
    main()
