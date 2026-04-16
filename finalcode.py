from scapy.all import *
from collections import defaultdict
import time       
import random     
import string     
import logging    
import argparse   
from datetime import datetime  
import threading  
import subprocess 
import json
import os
import ipaddress
# CONFIGURATION
WINDOW = 60
SUSPICION_SCORE = 5#Only used in Mode A
ACTIVE_PROBE_COUNT = 3
BLACKLIST_DURATION = 300
KNOWN_SSID_TTL = 604800
GREYLIST_TTL = 604800
MODE_B_THRESHOLD = 5
LOG_FILE = "karma_detections.log"
GREYLIST_FILE = "karma_greylist.json"
KNOWN_SSIDS_FILE = "karma_known_ssids.json"

# RSSI CONSTANTS
RSSI_CONSISTENCY_WINDOW = 10# RSSI sample window
RSSI_CONSISTENCY_RANGE = 5# dBm if all recent samples fall within this range, signal is suspiciously stable
RSSI_CONSISTENCY_MIN = 3
RSSI_SUDDEN_THRESHOLD = -60# dBm signal stronger than this counts as a strong signal for sudden appearance
RSSI_SUDDEN_AGE = 10# Seconds device must have appeared within this age to qualify for sudden appearance score
RSSI_DRIFT_TOLERANCE = 15#dbm deviation exceeding 15dbm suggests a new physical radio
RSSI_NEWCOMER_STRENGTH = 15 #measured in dbm.
unique_SSID_SCORES = [0, 1, 3, 5]

SCORE_RSSI_CONSISTENCY = 2
SCORE_SUDDEN_APPEARANCE = 1
SCORE_SUBNET_CHANGE = 3
SCORE_GATEWAY_CHANGE = 1
NEWCOMER_STRENGTH_SCORE = 2

# SCORING REDUCTION
SCORE_PROBE_PASS_REDUCTION = 4
GREYLIST_ENTRY_SCORE = 5 


# LOGGING SETUP
logging.basicConfig(
    level=logging.INFO,
    format='%(asctime)s - %(levelname)s - %(message)s',
    handlers=[
        logging.FileHandler(LOG_FILE),  
        logging.StreamHandler()
    ]
)

probe_responses = defaultdict(list) 
suspicion_scores = defaultdict(int)
blacklist = {}
greylist = {}
whitelist = {}
ap_fingerprints = {}
ssid_network_profiles = {}
ssid_rssi_baselines = {}
known_ssids = {}

active_probe_pending = {}
active_probe_lock = threading.Lock()# prevents two threads dispatching a probe for the same bssid simultaneously
already_detected = set()#bssids that have crossed threshold this session
already_logged_passive = set()# bssids whose threshold crossing has already been logged
enforcer_warned_bssids = set()# bssids the enforcer has already warned about this connection

_enforcer_stop = threading.Event()

# KNOWN SSIDs
def load_known_ssids():
    if not os.path.exists(KNOWN_SSIDS_FILE):
        return
    try:
        with open(KNOWN_SSIDS_FILE, 'r') as f:
            raw = json.load(f)  # load entire store as a dict
        now = time.time()
        removed = 0
        for bssid, entry in raw.items():
            if now - entry.get('last_seen', 0) > KNOWN_SSID_TTL:  # entry is older than 7 days
                removed += 1
                continue 
            entry['committed'] = set(entry.get('committed', []))  # JSON stores lists, convert back to set
            known_ssids[bssid] = entry  # load into memory
        logging.info(
            f"[KNOWN SSIDS] Loaded {len(known_ssids)} entries "
            f"({removed} expired) from {KNOWN_SSIDS_FILE}"
        )
    except Exception as e:
        logging.error(f"[KNOWN SSIDS] Failed to load: {e}")

def save_known_ssids():
    try:
        serialisable = {}
        for bssid, entry in known_ssids.items():
            e = entry.copy()#create copy to avoid issues in other functions that may be using the data
            e['committed'] = list(e.get('committed', set()))
            serialisable[bssid] = e
        with open(KNOWN_SSIDS_FILE, 'w') as f:
            json.dump(serialisable, f, indent=2)
    except Exception as e:
        logging.error(f"[KNOWN SSIDS] Failed to save: {e}")

def get_known_entry(bssid):
    if bssid not in known_ssids:
        known_ssids[bssid] = {
            'committed': set(), 
            'mode_b': False,
            'last_seen': time.time()
        }
    return known_ssids[bssid]

def get_unique_ssids(bssid, seen_ssids):
    entry = get_known_entry(bssid)
    return seen_ssids - entry['committed'] 

def is_mode_b(bssid):
    entry = get_known_entry(bssid)
    return entry['mode_b']

def commit_ssids(bssid, ssids):
    entry = get_known_entry(bssid)
    entry['committed'].update(ssids)
    entry['last_seen'] = time.time()
    if len(entry['committed']) > MODE_B_THRESHOLD:
        if not entry['mode_b']:
            entry['mode_b'] = True
            logging.warning(
                f"[KNOWN SSIDS] {bssid} entered Mode B"
                f"{len(entry['committed'])} committed SSIDs"
            )
            print(f"\n[MODE B] {bssid} has exceeded {MODE_B_THRESHOLD} "
                  f"committed SSIDs.")
            print(f"All future unique SSIDs will trigger immediate active probing")
    save_known_ssids()

def unique_ssid_score(bssid, seen_ssids):
    unique = get_unique_ssids(bssid, seen_ssids)
    count = len(unique)
    if count == 0:
        return 0
    total = 0
    for i in range(count):
        index = min(i, len(unique_SSID_SCORES) - 1)#caps index at the last valid position of unique_SSID_SCORES (3) so the 4th+ unique SSID always uses the +5 score
        total += unique_SSID_SCORES[index]
    return total

# GREYLIST
def load_greylist():
    if not os.path.exists(GREYLIST_FILE):
        return
    try:
        with open(GREYLIST_FILE, 'r') as f:
            raw = json.load(f)
        for bssid, entry in raw.items():
            if 'channels' in entry:
                entry['channels'] = set(entry['channels'])  # JSON stores lists, convert back to set
            greylist[bssid] = entry
        logging.info(f"[GREYLIST] Loaded {len(greylist)} entries from {GREYLIST_FILE}")
    except Exception as e:
        logging.error(f"[GREYLIST] Failed to load: {e}")

def save_greylist():
    try:
        serialisable = {}
        for bssid, entry in greylist.items():
            e = entry.copy()
            if 'channels' in e and isinstance(e['channels'], set):
                e['channels'] = list(e['channels']) 
            serialisable[bssid] = e
        with open(GREYLIST_FILE, 'w') as f:
            json.dump(serialisable, f, indent=2)
    except Exception as e:
        logging.error(f"[GREYLIST] Failed to save: {e}")

def add_to_greylist(bssid, score, reason, from_blacklist=False, interface=None):
    fingerprint = ap_fingerprints.get(bssid, {})
    rssi_samples = fingerprint.get('rssi_samples', [])
    avg_rssi = (
        sum(r for r, _ in rssi_samples) / len(rssi_samples)
        if rssi_samples else None
    )
    entry_score = GREYLIST_ENTRY_SCORE if from_blacklist else score
    greylist[bssid] = {
        'timestamp': time.time(),
        'score': entry_score,
        'reason': reason,
        'from_blacklist': from_blacklist,
        'channels': fingerprint.get('channels', set()).copy(),
        'avg_rssi': avg_rssi,
    }
    save_greylist()
    logging.warning(
        f"[GREYLIST] {'Promoted from blacklist' if from_blacklist else 'Added'}: "
        f"{bssid} | score={entry_score} | reason={reason}"
    )
    print(f"\n[GREYLIST] {bssid} {'promoted from blacklist' if from_blacklist else 'added'}")
    print(f"  Score: {entry_score} (threshold={SUSPICION_SCORE})")
    print(f"  Reason: {reason}")
    if from_blacklist:
        print(f"  Blacklist duration expired.{bssid} will now be monitored by greylist.")
    else:
        print(f"  Fingerprint stored ")
    print()
    if interface:
        t = threading.Thread(
            target=lambda: (time.sleep(3), trigger_active_probe(bssid, interface, reason=f"greylisted: {reason}")),
            daemon=True
        )
        t.start()

def update_greylist_score(bssid, score):
    if bssid in greylist:
        greylist[bssid]['score'] = score
        save_greylist()

def is_greylisted(bssid):
    return bssid in greylist

def fingerprint_matches_greylist(bssid):
    if bssid not in greylist:
        return False, "not greylisted"
    stored = greylist[bssid]
    fingerprint = ap_fingerprints.get(bssid)
    if not fingerprint:
        return True, "no current fingerprint"
    stored_channels = set(stored.get('channels', []))
    current_channels = fingerprint.get('channels', set())
    if stored_channels and current_channels.isdisjoint(stored_channels):#isdisjoint checks if two sets share an element eg 11 and 1,6 share nothing returning true
        return False, (
            f"channel mismatch: now {current_channels}, "
            f"greylisted on {stored_channels}"
        )
    stored_rssi = stored.get('avg_rssi')
    if stored_rssi is not None and fingerprint.get('rssi_samples'):
        current_rssi = sum(r for r, _ in fingerprint['rssi_samples']) / len(fingerprint['rssi_samples'])
        drift = abs(current_rssi - stored_rssi)  # used to remove the negative as rssi is usually stored as negative dbm
        if drift > RSSI_DRIFT_TOLERANCE:  
            return False, (
                f"RSSI drift {drift:.1f} dBm exceeds tolerance {RSSI_DRIFT_TOLERANCE} dBm "#:.1f rounds to the first decimal place
                f"(stored={stored_rssi:.1f}, current={current_rssi:.1f}) — "
                f"likely different physical radio"
            )
    return True, "fingerprint consistent"  

def add_to_blacklist(bssid, detection_method=None):
    fingerprint = ap_fingerprints.get(bssid, {})
    rssi_samples = fingerprint.get('rssi_samples', [])
    avg_rssi = (
        sum(r for r, _ in rssi_samples) / len(rssi_samples)
        if rssi_samples else None
    )
    # Captures the current fingerprint
    blacklist[bssid] = {
        'timestamp': time.time(),
        'channels': fingerprint.get('channels', set()).copy(),
        'avg_rssi': avg_rssi,
        'detection_method': detection_method,
        'confirmed_karma': detection_method is not None
    }
    if bssid in greylist:
        del greylist[bssid]
        save_greylist()
    enforcer_warned_bssids.discard(bssid)
    logging.warning(
        f"[BLACKLIST] Added {bssid} | "
        f"confirmed_karma={detection_method is not None} | "
        f"method={detection_method or 'manual'}"
    )

def is_blacklisted(bssid):
    return bssid in blacklist

def is_whitelisted(bssid):
    return bssid in whitelist

# CLEANUP

def cleanup():
    now = time.time()
    for bssid in list(probe_responses.keys()):
        probe_responses[bssid] = [
            (ssid, t) for ssid, t in probe_responses[bssid]
            if now - t < WINDOW
        ]
        if not probe_responses[bssid]:
            del probe_responses[bssid]
            suspicion_scores.pop(bssid, None)
    for bssid in list(blacklist.keys()):
        entry = blacklist[bssid]
        ts = entry['timestamp'] if isinstance(entry, dict) else entry 
        if now - ts > BLACKLIST_DURATION:
            method = entry.get('detection_method', 'unknown') if isinstance(entry, dict) else 'unknown'
            del blacklist[bssid]
            add_to_greylist(
                bssid,
                score=GREYLIST_ENTRY_SCORE,
                reason=f"blacklist expiry (confirmed via {method})",
                from_blacklist=True,
                interface=_current_interface
            )
            logging.info(f"[BLACKLIST] {bssid} expired, promoted to greylist")
    for bssid in list(greylist.keys()):
        entry = greylist[bssid]
        ts = entry.get('timestamp', 0)
        if now - ts > GREYLIST_TTL:
            del greylist[bssid]
            save_greylist()
            logging.info(f"[GREYLIST] {bssid} expired after {GREYLIST_TTL // 86400} days")

# FINGERPRINTING

def update_fingerprint(bssid, rssi, channel):
    now = time.time()
    if bssid not in ap_fingerprints:
        ap_fingerprints[bssid] = {
            'rssi_samples': [],
            'channels': set(),
            'first_seen': now,
            'last_seen': now
        }
    fingerprint = ap_fingerprints[bssid]
    fingerprint['rssi_samples'].append((rssi, now))
    fingerprint['rssi_samples'] = [
        (r, t) for r, t in fingerprint['rssi_samples'] if now - t < WINDOW
    ]
    fingerprint['last_seen'] = now
    prev_channels = fingerprint['channels'].copy()
    fingerprint['channels'].add(channel)
    if len(fingerprint['channels']) > 1 and channel not in prev_channels:
        logging.warning(
            f"[FINGERPRINT] {bssid} jumped to channel {channel} "
            f"(previously: {prev_channels})"
        )
        print(f"\n[FINGERPRINT] Channel jump: {bssid}")
        print(f"Was on: {prev_channels}  now on: {channel}")
        print(f"Legitimate APs usually stay on one channel.\n")

def get_rssi_consistency_score(bssid):
    fingerprint = ap_fingerprints.get(bssid)
    if not fingerprint:
        return 0
    now = time.time()
    recent = [r for r, t in fingerprint['rssi_samples'] if now - t < RSSI_CONSISTENCY_WINDOW] 
    if len(recent) < RSSI_CONSISTENCY_MIN:
        return 0
    unique_ssids = set(s for s, _ in probe_responses.get(bssid, []))  # _ discards timestamp — only SSID needed
    if len(unique_ssids) < 2:
        return 0
    rssi_range = max(recent) - min(recent)
    if rssi_range <= RSSI_CONSISTENCY_RANGE:
        print(f"\n[RSSI] Suspicious consistency on {bssid}")
        print(f"  {len(recent)} samples across {len(unique_ssids)} SSIDs "
              f"all within {rssi_range} dBm")
        print(f"  Range: {min(recent)} to {max(recent)} dBm")
        print(f"  Score +{SCORE_RSSI_CONSISTENCY}\n")
        return SCORE_RSSI_CONSISTENCY
    return 0

def get_sudden_appearance_score(bssid, rssi):
    fingerprint = ap_fingerprints.get(bssid, {})
    age = time.time() - fingerprint.get('first_seen', time.time())
    if age < RSSI_SUDDEN_AGE and rssi > RSSI_SUDDEN_THRESHOLD:
        print(f"\n[RSSI] Sudden strong appearance: {bssid}")
        print(f"  First seen {age:.1f}s ago at {rssi} dBm")
        print(f"  Score +{SCORE_SUDDEN_APPEARANCE}\n")
        return SCORE_SUDDEN_APPEARANCE
    return 0

def get_newcomer_strength_score(bssid, ssid):
    if not ssid or ssid == "<broadcast>":
        return 0
    fingerprint = ap_fingerprints.get(bssid, {})
    samples = fingerprint.get('rssi_samples', [])
    if len(samples) < RSSI_CONSISTENCY_MIN:
        return 0 
    current_avg = sum(r for r, _ in samples) / len(samples)
    if ssid not in ssid_rssi_baselines:
        ssid_rssi_baselines[ssid] = {
            'bssid': bssid,
            'avg_rssi': current_avg,
            'sample_count': len(samples)
        }
        return 0
    baseline = ssid_rssi_baselines[ssid]
    if baseline['bssid'] == bssid:
        total = baseline['avg_rssi'] * baseline['sample_count'] + current_avg
        baseline['avg_rssi'] = total / (baseline['sample_count'] + 1)# increment after division to avoid off-by-one in running average
        baseline['sample_count'] += 1
        return 0
    strength_advantage = current_avg - baseline['avg_rssi']
    if strength_advantage >= RSSI_NEWCOMER_STRENGTH:
        logging.warning(
            f"[RSSI] Newcomer strength: {bssid} advertising '{ssid}' at {current_avg:.1f} dBm "
            f"vs established {baseline['bssid']} at {baseline['avg_rssi']:.1f} dBm "
            f"(+{strength_advantage:.1f} dBm advantage)"
        )
        print(f"\n[RSSI] Stronger newcomer for known SSID '{ssid}'")
        print(f"  New BSSID:         {bssid} at {current_avg:.1f} dBm")
        print(f"  Established BSSID: {baseline['bssid']} at {baseline['avg_rssi']:.1f} dBm")
        print(f"  Strength advantage: +{strength_advantage:.1f} dBm")
        print(f"  Score +{NEWCOMER_STRENGTH_SCORE}\n")
        return NEWCOMER_STRENGTH_SCORE
    return 0

# NETWORK PROFILE DETECTION
def get_interface_ip(interface):
    try:
        output = subprocess.check_output(
            ['ip', '-4', 'addr', 'show', interface],
            stderr=subprocess.DEVNULL
        ).decode()
        for line in output.splitlines():
            line = line.strip()
            if line.startswith('inet '):
                return line.split()[1]
    except Exception:
        return None

def get_default_gateway(interface):
    try:
        output = subprocess.check_output(
            ['ip', 'route', 'show', 'dev', interface, 'default'],
            stderr=subprocess.DEVNULL
        ).decode()
        for line in output.splitlines():
            parts = line.split()
            if parts and parts[0] == 'default':
                return parts[2]  
    except Exception:
        return None

def get_subnet(ip_cidr):
    try:
        iface = ipaddress.IPv4Interface(ip_cidr)
        return str(ipaddress.IPv4Network(f"{iface.ip}/24", strict=False))
    except Exception:
        return None

def get_connected_ssid(interface):
    try:
        output = subprocess.check_output(
            ['iwgetid', interface, '--raw'],  # --raw returns SSID with no label
            stderr=subprocess.DEVNULL
        ).decode().strip()
        return output if output else None
    except Exception:
        return None

def check_network_profile(ssid, protect_interface, bssid):
    if not ssid or ssid == "<broadcast>":
        return 0
    ip_cidr = get_interface_ip(protect_interface)
    if not ip_cidr:
        return 0
    current_subnet = get_subnet(ip_cidr)
    if not current_subnet:
        return 0 
    current_gateway = get_default_gateway(protect_interface)
    if not current_gateway:
        return 0 
    if ssid not in ssid_network_profiles:
        ssid_network_profiles[ssid] = {
            'subnet': current_subnet,
            'gateway': current_gateway
        }
        logging.info(
            f"[NETWORK PROFILE] Stored baseline for SSID '{ssid}': "
            f"subnet={current_subnet} gateway={current_gateway}"
        )
        return 0
    stored = ssid_network_profiles[ssid]
    score = 0
    if current_subnet != stored['subnet']:
        logging.warning(
            f"[NETWORK PROFILE] Subnet mismatch for SSID '{ssid}' on {bssid}: "
            f"expected {stored['subnet']}, got {current_subnet}"
        )
        print(f"\n[NETWORK PROFILE] Subnet mismatch for SSID '{ssid}'")
        print(f"  BSSID: {bssid}")
        print(f"  Expected subnet: {stored['subnet']}")
        print(f"  Current subnet:  {current_subnet}")
        print(f"  Score +{SCORE_SUBNET_CHANGE}\n")
        score += SCORE_SUBNET_CHANGE
        ssid_network_profiles[ssid]['subnet'] = current_subnet
    elif current_gateway != stored['gateway']:
        logging.warning(
            f"[NETWORK PROFILE] Gateway mismatch for SSID '{ssid}' on {bssid}: "
            f"expected {stored['gateway']}, got {current_gateway}"
        )
        print(f"\n[NETWORK PROFILE] Gateway mismatch for SSID '{ssid}'")
        print(f"  BSSID: {bssid}")
        print(f"  Expected gateway: {stored['gateway']}")
        print(f"  Current gateway:  {current_gateway}")
        print(f"  Score +{SCORE_GATEWAY_CHANGE}\n")
        score += SCORE_GATEWAY_CHANGE
        ssid_network_profiles[ssid]['gateway'] = current_gateway  
    return score

# ACTIVE PROBING
def generate_active_probe_ssids(count=ACTIVE_PROBE_COUNT):
    patterns = [
        lambda: ''.join(random.choices(string.ascii_letters + string.digits, k=8)),
        lambda: f"Network_{random.randint(1000, 9999)}",
        lambda: f"WiFi-{random.choice(['Home', 'Guest', 'Office'])}-{random.randint(10,99)}",
    ]
    ssids = [p() for p in patterns]  # one from each pattern
    while len(ssids) < count:
        ssids.append(random.choice(patterns)())
    return ssids[:count]

def send_active_probe(interface, random_ssids):
    logging.info(f"[ACTIVE PROBE] Sending {len(random_ssids)} probes: {random_ssids}")
    detector_mac = get_if_hwaddr(interface)
    for ssid in random_ssids:
        probe_req = (
            RadioTap() / # radio layer header required by scapy for injection
            Dot11(type=0, subtype=4, # type=0 management frame, subtype=4 probe request
                  addr1="ff:ff:ff:ff:ff:ff",
                  addr2=detector_mac,
                  addr3="ff:ff:ff:ff:ff:ff") /
            Dot11ProbeReq() / # probe request frame body
            Dot11Elt(ID="SSID", info=ssid) /
            Dot11Elt(ID="Rates", info="\x82\x84\x8b\x96\x0c\x12\x18\x24") # supported data rates
        )
        sendp(probe_req, iface=interface, verbose=False)
        time.sleep(0.1)

def trigger_active_probe(bssid, interface, reason="manual"):
    with active_probe_lock:
        if bssid in active_probe_pending or is_blacklisted(bssid):
            return  # already pending
        test_ssids = generate_active_probe_ssids(ACTIVE_PROBE_COUNT)
        print(f"\n[ACTIVE PROBE] against {bssid}")
        print(f"  Reason: {reason}")
        print(f"  Test SSIDs: {test_ssids}")
        print(f"  Awaiting response\n")
        send_active_probe(interface, test_ssids)
        active_probe_pending[bssid] = {
            'test_ssids': test_ssids,    # stored so check_active_responses knows what to look for
            'start_time': time.time()
        }
        logging.info(f"[ACTIVE PROBE] sent to {bssid} reason={reason}")

def check_active_responses(interface, deauth_enabled):
    while not _enforcer_stop.is_set():
        time.sleep(8)
        to_reprobe = []
        with active_probe_lock:
            now = time.time()
            for bssid in list(active_probe_pending.keys()):
                pending = active_probe_pending[bssid]
                if now - pending['start_time'] > 3:
                    test_ssids = pending['test_ssids']
                    responded = any(
                        ssid in test_ssids
                        for ssid, _ in probe_responses.get(bssid, [])
                    ) 
                    print(f"\n[ACTIVE CHECK] {bssid}")
                    print(f"Test SSIDs sent: {test_ssids}")
                    print(f"SSIDs seen: {set(s for s, _ in probe_responses.get(bssid,[]))}")
                    print(f"Responded to fake SSIDs: {responded}")
                    if responded:
                        response_count = sum(
                            1 for ssid, _ in probe_responses.get(bssid, [])
                            if ssid in test_ssids
                        )
                        if response_count >= 3:
                            print(f"KARMA CONFIRMED {bssid} responded to {response_count}/{ACTIVE_PROBE_COUNT} fake probes\n")
                            confirm_karma_attack(bssid, "active probing")
                            if deauth_enabled:
                                send_deauth(interface, bssid)
                        elif response_count == 2:
                            print(f"SUSPICIOUS: {bssid} responded to {response_count}/{ACTIVE_PROBE_COUNT} fake SSIDs")
                            print(f"repeating active probing.\n")
                            logging.warning(
                                f"[ACTIVE] {bssid} responded to {response_count}/{ACTIVE_PROBE_COUNT} fake SSIDs repeating active probing"
                            )
                            already_detected.discard(bssid)
                            to_reprobe.append(bssid)
                        else:
                            print(f"INCONCLUSIVE: {bssid} responded to {response_count}/{ACTIVE_PROBE_COUNT} fake SSIDs")
                            logging.info(
                                f"[ACTIVE] {bssid} responded to {response_count}/{ACTIVE_PROBE_COUNT} fake SSIDs"
                            )
                    else:
                        seen = set(s for s, _ in probe_responses.get(bssid, []))
                        commit_ssids(bssid, seen)
                        current_score = suspicion_scores.get(bssid, 0)
                        reduced_score = max(0, current_score - SCORE_PROBE_PASS_REDUCTION)
                        suspicion_scores[bssid] = reduced_score
                        print(f"No response to fake SSIDs — likely legitimate.")
                        print(f"Committed {len(seen)} SSIDs to known set.")
                        print(f"Score reduced: {current_score} -> {reduced_score}")
                        if reduced_score >= SUSPICION_SCORE:
                            already_detected.discard(bssid)
                            already_logged_passive.discard(bssid)
                            logging.warning(f"[ACTIVE] {bssid} passed probe but score still {reduced_score} — re-enabling detection")
                        if reduced_score <= 0 and bssid in greylist:
                            del greylist[bssid]
                            save_greylist()
                            already_logged_passive.discard(bssid)
                            already_detected.discard(bssid)
                            print(f"{bssid} removed from greylist.")
                            logging.info(f" {bssid} removed from greylist")
                        elif bssid in greylist:
                            update_greylist_score(bssid, reduced_score)
                        else:
                            logging.info(
                                f"[ACTIVE] {bssid} probe passed, score reduced to {reduced_score}"
                            )
                        print()
                    del active_probe_pending[bssid]
        for bssid in to_reprobe:
            trigger_active_probe(bssid, interface, reason="repeating active probing")

# TERMINAL OUTPUT

def log_probe_response(bssid, ssid, channel, rssi):
    fingerprint = ap_fingerprints.get(bssid, {})
    known_for = time.time() - fingerprint.get('first_seen', time.time()) 
    known_age = f"{known_for:.0f}s" if known_for > 1 else "NEW"  
    status = ""
    if is_greylisted(bssid):
        status = " [GREY]" 
    elif is_mode_b(bssid):
        status = " [MODE-B] [WARNED]"
    print(f"[PKT] {bssid}  ch={channel}  rssi={rssi}dBm  known={known_age}  ssid={repr(ssid)}{status}")

def print_score_update(bssid, score, prev_score):
    if score == prev_score:
        return
    print(f"\n[SCORE] {bssid}  {prev_score} -> {score}")
    logging.info(f"[SCORE] {bssid} score updated {prev_score} -> {score}")
    if score >= SUSPICION_SCORE:
        print(f"Suspicion threshold breached, active probing started")
        logging.warning(f"[SCORE] {bssid} breached threshold with score {score}")
    print()

# STAGE 1: PASSIVE DETECTION.
def passive_detection(bssid, ssid, channel, rssi):
    now = time.time()
    cleanup()
    if is_whitelisted(bssid):
        return
    if is_blacklisted(bssid):
        return
    update_fingerprint(bssid, rssi, channel)
    log_probe_response(bssid, ssid, channel, rssi)
    probe_responses[bssid].append((ssid, now))
    seen_ssids = set(s for s, _ in probe_responses[bssid])  # _ discards timestamp only SSID needed
    if is_mode_b(bssid):
        unique = get_unique_ssids(bssid, seen_ssids) 
        if unique and bssid not in already_detected:
            already_detected.add(bssid)
            entry = get_known_entry(bssid)
            print(f"\n[MODE B] unique SSID detected from known device {bssid}")
            print(f"unique SSIDs: {unique}")
            print(f"Committed set size: {len(entry['committed'])}")
            print(f"Sending active probe.\n")
            logging.warning(
                f"[MODE B] {bssid} unique_ssids={unique}"
                f"committed={len(entry['committed'])}"
            )
            trigger_active_probe(bssid, _current_interface, reason="Device in mode B advertised an additional SSID")
        return
    prev_score = suspicion_scores.get(bssid, 0)
    score = unique_ssid_score(bssid, seen_ssids)
    score += get_rssi_consistency_score(bssid)
    score += get_sudden_appearance_score(bssid, rssi)
    score += get_newcomer_strength_score(bssid, ssid)
    suspicion_scores[bssid] = score
    print_score_update(bssid, score, prev_score)
    if score >= SUSPICION_SCORE:
        if bssid not in already_logged_passive:
            already_logged_passive.add(bssid)
            logging.warning(
                f"[PASSIVE] THRESHOLD {bssid} score={score}"
                f"unique_ssids={get_unique_ssids(bssid, seen_ssids)}"
                f"seen={seen_ssids}"
            )
        if bssid not in already_detected:
            already_detected.add(bssid)
            fingerprint = ap_fingerprints.get(bssid, {})
            print(f"\n[STAGE 1] PASSIVE THRESHOLD — {bssid}")
            print(f"  Score: {score}")
            print(f"  unique SSIDs: {get_unique_ssids(bssid, seen_ssids)}")
            print(f"  Channels: {fingerprint.get('channels', 'unknown')}")
            add_to_greylist(
                bssid,
                score=score,
                reason=f"passive threshold — {len(get_unique_ssids(bssid, seen_ssids))} unique SSIDs",
                from_blacklist=False,
                interface=_current_interface
            )

# CONFIRMATION

def confirm_karma_attack(bssid, detection_method):
    add_to_blacklist(bssid, detection_method=detection_method)
    fingerprint = ap_fingerprints.get(bssid, {})
    rssi_samples = fingerprint.get('rssi_samples', [])
    avg_rssi_str = (
        f"{sum(r for r,_ in rssi_samples)/len(rssi_samples):.1f} dBm"
        if rssi_samples else "unknown"
    )
    logging.critical(
        f"KARMA ATTACK CONFIRMED | bssid={bssid} | method={detection_method} | "
        f"score={suspicion_scores.get(bssid,'N/A')} | "
        f"ssids={set(s for s, _ in probe_responses.get(bssid,[]))} | "
        f"channels={fingerprint.get('channels','unknown')} | avg_rssi={avg_rssi_str}"
    )
    print("\n" + "=" * 60)
    print("KARMA ATTACK CONFIRMED")
    print("=" * 60)
    print(f"BSSID: {bssid}")
    print(f"Detection method: {detection_method}")
    print(f"Time: {datetime.now().strftime('%H:%M:%S %d/%m/%Y')}")
    print(f"Score: {suspicion_scores.get(bssid,'N/A')}")
    print(f"SSIDs responded to: {set(s for s, _ in probe_responses.get(bssid,[]))}")
    print(f"Channels seen: {fingerprint.get('channels','unknown')}")
    print(f"Avg RSSI:{avg_rssi_str}")
    print(f"Device blacklisted.")
    print("=" * 60 + "\n")

def send_deauth(interface, target_bssid, client_mac=None, count=10):
    if client_mac is None:
        client_mac = get_if_hwaddr(interface)
    logging.warning(f"[DEAUTH] Sending {count} frames to {target_bssid}")
    deauth1 = (RadioTap() /
               Dot11(type=0, subtype=12,# subtype=12 is deauthentication
                     addr1=client_mac,
                     addr2=target_bssid,# appearing to come from the rogue AP
                     addr3=target_bssid) /
               Dot11Deauth(reason=7))
    deauth2 = (RadioTap() /
               Dot11(type=0, subtype=12,
                     addr1=target_bssid,# frame addressed to the rogue AP
                     addr2=client_mac,
                     addr3=target_bssid) /
               Dot11Deauth(reason=7))
    for _ in range(count):
        sendp(deauth1, iface=interface, verbose=False)#this frame spoofs the rogue AP telling clients that recieve it that they have been deauthenticated
        sendp(deauth2, iface=interface, verbose=False)#this frame spoofs a client informing the rogue ap that the client has disconnected
        time.sleep(0.1)
    logging.warning(f"[DEAUTH] Complete — {count} frames sent to {target_bssid}")

# PACKET HANDLER
_current_interface = None

def packet_handler(pkt):
    if not pkt.haslayer(Dot11ProbeResp):
        return
    try:
        bssid = pkt.addr2
        ssid = None
        if Dot11Elt in pkt:
            elt = pkt[Dot11Elt]
            while elt:#loop through until ssid found
                if elt.ID == 0:
                    ssid = elt.info.decode('utf-8', errors='ignore')
                    break
                elt = elt.payload.getlayer(Dot11Elt)
        if not ssid or ssid == "":
            ssid = "<broadcast>"
        channel = None
        if Dot11Elt in pkt:
            elt = pkt[Dot11Elt]
            while elt:
                if elt.ID == 3 and len(elt.info) >= 1:#ID==3 grabs the channel the SSID is on 
                    channel = elt.info[0]
                    break
                elt = elt.payload.getlayer(Dot11Elt)
        rssi = None
        if pkt.haslayer(RadioTap):
            try:
                rssi = pkt[RadioTap].dBm_AntSignal
            except AttributeError:
                pass#not all wireless drivers provide signal strength or other physical identifiers
        if channel is None:
            channel = 0
        if rssi is None:
            rssi = -100
        if is_blacklisted(bssid):
            return
        if channel not in (0, 11):#Channel is lockked to channel 11 to avoid getting readings from other channels in testing
            return
        passive_detection(bssid, ssid, channel, rssi)
    except Exception as e:
        logging.error(f"[PACKET HANDLER] {e}")


def review_greylist_at_startup(interface):
    if not greylist:
        return
    print("\n" + "=" * 60)
    print(f"GREYLIST REVIEW:{len(greylist)} device(s) from previous sessions")
    print("=" * 60)
    for bssid, entry in list(greylist.items()):
        ts = entry.get('timestamp', 0)
        score = entry.get('score', '?')
        reason = entry.get('reason', 'unknown')
        age_hrs = (time.time() - ts) / 3600#convert to hours
        from_bl = entry.get('from_blacklist', False)
        known_entry = known_ssids.get(bssid, {})
        committed = known_entry.get('committed', set())
        mode_b = known_entry.get('mode_b', False)
        print(f"\n  BSSID: {bssid}")
        print(f"  Score: {score}")
        print(f"  Reason: {reason}")
        print(f"  Greylisted: {age_hrs:.1f} hours ago")
        print(f"  From blacklist: {from_bl}")
        print(f"  Committed SSIDs ({len(committed)}): {committed or 'none'}")
        print(f"  Mode B: {mode_b}")
        matches, fingerprint_reason = fingerprint_matches_greylist(bssid)
        print(f"  Fingerprint: {fingerprint_reason}")
        if not matches:
            print(f"FINGERPRINT MISMATCH. AP likely legitiamate and reconfigured")
            print(f"Skipping. To remove: delete entry from {GREYLIST_FILE}")
            continue
        if mode_b:
            print(f"  WARNING: This device has exceeded {MODE_B_THRESHOLD} "
                  f"committed SSIDs. This BSSID will trigger active probing immediately upon advertising a new SSID.")
        try:
            resp = input(f"\n  Actively probe {bssid}? [Y/N]: ").strip().lower()
        except EOFError:
            resp = 'n'
        if resp == 'y':
            trigger_active_probe(bssid, interface, reason="user-requested greylist review")
            print(f"  Probe dispatched. Results will appear in monitoring output.")
        else:
            print(f"  Skipped. {bssid} remains on greylist.")
    print("\n" + "=" * 60 + "\n")

# PREVENTION
def check_networkmanager():
    result = subprocess.run(
        ['systemctl', 'is-active', 'NetworkManager'],
        capture_output=True, text=True
    )
    if result.stdout.strip() != 'active':
        logging.warning(
            "[PREVENTION] NetworkManager not running  "
            "autoconnect disable, passive scan, and enforcer will not function."
        )
        return False
    return True

def randomise_mac(interface):
    subprocess.run(['ip', 'link', 'set', interface, 'down'])
    subprocess.run(['macchanger', '-r', interface])
    subprocess.run(['iw', 'dev', interface, 'set', 'type', 'monitor'])
    subprocess.run(['ip', 'link', 'set', interface, 'up'])
    subprocess.run(['iw', 'dev', interface, 'set', 'channel', '11'])
    logging.info(f"[PREVENTION] MAC randomised on {interface}")

def disable_autoconnect_client(protect_interface):
    try:
        subprocess.run([
            'nmcli', 'device', 'set', protect_interface,
            'autoconnect', 'no'
        ], check=True)
        logging.info(f"[PREVENTION] Disabled auto-connect on {protect_interface}")
    except Exception as e:
        logging.error(f"[PREVENTION] Failed to disable autoconnect on {protect_interface}: {e}")

def enable_passive_scan_only(protect_interface):
    # Suppresses directed probe requests for hidden networks on the protect interface
    try:
        output = subprocess.check_output(
            ['nmcli', '-t', '-f', 'NAME,TYPE', 'connection', 'show']
        ).decode().strip().split('\n')
        suppressed = 0
        for conn in output:
            if '802-11-wireless' not in conn:
                continue
            name = conn.split(':')[0]
            subprocess.run([
                'nmcli', 'connection', 'modify', name,
                '802-11-wireless.hidden', 'no'#stop sending directed probes for this SSID
            ], check=False)# check=False so failure on one connection doesn't abort the loop
            suppressed += 1
        subprocess.run(
            ['iwconfig', protect_interface, 'essid', 'any'],#allow connection to any SSID passively
            capture_output=True
        )
        logging.info(f"[PREVENTION] Passive scan enabled, {suppressed} connections updated")
    except Exception as e:
        logging.error(f"[PREVENTION] Passive scan suppression failed: {e}")

# ENFORCER

def get_connected_bssid(interface):
    try:
        output = subprocess.check_output(
            ['iw', interface, 'link'],
            stderr=subprocess.DEVNULL
        ).decode()
        if "Connected to" not in output:
            return None
        for line in output.splitlines():
            if line.strip().startswith("Connected to"):
                return line.strip().split()[2].lower()
    except subprocess.CalledProcessError:
        return None
    except Exception as e:
        logging.error(f"[ENFORCER] Failed to read link state: {e}")
        return None

def enforce_blacklist(protect_interface, interface, poll_interval=2):
    logging.info(f"[ENFORCER] Started on {protect_interface}")
    while not _enforcer_stop.is_set():
        connected_bssid = get_connected_bssid(protect_interface)
        if connected_bssid:
            if connected_bssid in {b.lower() for b in blacklist}:
                print(f"\n[ENFORCER] Connected to blacklisted BSSID: {connected_bssid}")
                result = subprocess.run(
                    ['nmcli', 'device', 'disconnect', protect_interface],
                    capture_output=True, text=True
                )
                if result.returncode == 0:
                    print(f"Disconnected successfully.")
                    logging.warning(
                        f"[ENFORCER] Disconnected {protect_interface} from "
                        f"blacklisted BSSID {connected_bssid}"
                    )
                else:
                    print(f"ERROR: Disconnect failed: {result.stderr.strip()}")
                    logging.error(f"[ENFORCER] Disconnect failed: {result.stderr.strip()}")
                enforcer_warned_bssids.discard(connected_bssid)# clear so warning fires again if reconnected
            elif is_greylisted(connected_bssid):
                if connected_bssid not in enforcer_warned_bssids:
                    enforcer_warned_bssids.add(connected_bssid)
                    gl_entry = greylist[connected_bssid]
                    print(f"\n[WARNING] Connected to GREYLISTED BSSID: {connected_bssid}")
                    print(f"This device was previously flagged as suspicious.")
                    print(f"Score: {gl_entry.get('score','?')}")
                    print(f"Reason: {gl_entry.get('reason','?')}\n")
                    logging.warning(
                        f"[ENFORCER] Greylisted BSSID {connected_bssid} connected on {protect_interface}"
                    )
            if is_mode_b(connected_bssid):
                if connected_bssid not in enforcer_warned_bssids:
                    enforcer_warned_bssids.add(connected_bssid)
                    entry = get_known_entry(connected_bssid)
                    print(f"\n[WARNING] Connected to warned BSSID: {connected_bssid}")
                    print(f"This AP has exceeded {MODE_B_THRESHOLD} committed SSIDs.")
                    print(f"Committed SSIDs: {entry['committed']}")
                    print(f"This session will not be interrupted, however this BSSID should be monitored, Proceed with caution.\n")
                    logging.warning(
                        f"[ENFORCER] Warned BSSID {connected_bssid} associated on "
                        f"{protect_interface}"
                    )
            connected_ssid = get_connected_ssid(protect_interface)
            profile_score = check_network_profile(connected_ssid, protect_interface, connected_bssid)
            if profile_score:
                new_score = suspicion_scores.get(connected_bssid, 0) + profile_score
                suspicion_scores[connected_bssid] = new_score
                if is_greylisted(connected_bssid):
                    update_greylist_score(connected_bssid, new_score)
                print(f"[ENFORCER] Score for {connected_bssid} -> {new_score} "
                      f"(+{profile_score} network profile mismatch)")
                if interface:
                    if is_mode_b(connected_bssid):
                        trigger_active_probe(
                            connected_bssid, interface,
                            reason="Mode B network profile mismatch"
                        )
                    elif new_score >= SUSPICION_SCORE:
                        trigger_active_probe(
                            connected_bssid, interface,
                            reason="network profile mismatch crossed threshold"
                        )
        else:
            enforcer_warned_bssids.discard(connected_bssid) if connected_bssid else None# clear on disconnect so warning fires again on reconnection
        _enforcer_stop.wait(poll_interval)
    logging.info("[ENFORCER] Stopped cleanly")
#MAIN
def main():
    global SUSPICION_SCORE, _current_interface
    parser = argparse.ArgumentParser(
        description='KARMA Attack Detection and Prevention System',
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog=(
            'Usage:\n'
            '  sudo python3 karma_detector.py -i wlan0 --protect-interface wlan1\n'
        )
    )
    parser.add_argument('-i', '--interface', required=True,
                        help='Interface in monitor mode')
    parser.add_argument('--protect-interface', required=True,
                        help='interface you intend to connect to the wireless network with ')
    parser.add_argument('--whitelist', nargs='+', metavar='BSSID',
                        help='APs to exclude from detection procedures')
    parser.add_argument('--clear-state', action='store_true',
                        help='Clear all stored information including greylist, blacklist and other')
    parser.add_argument('--threshold', type=int, default=SUSPICION_SCORE,
                        help=f'Suspicion score threshold when breached triggers, active probing, default: {SUSPICION_SCORE})')
    parser.add_argument('--enable-deauth', action='store_true',
                        help='Send deauth frames on confirmed KARMA detection.')
    args = parser.parse_args()
    SUSPICION_SCORE = args.threshold
    _current_interface = args.interface
    deauth_enabled = args.enable_deauth
    protect_iface = args.protect_interface
    if args.whitelist:
        for entry in args.whitelist:
            try:
                mac = ':'.join(entry.split(':')[:6])
                whitelist[mac] = entry
                logging.info(f"[WHITELIST] Added: {mac}")
            except Exception:
                logging.error(f"[WHITELIST] Invalid format: {entry}")
    if args.clear_state:
        blacklist.clear()
        whitelist.clear()
        greylist.clear()
        known_ssids.clear()
        already_detected.clear()
        already_logged_passive.clear()
        ap_fingerprints.clear()
        probe_responses.clear()
        suspicion_scores.clear()
        ssid_network_profiles.clear()
        ssid_rssi_baselines.clear()
        for f in [GREYLIST_FILE, KNOWN_SSIDS_FILE]:
            if os.path.exists(f):
                os.remove(f)
        logging.info("[INIT] All states are cleared")
        print("[INIT] All states are cleared")
    load_greylist()
    load_known_ssids()
    randomise_mac(args.interface)
    if check_networkmanager():
        enable_passive_scan_only(protect_iface)
        try:
            disable_autoconnect_client(protect_iface)
        except Exception as e:
            logging.error(f"[INIT] Failed to disable autoconnect: {e}")
    else:
        print("[PREVENTION] Network manager not detected, prevention stack cant be run.")
    print("=" * 60)
    print("KARMA Attack Detection and Prevention System")
    print("=" * 60)
    print(f"Monitor interface: {args.interface}")
    print(f"Protect interface: {protect_iface}")
    print(f"Deauth: {'ENABLED (lab use only)' if deauth_enabled else 'Disabled'}")
    print(f"Log: {LOG_FILE}")
    print(f"Greylisted APs: {len(greylist)}")
    print(f"Known BSSIDs: {len(known_ssids)}")
    print("=" * 60)
    if deauth_enabled:
        print("Deauth frames enabled.")
        print("=" * 60)
    if greylist:
        review_greylist_at_startup(args.interface)
    print()
    print("Starting... Press Ctrl+C to stop")
    print()
    checker = threading.Thread(
        target=check_active_responses,
        args=(args.interface, deauth_enabled),
        daemon=True
    )
    checker.start()
    enforcer = threading.Thread(
        target=enforce_blacklist,
        args=(protect_iface, args.interface,),
        daemon=True
    )
    enforcer.start()
    logging.info("[INIT] Active probe checker and enforcer started")
    try:
        sniff(
            iface=args.interface,
            prn=packet_handler,
            store=False,
            monitor=True
        )
    except KeyboardInterrupt:
        _enforcer_stop.set()
        confirmed = {
            b: e for b, e in blacklist.items()
            if isinstance(e, dict) and e.get('confirmed_karma')
        }
        mode_b_devices = {
            b: e for b, e in known_ssids.items() if e.get('mode_b')
        }
        print()
        print("=" * 60)
        print("SESSION SUMMARY")
        print("=" * 60)
        print(f"KARMA APs confirmed:{len(confirmed)}")
        print(f"Total blacklisted:{len(blacklist)}")
        print(f"Greylisted:{len(greylist)}")
        if confirmed:
            print()
            print("  Confirmed KARMA APs:")
            for bssid, entry in confirmed.items():
                method = entry.get('detection_method', 'unknown')
                ts = datetime.fromtimestamp(entry['timestamp']).strftime('%H:%M:%S')
                print(f"    {bssid}  method={method}  detected={ts}")
        if greylist:
            print()
            print("Greylisted:")
            for bssid, entry in greylist.items():
                print(f"{bssid}  score={entry.get('score','?')}  reason={entry.get('reason','?')}")
        print()
        print(f"Log:{LOG_FILE}")
        print(f"Greylist:{GREYLIST_FILE}")
        print(f"Known:{KNOWN_SSIDS_FILE}")
        print("=" * 60)
    except Exception as e:
        logging.error(f"[FATAL] {e}")
        raise

if __name__ == "__main__":
    main()
                