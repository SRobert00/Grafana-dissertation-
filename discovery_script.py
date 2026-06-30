#!/usr/bin/env python3
"""
=============================================================================
Self-Expanding Network Discovery Script
=============================================================================
CONCEPT:
    Inspired by NetXMS network topology discovery. Rather than requiring
    an administrator to manually list every subnet, this script starts from
    a small set of seed networks and expands its knowledge of the network
    autonomously by reading ARP tables from SNMP-capable devices.

    The algorithm is a Breadth-First Search (BFS) through the network:

        1. Load known networks from the networks file
        2. Scan each network with ICMP ping
        3. For every SNMP-capable device found, read its ARP table
        4. Extract IP addresses from the ARP table
        5. Infer which subnets those IPs belong to
        6. If any subnet is new (never scanned before), add it to the queue
           and save it to the networks file
        7. Repeat from step 2 with the new networks
        8. Stop when no new networks are discovered

    This means the script learns the topology of the entire network
    automatically over successive runs, even if the administrator only
    provided a single seed subnet at the start.

DEVICE CLASSIFICATION:
    Every device nmap finds as 'up' is recorded. Devices are tagged with
    their discovery method:
      - "snmp"      : Responded to both ICMP and SNMP — fully monitored
      - "icmp_only" : Responded to ICMP ping only — exists but needs SNMP

FILES MANAGED BY THIS SCRIPT:
    /etc/telegraf/networks.json         — Known networks (seed + auto-discovered)
    /etc/telegraf/device_registry.json  — All known devices and their status
    /etc/telegraf/telegraf.d/*.conf     — Auto-generated Telegraf SNMP configs
    /etc/prometheus/targets/*.json      — Prometheus service discovery targets
    /var/log/network_discovery.log      — Full run log

DEPENDENCIES:
    sudo apt install -y nmap python3-pip
    sudo pip3 install "pysnmp<6" python-nmap --break-system-packages

USAGE:
    sudo python3 discovery.py

SCHEDULE (runs daily at 2am):
    0 2 * * * /usr/bin/python3 /etc/telegraf/discovery.py >> /var/log/network_discovery.log 2>&1
=============================================================================
"""

import os
import json
import subprocess
import logging
import ipaddress
import signal
import time
from datetime import datetime
from collections import deque  # Double-ended queue — used for BFS network search
import multiprocessing
import nmap
from pysnmp.hlapi import (
    getCmd, nextCmd,            # getCmd for single OID, nextCmd for table walking
    SnmpEngine,
    CommunityData,
    UdpTransportTarget,
    ContextData,
    ObjectType,
    ObjectIdentity
)
import yaml
from manuf import manuf




# pysnmp is built on asyncio, and an asyncio event loop does not survive
# fork() - a forked child inherits invalid loop/socket state and all SNMP
# calls fail instantly. Using 'spawn' starts each worker as a fresh
# interpreter with its own clean asyncio loop, so SNMP works in workers.
try:
    multiprocessing.set_start_method("spawn")
except RuntimeError:
    pass  
# ─── LOGGING ─────────────────────────────────────────────────────────────────
logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s [%(levelname)s] %(message)s",
    handlers=[
        logging.StreamHandler(),
        logging.FileHandler("/var/log/network_discovery.log")
    ]
)
logger = logging.getLogger(__name__)

# Module-level dictionary that accumulates IP-to-MAC mappings across
# all ARP walks during a single discovery run and resets each main itteration. 
mac_database = {}

_mac_parser = manuf.MacParser()
# =============================================================================
# CONFIGURATION — Edit this section before first run
# =============================================================================
CONFIG = {

    # ── FILE PATHS ────────────────────────────────────────────────────────
    # The networks file stores all known subnets — seed and auto-discovered.
    # The script reads this file at startup and writes new subnets to it
    # whenever ARP table walking reveals a previously unknown network.
    "networks_file":          "/etc/telegraf/networks.json",
    "registry_file":          "/etc/telegraf/device_registry.json",
    "telegraf_config_dir":    "/etc/telegraf/telegraf.d",
    "prometheus_targets_dir": "/etc/prometheus/targets",

    # ── SNMP SETTINGS ─────────────────────────────────────────────────────
    "snmp_version":  2,
    "snmp_timeout":  1,
    "snmp_retries":  0,

    "snmp_max_parallel": 25, #devices concurrently per identification
    "snmp_identify_timeour": 30, #hard per-device kill in seconds

    # ── ARP TABLE SETTINGS ────────────────────────────────────────────────
    # Maximum number of IPs to extract from a single device's ARP table.
    # Large core routers can have thousands of ARP entries — this cap
    # prevents the script from spending too long on a single device.
    "arp_max_entries": 500,
    "arp_walk_timeout": 60,
    
    # Subnets to never add to the scan queue even if found in ARP tables.
    "excluded_subnets": [
        "127.0.0.0/8",      # Loopback 
        "169.254.0.0/16",   # Link-local 
        "224.0.0.0/4",      # Multicast 
        "255.255.255.255/32",# Broadcast
    ],

    # ── NMAP SETTINGS ─────────────────────────────────────────────────────
    # -PE   : ICMP echo probe (ping) — catches devices without SNMP
    # -PS   : TCP packets to commonly opened ports to detect any live devices 
    # -sU   : UDP scan
    # -T4   : Fast timing 
    "nmap_arguments": "-PE -PS23,22,21,80,443 -sn -T4",

    # Discovery settings
    "identify_timeout": 30,

}

# ─── OID DEFINITIONS ─────────────────────────────────────────────────────────
OID_SYSDESCR    = "1.3.6.1.2.1.1.1.0"
OID_SYSNAME     = "1.3.6.1.2.1.1.5.0"
OID_SYSLOCATION = "1.3.6.1.2.1.1.6.0"

# ipNetToMediaNetAddress — the IP address column of the ARP table.
# This OID subtree (1.3.6.1.2.1.4.22.1.3) contains one row per ARP entry.
# The OID structure is: prefix.ifIndex.ipAddress
# Example: 1.3.6.1.2.1.4.22.1.3.1.10.1.190.142
# The last four numbers (10.1.190.142) ARE the IP address of the ARP entry.
OID_ARP_TABLE = "1.3.6.1.2.1.4.22.1.3"

# ipRouteTable — the routing table, used to find accurate subnet masks.
# 1.3.6.1.2.1.4.21.1.1 = ipRouteDest (destination network)
# 1.3.6.1.2.1.4.21.1.11 = ipRouteMask (subnet mask for that route)
OID_ROUTE_DEST = "1.3.6.1.2.1.4.21.1.1"
OID_ROUTE_MASK = "1.3.6.1.2.1.4.21.1.11"


# =============================================================================
# VENDOR OID LIBRARY 
# =============================================================================
VENDOR_OIDS = {
    "cisco": [
        {"type":"table","name":"cisco_temperature",
         "comment":"Cisco temperature sensors (CISCO-ENVMON-MIB)",
         "oid":"CISCO-ENVMON-MIB::ciscoEnvMonTemperatureStatusTable",
         "fields":[
             {"name":"tempDescription","oid":"CISCO-ENVMON-MIB::ciscoEnvMonTemperatureStatusDescr","is_tag":True},
             {"name":"tempValue",      "oid":"CISCO-ENVMON-MIB::ciscoEnvMonTemperatureStatusValue"},
             {"name":"tempThreshold",  "oid":"CISCO-ENVMON-MIB::ciscoEnvMonTemperatureThreshold"},
             {"name":"tempState",      "oid":"CISCO-ENVMON-MIB::ciscoEnvMonTemperatureState"},
         ]},
        {"type":"table","name":"cisco_fan",
         "comment":"Cisco fan status (CISCO-ENVMON-MIB)",
         "oid":"CISCO-ENVMON-MIB::ciscoEnvMonFanStatusTable",
         "fields":[
             {"name":"fanDescription","oid":"CISCO-ENVMON-MIB::ciscoEnvMonFanStatusDescr","is_tag":True},
             {"name":"fanState",      "oid":"CISCO-ENVMON-MIB::ciscoEnvMonFanState"},
         ]},
        {"type":"field","name":"cisco_cpu",
         "comment":"Cisco CPU 5-minute average (CISCO-PROCESS-MIB)",
         "oid":"CISCO-PROCESS-MIB::cpmCPUTotal5minRev"},
        {"type":"field","name":"cisco_memory_used",
         "comment":"Cisco memory used bytes",
         "oid":"CISCO-MEMORY-POOL-MIB::ciscoMemoryPoolUsed.1"},
        {"type":"field","name":"cisco_memory_free",
         "comment":"Cisco memory free bytes",
         "oid":"CISCO-MEMORY-POOL-MIB::ciscoMemoryPoolFree.1"},
    ],
    "aruba": [
        {"type":"table","name":"aruba_sensor",
         "comment":"Aruba/HP physical sensors (ENTITY-SENSOR-MIB RFC3433)",
         "oid":"ENTITY-SENSOR-MIB::entPhySensorTable",
         "fields":[
             {"name":"sensorType",  "oid":"ENTITY-SENSOR-MIB::entPhySensorType",        "is_tag":True},
             {"name":"sensorValue", "oid":"ENTITY-SENSOR-MIB::entPhySensorValue"},
             {"name":"sensorUnits", "oid":"ENTITY-SENSOR-MIB::entPhySensorUnitsDisplay", "is_tag":True},
             {"name":"sensorStatus","oid":"ENTITY-SENSOR-MIB::entPhySensorOperStatus"},
         ]},
        {"type":"field","name":"aruba_cpu",
         "comment":"Aruba CPU utilisation (HOST-RESOURCES-MIB)",
         "oid":"HOST-RESOURCES-MIB::hrProcessorLoad.1"},
    ],
    "fortinet": [
        {"type":"field","name":"fortinet_cpu",
         "comment":"FortiGate CPU usage (FORTINET-FORTIGATE-MIB)",
         "oid":"FORTINET-FORTIGATE-MIB::fgSysCpuUsage.0"},
        {"type":"field","name":"fgSessionCount",
         "comment":"Fortigate session count",
         "oid":"1.3.6.1.4.1.12356.101.4.1.8.0"},
        {"type":"field","name":"fortinet_memory",
         "comment":"FortiGate memory usage percent",
         "oid":"FORTINET-FORTIGATE-MIB::fgSysMemUsage.0"},
        {"type":"field","name":"fortinet_sessions",
         "comment":"FortiGate active session count",
         "oid":"FORTINET-FORTIGATE-MIB::fgSysSesCount.0"},
        {"type":"table","name":"fortinet_sensor",
         "comment":"FortiGate hardware sensors",
         "oid":"FORTINET-FORTIGATE-MIB::fgHwSensorTable",
         "fields":[
             {"name":"sensorName", "oid":"FORTINET-FORTIGATE-MIB::fgHwSensorEntName",       "is_tag":True},
             {"name":"sensorValue","oid":"FORTINET-FORTIGATE-MIB::fgHwSensorEntValue"},
             {"name":"sensorAlarm","oid":"FORTINET-FORTIGATE-MIB::fgHwSensorEntAlarmStatus"},
         ]},
    ],
    "dell": [
        {"type":"table","name":"dell_temperature",
         "comment":"Dell iDRAC temperature (values in tenths of degree C — divide by 10 in Grafana)",
         "oid":"1.3.6.1.4.1.674.10892.5.4.700.20",
         "fields":[
             {"name":"probeLocation","oid":"1.3.6.1.4.1.674.10892.5.4.700.20.1.8","is_tag":True},
             {"name":"tempReading",  "oid":"1.3.6.1.4.1.674.10892.5.4.700.20.1.6"},
             {"name":"tempStatus",   "oid":"1.3.6.1.4.1.674.10892.5.4.700.20.1.5"},
             {"name":"tempThreshold","oid":"1.3.6.1.4.1.674.10892.5.4.700.20.1.16"},
         ]},
        {"type":"field","name":"dell_overall_health",
         "comment":"Dell iDRAC overall health: 3=ok 4=nonCritical 5=critical",
         "oid":"1.3.6.1.4.1.674.10892.5.2.1.0"},
    ],
    "vmware": [
        {"type":"field","name":"vmware_cpu",
         "comment":"VMware ESXi CPU load — full vSAN monitoring requires VMware API",
         "oid":"HOST-RESOURCES-MIB::hrProcessorLoad.1"},
    ],
    "generic": [
        {"type":"field","name":"generic_cpu",
         "comment":"Generic CPU load (HOST-RESOURCES-MIB)",
         "oid":"HOST-RESOURCES-MIB::hrProcessorLoad.1"},
    ],
}


# =============================================================================
# NETWORKS FILE MANAGEMENT
# The networks file is the persistent list of all subnets the script knows
# about. It grows automatically as ARP table walking reveals new subnets.
# =============================================================================


#Condolidate section. Checks if the ip's come from the same device/router that have the same name
#or if the mac addresses with the same name or from different devices
#If they are from the same device it sends to prometheus a single poll target

import re
from collections import defaultdict

# Module-level cache for classification rules, populated on first use by
# load_classification_rules().
_classification_rules = None

# How far apart the last two bytes of a group's MACs may span and still
# count as "one chassis with a consecutive interface block".
MAC_BLOCK_MAX_SPAN = 256

# sysName patterns that are model-name defaults rather than unique
# hostnames. A group whose sysName matches any of these is NEVER
# consolidated, as a second layer of protection on top of the MAC test.
GENERIC_SYSNAME_PATTERNS = [
    r"^VersaLink",        # Xerox VersaLink model strings (many separate units)
    r"^NPI[0-9A-Fa-f]{6}$",  # HP/Xerox factory-default hostnames
    r"^No Such Object",   # SNMP error text that got stored as a name
    r"^$",                # empty sysName
]

def load_discovery_config():
    """
    Load site-specific configuration (SNMP communities and seed networks)
    from the external config file.
    """
    config_path = CONFIG.get(
        "discovery_config_file",
        "/etc/telegraf/discovery_config.yml"
    )
    try:
        with open(config_path, "r") as f:
            data = yaml.safe_load(f)
    except FileNotFoundError:
        logger.error(f"Discovery config not found at {config_path}. Cannot proceed.")
        raise
    except yaml.YAMLError as e:
        logger.error(f"Discovery config {config_path} has invalid YAML: {e}")
        raise

    communities = data.get("snmp_communities", [])
    seeds = data.get("seed_networks", [])
    if not communities:
        logger.warning(f"No snmp_communities found in {config_path}")
    if not seeds:
        logger.warning(f"No seed_networks found in {config_path}")
    return communities, seeds

_MAC_KEY_RE = re.compile(r"^[0-9a-fA-F]{2}(:[0-9a-fA-F]{2}){5}$")


def is_mac_key(key: str) -> bool:
    """True if a registry key is a MAC address."""
    return bool(_MAC_KEY_RE.match(key))


def _mac_last_byte(mac: str) -> int:
    """
    Return the last bytes of a MAC as a single 0..65535 integer.
    Treating the final bytes as one 16-bit number lets us measure
    how tightly a group's MACs cluster, and handles the case where a
    long interface block rolls over a byte boundary
    """
    return int(mac.split(":")[5], 16)

def _mac_prefix5(mac: str) -> str:
    """
    First Five bytes of a MAC. For a single chassis the first five
    bytes are identical and only the last one move; for separate
    same-vendor devices the fifth byte already differs (they share
    only the 3to4-byte vendor OUI).
    """
    return ":".join(mac.split(":")[:5])


def is_one_chassis(macs: list) -> bool:
    """
    Decide whether a set of MACs belongs to a single multi-interface
    device. The physical signature of one chassis is a CONSECUTIVE
    BLOCK of hardware addresses: the first four bytes identical, and
    the last two bytes spanning only a small range.

    Separate same-model devices (the printers) fail this on both
    counts: they share only the 3-byte vendor OUI, so their fourth
    byte already varies, and their last two bytes are scattered.
    """
    valid = [m for m in macs if _MAC_KEY_RE.match(m)]
    if len(valid) < 2:
        return False  # zero or one MAC: nothing to consolidate

    # All five-byte prefixes must match -> same chassis address range.
    if len({_mac_prefix5(m) for m in valid}) != 1:
        return False

    # The last-byte must cluster tightly (a contiguous block).
    lows = sorted(_mac_last_byte(m) for m in valid)
    return (lows[-1] - lows[0]) <= MAC_BLOCK_MAX_SPAN


def _is_generic_sysname(name: str) -> bool:
    """True if a sysName is a model-name/default pattern, never a host."""
    return any(re.search(p, name) for p in GENERIC_SYSNAME_PATTERNS)


def consolidate_poll_targets(registry: dict) -> list:
    """
    Produce the list of devices that should actually be POLLED, with
    multi-interface infrastructure devices collapsed to one target
    each and everything else left as-is.

    Returns a list of device dicts (the same dicts from the registry),
    exactly one per physical device to poll. The registry itself is
    not modified.
    """
    # Group every entry by its sysName.
    by_name = defaultdict(list)
    for key, entry in registry.items():
        by_name[entry.get("sysName", "unknown")].append((key, entry))

    poll_list = []
    for sysname, members in by_name.items():
        macs = [k for k, _ in members if is_mac_key(k)]

        # Is this group ONE multi-interface chassis? It must have more
        # than one entry, a real hostname (not a model-name default),
        # and MACs that form a consecutive block.
        consolidate = (
            len(members) > 1
            and not _is_generic_sysname(sysname)
            and is_one_chassis(macs)
        )

        if consolidate:
            # One physical device. Pick a single entry to represent it,
            # preferring one that actually has an IP to poll.
            chosen = None
            for _, entry in members:
                if entry.get("primary_ip"):
                    chosen = entry
                    break
            if chosen is None:
                chosen = members[0][1]
            poll_list.append(chosen)
        else:
            # A genuine single device, or several distinct devices
            # sharing a model-name sysName (printers). Keep each entry
            # as its own poll target.
            for _, entry in members:
                poll_list.append(entry)

    return poll_list




def load_networks() -> dict:
    """
    Load the networks file from disk.

    The file has two sections:
      'seed'      — manually configured starting networks
      'discovered'— networks found automatically via ARP table walking

    Returns a dict with keys 'seed' and 'discovered', each a list of strings.
    """
    networks_path = CONFIG["networks_file"]

    if not os.path.exists(networks_path):
        # First run — create the networks file from the seed list in CONFIG.
        logger.info("No networks file found — creating from seed networks in CONFIG.")
        networks = {
            "seed":       CONFIG["seed_networks"],
            "discovered": []
        }
        save_networks(networks)
        return networks

    try:
        with open(networks_path, "r") as f:
            networks = json.load(f)
        seed_count       = len(networks.get("seed", []))
        discovered_count = len(networks.get("discovered", []))
        logger.info(f"Loaded networks file: {seed_count} seed, {discovered_count} auto-discovered")
        return networks
    except json.JSONDecodeError as e:
        logger.error(f"Networks file corrupted: {e}. Falling back to seed networks.")
        return {"seed": CONFIG["seed_networks"], "discovered": []}


def save_networks(networks: dict) -> None:
    """Save the networks dictionary to the networks file."""
    try:
        with open(CONFIG["networks_file"], "w") as f:
            json.dump(networks, f, indent=2)
    except PermissionError:
        logger.error("Permission denied writing networks file. Run with sudo.")


def add_discovered_network(networks: dict, subnet: str) -> bool:
    """
    Add a newly discovered subnet to the networks file if it is not already known.

    Args:
        networks: The current networks dictionary (modified in place).
        subnet:   The subnet string to add, e.g. '10.1.50.0/24'.

    Returns:
        True if the subnet was newly added, False if it already existed.
    """
    all_known = set(networks.get("seed", [])) | set(networks.get("discovered", []))

    if subnet in all_known:
        return False  # Already known — nothing to do

    networks.setdefault("discovered", []).append(subnet)
    save_networks(networks)
    logger.info(f"  [NEW NETWORK] {subnet} added to networks file via ARP discovery")
    return True


def get_all_networks(networks: dict) -> list:
    """Return all known networks (seed + discovered) as a flat list."""
    return networks.get("seed", []) + networks.get("discovered", [])


# =============================================================================
# REGISTRY FUNCTIONS
# =============================================================================

def load_registry() -> dict:
    """Load the persistent device registry from disk."""
    path = CONFIG["registry_file"]
    if not os.path.exists(path):
        logger.info("No existing registry — starting fresh.")
        return {}
    try:
        with open(path, "r") as f:
            registry = json.load(f)
        logger.info(f"Loaded registry: {len(registry)} known devices")
        return registry
    except json.JSONDecodeError as e:
        logger.error(f"Registry corrupted: {e}. Starting fresh.")
        return {}


def save_registry(registry: dict) -> None:
    """Save the complete device registry to disk."""
    try:
        with open(CONFIG["registry_file"], "w") as f:
            json.dump(registry, f, indent=2)
        logger.info(f"Registry saved: {len(registry)} devices")
    except PermissionError:
        logger.error("Permission denied writing registry. Run with sudo.")


def merge_scan_results(registry: dict, scan_results: list, scanned_subnet: str) -> dict:
    """
    Merge scan results into the registry, with support for MAC-based
    deduplication. Devices with the same MAC are merged into a single
    registry entry even if they have multiple IPs.

    Handles three cases:
      1. New device with known MAC - create new-format entry
      2. Existing new-format entry matched by MAC - update IPs
      3. Existing old-format entry matched by IP - migrate to new format

    Devices without a known MAC are stored using IP as the key.
    """
    now = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    clean_results = [d for d in scan_results if d is not None]
    responded_ips = {d["ip"] for d in clean_results}

    # Build a lookup from MAC to existing registry key for fast access
    # to new-format entries. This avoids O(n) scanning on every device.
    mac_to_key = {}
    for key, entry in registry.items():
        entry_mac = entry.get("mac")
        if entry_mac:
            mac_to_key[entry_mac] = key

    # Process each scanned device that responded
    for device_data in clean_results:
        ip = device_data["ip"]
        mac = mac_database.get(ip)
        device_data["mac"] = mac

        if mac and mac in mac_to_key:
            # Case 2: Existing new-format entry matches by MAC.
            # Add the current IP to that entry as an alternative
            existing_key = mac_to_key[mac]
            existing = registry[existing_key]
            existing.update({
                "sysDescr": device_data.get("sysDescr", existing.get("sysDescr")),
                "sysName": device_data.get("sysName", existing.get("sysName")),
                "device_type": device_data.get("device_type", existing.get("device_type")),
                "vendor": device_data.get("vendor", existing.get("vendor")),
                "snmp_status": device_data.get("snmp_status", "ok"),
                "status": "online",
                "last_seen": now,
                "last_online": now,
            })
            # Track this IP if it is new
            if ip != existing.get("primary_ip"):
                alt_ips = existing.setdefault("alternate_ips", [])
                if ip not in alt_ips:
                    alt_ips.append(ip)
                    logger.info(
                        f"  [MERGE]   {ip} merged into {existing_key} "
                        f"(primary: {existing['primary_ip']})"
                    )

        elif mac and ip in registry:
            # Case 3: Old-format entry exists keyed by IP.
            # Migrate it to new format keyed by MAC.
            old_entry = registry.pop(ip)
            old_entry.update({
                **device_data,
                "primary_ip": ip,
                "alternate_ips": old_entry.get("alternate_ips", []),
                "mac": mac,
                "status": "online",
                "last_seen": now,
                "last_online": now,
            })
            registry[mac] = old_entry
            mac_to_key[mac] = mac
            logger.info(f"  [MIGRATE] {ip} -> {mac} (registry key migrated)")

        elif mac:
            # Case 1: Brand new device with known MAC.
            # Create a new-format entry.
            registry[mac] = {
                **device_data,
                "primary_ip": ip,
                "alternate_ips": [],
                "mac": mac,
                "status": "online",
                "first_seen": now,
                "last_seen": now,
                "last_online": now,
                "last_offline": None,
            }
            mac_to_key[mac] = mac
            logger.info(f"  [NEW]     {ip} | {mac} | {device_data.get('sysName')}")

        else:
            # No MAC available for this IP in this run's ARP data.
            # Before falling back to creating a separate IP-keyed entry,
            # it may attach this IP to an existing device if it matches
            # a RELIABLE sysName. The critical safeguard here is that
            # placeholder sysNames such as "unknown" are NOT reliable: many
            # hundreds of SNMP-failed devices all carry sysName "unknown",
            # so matching on it would glue unrelated devices together. We
            # therefore only attempt sysName matching when the scanned
            # sysName is a genuine, administratively meaningful hostname.
            scanned_sysname = device_data.get("sysName")
            matched_existing = False

            # A sysName is only usable as an identifier if it is present and
            # is not one of the placeholder/default values. 
            # This guard prevents the "unknown" magnet bug.
            UNUSABLE_SYSNAMES = {"", "unknown", "n/a", "none", "null"}
            sysname_is_reliable = (
                scanned_sysname is not None
                and scanned_sysname.strip().lower() not in UNUSABLE_SYSNAMES
            )

            if sysname_is_reliable:
                # Walk existing MAC-keyed entries looking for a sysName match.
                # MAC-keyed entries are identified by the presence of primary_ip
                for existing_key, existing in registry.items():
                    if existing.get("primary_ip") is None:
                        # Skip old IP-keyed entries
                        continue
                    existing_sysname = existing.get("sysName")
                    if existing_sysname is None:
                        continue
                    if existing_sysname.strip().lower() in UNUSABLE_SYSNAMES:
                        continue
                    if existing_sysname != scanned_sysname:
                        continue

                    # Found an existing entry with the same reliable sysName.
                    # Treat the scanned IP as one of its alternate addresses.
                    existing.update({
                        "snmp_status": device_data.get("snmp_status", "ok"),
                        "status": "online",
                        "last_seen": now,
                        "last_online": now,
                    })
                    # Add the IP to alternate_ips if it is not the primary
                    # and not already present.
                    if ip != existing.get("primary_ip"):
                        alt_ips = existing.setdefault("alternate_ips", [])
                        if ip not in alt_ips:
                            alt_ips.append(ip)
                            logger.info(
                                f"  [SYSNAME] {ip} merged into {existing_key} "
                                f"by sysName='{scanned_sysname}' "
                                f"(primary: {existing['primary_ip']})"
                            )
                    matched_existing = True
                    break

            if not matched_existing:
                # Either the sysName was a placeholder, no sysName was
                # reported, or no existing entry shares a reliable sysName.
                # Fall back to storing this device keyed by its IP.
                if ip in registry:
                    registry[ip].update({
                        **device_data,
                        "status": "online",
                        "last_seen": now,
                        "last_online": now,
                    })
                else:
                    registry[ip] = {
                        **device_data,
                        "status": "online",
                        "first_seen": now,
                        "last_seen": now,
                        "last_online": now,
                        "last_offline": None,
                    }
                    logger.info(f"  [NEW]     {ip} (no MAC available)")

    return registry
# =============================================================================
# PING DEVICE ALIVE CHECK
# This part generates a config file for telegraf to ping the devices found as online
# If any previously online devices no longer respond there will be a warning for that scenario
# =============================================================================

def write_ping_config(registry: dict) -> None:
    """
    Generate a Telegraf ping input config file from all online devices
    in the registry. This allows Prometheus to detect devices that are
    reachable via ICMP but have lost SNMP capability, and devices that
    have gone completely offline.
    """
    filename = os.path.join(CONFIG["telegraf_config_dir"], "ping_all_devices.conf")

    # Collect all IPs — both online and offline.
    # Offline devices are included so we can detect if they come back
    # via ping before SNMP recovers.
    all_ips = [device["ip"] for device in registry.values()]

    if not all_ips:
        return

    lines = []
    lines.append(f"# Auto-generated by discovery.py on {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}")
    lines.append(f"# Pings all {len(all_ips)} known devices every 60 seconds")
    lines.append(f"# Results exposed at :9273/metrics as ping_* metrics")
    lines.append("")
    lines.append("[[inputs.ping]]")
    lines.append("  urls = [")

    url_lines = [f'    "{ip}"' for ip in sorted(all_ips)]
    lines.append(",\n".join(url_lines))

    lines.append("  ]")
    lines.append('  method = "native"')
    lines.append("  count = 3")
    lines.append("  ping_interval = 1.0")
    lines.append("  deadline = 10")
    lines.append('  interval = "60s"')
    lines.append("")
    lines.append("  # Tags added to every ping metric")
    lines.append("  [inputs.ping.tags]")
    lines.append('    job = "telegraf"')

    try:
        with open(filename, "w") as f:
            f.write("\n".join(lines))
        logger.info(f"  Wrote ping config: {filename} ({len(all_ips)} devices)")
    except PermissionError:
        logger.error(f"Permission denied writing {filename}. Run with sudo.")


# =============================================================================
# ARP TABLE WALKING
# =============================================================================

def arp_walk_worker(ip, community, timeout, retries, max_entries, result_queue):

    """
    Worker function that runs in a separate process to read the ARP table.
    Results are returned to the parent process via a multiprocessing Queue,
    which is a thread-safe and process-safe communication channel

    """
    arp_ips = []
    try:
        for (errorIndication, errorStatus, errorIndex, varBinds) in nextCmd(
            SnmpEngine(),
            CommunityData(community, mpModel=1),
            UdpTransportTarget((ip, 161), timeout=timeout, retries=retries),
            ContextData(),
            ObjectType(ObjectIdentity(OID_ARP_TABLE)),
            lexicographicMode=False
        ):
            if errorIndication or errorStatus:
                break
            for varBind in varBinds:
                oid_str = str(varBind[0])
                parts = oid_str.split(".")
                if len(parts) >= 4:
                    candidate_ip = ".".join(parts[-4:])
                    try:
                        ipaddress.ip_address(candidate_ip)
                        arp_ips.append(candidate_ip)
                        if len(arp_ips) >= max_entries:
                            result_queue.put(arp_ips)
                            return
                    except ValueError:
                        continue
    except Exception:
        pass
    result_queue.put(arp_ips)


def read_arp_table(ip: str, community: str) -> list:
 """
    Read ARP table with a hard timeout enforced by running the SNMP walk
    in a separate process. If the walk takes longer than arp_walk_timeout
    seconds, the process is forcibly terminated and partial results are
    returned. This approach works regardless of what pysnmp is doing
    internally because the timeout is enforced by the operating system
    rather than by Python's signal mechanism.
    """

    # The Queue is the communication channel between parent and child.
    # The worker writes its results to the queue, and the parent reads
    # them after the worker exits.
 result_queue = multiprocessing.Queue()

    # Create the worker process but do not start it yet. The args tuple
    # contains all the data the worker needs to do its job, plus the
    # queue it should write results to.
 process = multiprocessing.Process(
         target=arp_walk_worker,
         args=(
             ip,
             community,
             CONFIG["snmp_timeout"],
             CONFIG["snmp_retries"],
             CONFIG["arp_max_entries"],
             result_queue)
         )
    # Start the worker. From this point on it is running independently
    # in its own process and the parent continues executing immediately.
 process.start()

    # Wait for the worker to finish but only for arp_walk_timeout seconds.
    # If the worker finishes before the timeout, join() returns immediately.
    # If it does not, we move on to the kill code below.
 timeout_seconds = CONFIG.get("arp_walk_timeout", 60)
 process.join(timeout=timeout_seconds)

    # Check if the process is still running. is_alive() returns True if
    # the worker has not exited yet, which means it timed out.
 if process.is_alive():
     logger.warning(f"    ARP walk timed out on {ip} after {timeout_seconds}s — terminating worker")
        # terminate() sends SIGTERM to the worker process, which is the
        # standard polite shutdown signal. Most of the time this works.
 process.terminate()
        # Wait briefly to give the worker time to clean up and exit.
 process.join(timeout=5)
        # If terminate() did not work because the worker is blocked deep
        # inside a system call, kill() sends SIGKILL which the kernel
        # enforces immediately and which cannot be ignored.
 if process.is_alive():
     process.kill()
     process.join()
     return []

    # Worker finished within the timeout. Read its results from the queue.
    # The queue.get() with a small timeout protects against the rare case
    # where the worker exited cleanly but failed to write to the queue.
 try:
     arp_ips = result_queue.get(timeout=1)
     return arp_ips
 except Exception:
     return []


def normalize_mac(value) -> str:
    """
    Convert a MAC address from any common format to canonical form.
    Returns the canonical lowercase colon-separated form like
    "00:1a:2b:3c:4d:5e", or None if the input cannot be parsed.

    Handles three input types:
      1. Raw bytes from pysnmp PhysAddress fields
      2. pysnmp wrapper objects that need bytes() conversion
      3. String values in any common format

    For string inputs, all non-hexadecimal characters are stripped
    before parsing. This means it does not matter whether the input
    uses colons, dashes, dots, spaces, or no separators at all.
    """
    # Case 1: Raw bytes - the normal pysnmp result for proper
    # PhysAddress fields. The bytes are the raw six-byte MAC value.
    if isinstance(value, bytes):
        if len(value) == 6:
            return ":".join(f"{b:02x}" for b in value)
        return None

    # Case 2: pysnmp wrapper that needs explicit conversion to bytes.
    # Some pysnmp internal types do not subclass bytes directly but
    # can be converted with bytes().
    try:
        as_bytes = bytes(value)
        if len(as_bytes) == 6:
            return ":".join(f"{b:02x}" for b in as_bytes)
    except (TypeError, ValueError):
        pass

    # Case 3: String in some human-readable format. Strip everything
    # that is not a hex digit, then rebuild from the remaining 12
    # characters as six colon-separated pairs.
    if isinstance(value, str):
        hex_only = "".join(
            c for c in value.lower()
            if c in "0123456789abcdef"
        )
        if len(hex_only) == 12:
            return ":".join(
                hex_only[i:i+2] for i in range(0, 12, 2)
            )

    return None


def read_arp_table_with_macs(ip: str, community: str) -> dict:
    """
    Walk the ARP table on a device and return a dict mapping each
    discovered IP to its MAC address. The MAC addresses are returned
    as raw bytes objects which need to be normalized to canonical
    format by the caller using normalize_mac().

    This function is wrapped in a subprocess timeout the same way
    that read_arp_table is, to prevent hanging on misbehaving devices.
    """
    result_queue = multiprocessing.Queue()
    process = multiprocessing.Process(
        target=_arp_walk_with_macs_worker,
        args=(
            ip, community,
            CONFIG["snmp_timeout"], CONFIG["snmp_retries"],
            CONFIG["arp_max_entries"], result_queue
        )
    )
    process.start()

    timeout_seconds = CONFIG.get("arp_walk_timeout", 30)
    process.join(timeout=timeout_seconds)

    if process.is_alive():
        logger.warning(
            f"    ARP/MAC walk timed out on {ip} after {timeout_seconds}s"
        )
        process.terminate()
        process.join(timeout=5)
        if process.is_alive():
            process.kill()
            process.join()
        return {}

    try:
        return result_queue.get(timeout=1)
    except Exception:
        return {}


def _arp_walk_with_macs_worker(
    ip, community, timeout, retries, max_entries, result_queue
):
    """
    Subprocess worker that walks the MAC column of the ARP table.
    Returns results to the parent via the result_queue.

    The OID 1.3.6.1.2.1.4.22.1.2 is the ipNetToMediaPhysAddress column,
    which contains MAC addresses. The IP address for each entry is
    encoded as the last four numbers of the entrys OID.
    """
    ip_to_mac = {}

    try:
        for (errorIndication, errorStatus, errorIndex, varBinds) in nextCmd(
            SnmpEngine(),
            CommunityData(community, mpModel=1),
            UdpTransportTarget(
                (ip, 161), timeout=timeout, retries=retries
            ),
            ContextData(),
            ObjectType(ObjectIdentity("1.3.6.1.2.1.4.22.1.2")),
            lexicographicMode=False
        ):
            if errorIndication or errorStatus:
                break

            for varBind in varBinds:
                oid_str = str(varBind[0])
                mac_value = varBind[1]

                # Extract IP from the OID structure - last four dots
                parts = oid_str.split(".")
                if len(parts) >= 4:
                    candidate_ip = ".".join(parts[-4:])
                    try:
                        ipaddress.ip_address(candidate_ip)
                    except ValueError:
                        continue

                    # Store the raw value - normalization happens
                    # in the parent process after we return
                    ip_to_mac[candidate_ip] = bytes(mac_value)

                    if len(ip_to_mac) >= max_entries:
                        result_queue.put(ip_to_mac)
                        return

    except Exception:
        pass

    result_queue.put(ip_to_mac)



def vendor_from_mac(mac_str: str) -> str:
    """
    Look up the manufacturer of a network device from its MAC address.
    Returns the company name as a short lowercase string, or "unknown"
    if the OUI cannot be identified.

    The lookup uses a local copy of the IEEE OUI registry bundled with
    the manuf library. No network calls are made.
    """
    if not mac_str or len(mac_str) < 8:
        return "unknown"

    try:
        result = _mac_parser.get_all(mac_str)
        if result and result.manuf:
            # Convert to lowercase for consistency with our other
            # vendor classifications. The manuf library returns names
            # like "Cisco" or "Hewlett-Packard" which we normalize.
            return result.manuf.lower().replace(" ", "_")
    except Exception as e:
        logger.debug(f"OUI lookup failed for {mac_str}: {e}")

    return "unknown"



def read_routing_table(ip: str, community: str) -> dict:
    """
    Read the IP routing table from a device to find accurate subnet masks.

    The routing table tells us not just which networks a device knows about,
    but also the exact subnet mask for each one. This allows us to infer
    accurate CIDR notation (e.g. /23 or /22) rather than defaulting to /24.

    Returns a dict mapping destination network strings to their masks.
    Example: {'10.1.190.0': '255.255.255.0', '10.1.50.0': '255.255.254.0'}
    """
    routes = {}

    try:
        # Walk the destination column of the routing table
        dests = []
        for (errorIndication, errorStatus, errorIndex, varBinds) in nextCmd(
            SnmpEngine(),
            CommunityData(community, mpModel=1),
            UdpTransportTarget((ip, 161), timeout=CONFIG["snmp_timeout"], retries=CONFIG["snmp_retries"]),
            ContextData(),
            ObjectType(ObjectIdentity(OID_ROUTE_DEST)),
            lexicographicMode=False
        ):
            if errorIndication or errorStatus:
                break
            for varBind in varBinds:
                dests.append(str(varBind[1]))

        # Walk the mask column of the routing table
        masks = []
        for (errorIndication, errorStatus, errorIndex, varBinds) in nextCmd(
            SnmpEngine(),
            CommunityData(community, mpModel=1),
            UdpTransportTarget((ip, 161), timeout=CONFIG["snmp_timeout"], retries=CONFIG["snmp_retries"]),
            ContextData(),
            ObjectType(ObjectIdentity(OID_ROUTE_MASK)),
            lexicographicMode=False
        ):
            if errorIndication or errorStatus:
                break
            for varBind in varBinds:
                masks.append(str(varBind[1]))

        # Pair destinations with their masks
        for dest, mask in zip(dests, masks):
            try:
                ipaddress.ip_address(dest)
                ipaddress.ip_address(mask)
                routes[dest] = mask
            except ValueError:
                continue

    except Exception as e:
        logger.debug(f"    Routing table read error on {ip}: {e}")

    return routes


def infer_subnet(ip_str: str, routing_table: dict) -> str:
    """
    Determine which subnet an IP address belongs to.

    First tries to find an exact match in the device's routing table,
    which gives an accurate subnet mask. Falls back to /24 if no match
    is found — a reasonable default for most enterprise networks.

    Args:
        ip_str:        The IP address to classify, e.g. '10.1.50.142'.
        routing_table: Dict of destination→mask from the device's routing table.

    Returns:
        A subnet string in CIDR notation, e.g. '10.1.50.0/24'.
    """
    try:
        target_ip = ipaddress.ip_address(ip_str)

        # Try to find this IP in a known route from the routing table.
        # We check every route and find the most specific (longest prefix) match.
        best_match       = None
        best_prefix_len  = -1

        for dest_str, mask_str in routing_table.items():
            try:
                # Construct the network from destination + mask
                network = ipaddress.ip_network(f"{dest_str}/{mask_str}", strict=False)
                if target_ip in network:
                    # This route covers our IP — check if it's more specific
                    if network.prefixlen > best_prefix_len:
                        best_match      = network
                        best_prefix_len = network.prefixlen
            except ValueError:
                continue

        if best_match:
            return str(best_match)

        # No routing table match — default to /24.
        # network_address gives the first IP of the /24 block.
        # e.g. 10.1.50.142 → 10.1.50.0/24
        default_network = ipaddress.ip_network(f"{ip_str}/24", strict=False)
        return str(default_network)

    except ValueError:
        return None


def is_excluded_subnet(subnet_str: str) -> bool:
    """
    Check if a subnet should be excluded from scanning.
    Compares against the excluded_subnets list in CONFIG.
    """
    try:
        candidate = ipaddress.ip_network(subnet_str, strict=False)
        for excluded_str in CONFIG["excluded_subnets"]:
            excluded = ipaddress.ip_network(excluded_str, strict=False)
            # Exclude if the candidate is a subnet of or equal to an excluded range
            if candidate.subnet_of(excluded) or candidate == excluded:
                return True
    except ValueError:
        pass
    return False


def discover_new_networks_from_arp(
    device_ip: str,
    community: str,
    networks: dict,
    already_queued: set
) -> list:
    """
    Read a device's ARP table and routing table, then identify any subnets
    that have not been scanned yet and are not already in the scan queue.

    This is the function that makes the script self-expanding. Every SNMP-
    capable device is interrogated here. A core router connecting ten subnets
    will reveal all ten through its ARP table, even if the administrator
    only listed one of them as a seed network.

    Args:
        device_ip:      IP of the device to read ARP from.
        community:      SNMP community string.
        networks:       The current networks dictionary (modified in place).
        already_queued: Set of subnet strings already in the BFS queue.

    Returns:
        A list of newly discovered subnet strings to add to the scan queue.
    """
    logger.info(f"    Reading ARP table from {device_ip}...")

    arp_ips = read_arp_table(device_ip, community)

    mac_entries = read_arp_table_with_macs(device_ip, community)
    for ip, mac_bytes in mac_entries.items():
        canonical_mac = normalize_mac(mac_bytes)
        if canonical_mac:
            mac_database[ip] = canonical_mac

    if not arp_ips:
        logger.info(f"    No ARP entries found on {device_ip}")
        return []

    logger.info(f"    Found {len(arp_ips)} ARP entries — reading routing table for subnet masks...")
    routing_table = read_routing_table(device_ip, community)

    new_subnets = []
    all_known   = set(get_all_networks(networks))

    for arp_ip in arp_ips:
        subnet = infer_subnet(arp_ip, routing_table)
        if subnet is None:
            continue
        if subnet in all_known or subnet in already_queued:
            continue
        if is_excluded_subnet(subnet):
            logger.debug(f"    Skipping excluded subnet {subnet}")
            continue

        # This is a genuinely new subnet — add it to the networks file
        # and mark it for scanning in this run.
        was_added = add_discovered_network(networks, subnet)
        if was_added:
            new_subnets.append(subnet)
            already_queued.add(subnet)

    if new_subnets:
        logger.info(f"    Discovered {len(new_subnets)} new subnet(s) via ARP: {', '.join(new_subnets)}")
    else:
        logger.info(f"    No new subnets discovered from {device_ip}")

    return new_subnets


# =============================================================================
# SCANNING AND SNMP IDENTIFICATION (unchanged from previous version)
# =============================================================================

def scan_subnet(subnet: str) -> list:
    """
    Scan a subnet using ICMP ping + SNMP UDP/161.
    Returns list of dicts with 'ip' and 'hostname' for every live host.
    """
    try:
        ipaddress.ip_network(subnet, strict=False)
    except ValueError as e:
        logger.error(f"Invalid subnet '{subnet}': {e}")
        return []

    logger.info(f"Scanning {subnet}...")


    scanner = nmap.PortScanner()

    try:
        scanner.scan(hosts=subnet, arguments=CONFIG["nmap_arguments"])
    except nmap.PortScannerError as e:
        logger.error(f"nmap failed: {e}.")
        return []

    discovered = []
    for host in scanner.all_hosts():
        try:
            state      = scanner[host].state()
            udp_data   = scanner[host].get("udp", {})
            port_info  = udp_data.get(161, {})
            port_state = port_info.get("state", "none")
            hostname   = scanner[host].hostname() or ""

            if state == "up":
                discovered.append({"ip": host, "hostname": hostname})
                if port_state not in ["open", "open|filtered"]:
                    logger.info(f"  ~ {host} | up | hostname={hostname or 'none'}")
        except KeyError as e:
            logger.warning(f"  ! KeyError parsing nmap result for host: {e}")
            continue

    logger.info(f"  Found {len(discovered)} live hosts in {subnet}")
    return discovered


def query_snmp(ip: str, community: str, oid: str):
    """Single SNMP GET request. Returns value string or None."""
    iterator = getCmd(
        SnmpEngine(),
        CommunityData(community, mpModel=1),
        UdpTransportTarget((ip, 161), timeout=CONFIG["snmp_timeout"], retries=CONFIG["snmp_retries"]),
        ContextData(),
        ObjectType(ObjectIdentity(oid))
    )
    errorIndication, errorStatus, errorIndex, varBinds = next(iterator)
    if errorIndication or errorStatus:
        return None
    for varBind in varBinds:
        return str(varBind[1].prettyPrint())
    return None


def build_fallback_record(ip: str, hostname: str = "") -> dict:
    """
    Construct the record for a device the scan found alive but which SNMP
    identification did not succeed on - either no community answered or the
    worker was killed for exceeding its timeout. Enriches with MAC/OUI data
    when available. This is the single source of truth for a ping-only record,
    used by both the single-device path and the parallel identification path.
    """
    fallback_name = hostname if hostname else "unknown"
    mac = mac_database.get(ip)
    vendor_guess = "generic"
    if mac:
        oui_vendor = vendor_from_mac(mac)
        if oui_vendor != "unknown":
            vendor_guess = oui_vendor
    logger.warning(
        f"  ? {ip} | SNMP failed | name='{fallback_name}' | "
        f"mac={mac or 'unknown'} | vendor={vendor_guess}"
    )
    return {
        "ip": ip,
        "community": "unknown",
        "sysDescr": "unknown",
        "sysName": fallback_name,
        "sysLocation": "unknown",
        "device_type": "unknown",
        "vendor": vendor_guess,
        "mac": mac,
        "snmp_status": "failed",
        "discovery_method": "icmp_only",
        "nmap_ip": ip,
        "last_online": None,
    }

def _identify_device_worker(ip, hostname, communities, timeout, retries, conn):
    """Worker: identify a device via SNMP, send the result dict (or None)
    back to the parent over the pipe connection, then close and exit."""
    try:
        for community in communities:
            sys_descr = query_snmp(ip, community, OID_SYSDESCR)
            if sys_descr is None:
                continue
            sys_name     = query_snmp(ip, community, OID_SYSNAME)     or hostname or "unknown"
            sys_location = query_snmp(ip, community, OID_SYSLOCATION)  or "unknown"
            device_type, vendor = classify_device_from_rules(sys_descr)
            conn.send({
                "ip": ip, "community": community,
                "sysDescr": sys_descr, "sysName": sys_name,
                "sysLocation": sys_location, "device_type": device_type,
                "vendor": vendor, "snmp_status": "ok",
                "discovery_method": "snmp", "nmap_ip": ip,
            })
            conn.close()
            return
        conn.send(None)
        conn.close()
    except Exception:
        import traceback
        logger.warning(f"  ! {ip} | worker exception: {traceback.format_exc().splitlines()[-1]}")
        try:
            conn.send(None)
            conn.close()
        except Exception:
            pass


def identify_devices_parallel(live_hosts, communities,
                              max_parallel=None, per_device_timeout=None):
    """
    Identify many devices over SNMP concurrently, up to max_parallel at once,
    each in its own killable subprocess. Returns one result dict per host.

    Uses a Pipe per worker rather than a Queue, because multiprocessing.Queue
    relies on a background feeder thread that must flush before the worker can
    exit; terminating a worker mid-flush, or polling a not-yet-flushed queue,
    can deadlock the parent. A Pipe has no feeder thread: the worker sends one
    object and may exit immediately, and the parent polls with a timeout, so
    there is no exit-ordering race and a hung worker can always be killed.
    """
    if max_parallel is None:
        max_parallel = CONFIG.get("snmp_max_parallel", 25)
    if per_device_timeout is None:
        per_device_timeout = CONFIG.get("snmp_identify_timeout", 30)

    timeout = CONFIG["snmp_timeout"]
    retries = CONFIG["snmp_retries"]

    pending = list(live_hosts)
    running = []
    results = []

    def _start(ip, hostname):
        parent_conn, child_conn = multiprocessing.Pipe(duplex=False)
        p = multiprocessing.Process(
            target=_identify_device_worker,
            args=(ip, hostname, communities, timeout, retries, child_conn),
            daemon=True,
        )
        p.start()
        child_conn.close()   # parent keeps only its end; child has its own copy
        running.append({"ip": ip, "hostname": hostname, "proc": p,
                        "conn": parent_conn, "started": time.monotonic()})

    def _collect(w):
        """Try to read one result from the worker's pipe. Returns the dict,
        or None if nothing is available / pipe is broken."""
        try:
            if w["conn"].poll(0):            # data ready, non-blocking
                payload = w["conn"].recv()
                return payload if payload is not None else \
                    build_fallback_record(w["ip"], w["hostname"])
        except (EOFError, OSError):
            pass
        return "EMPTY"   # sentinel meaning "nothing yet"

    def _finish(w, result, kill=False):
        if kill and w["proc"].is_alive():
            w["proc"].terminate()
        w["proc"].join(timeout=1)
        if w["proc"].is_alive():
            w["proc"].kill()
            w["proc"].join(timeout=1)
        try:
            w["conn"].close()
        except Exception:
            pass
        results.append(result)

    while pending and len(running) < max_parallel:
        _start(*pending.pop(0))

    while running:
        still = []
        for w in running:
            # 1) Result available on the pipe?
            payload = _collect(w)
            if payload != "EMPTY":
                _finish(w, payload)
                continue

            # 2) Hard timeout exceeded -> kill and record fallback.
            if time.monotonic() - w["started"] > per_device_timeout:
                _finish(w, build_fallback_record(w["ip"], w["hostname"]), kill=True)
                continue

            # 3) Worker died without sending -> one last read, else fallback.
            if not w["proc"].is_alive():
                payload = _collect(w)
                if payload == "EMPTY":
                    payload = build_fallback_record(w["ip"], w["hostname"])
                _finish(w, payload)
                continue

            still.append(w)

        running[:] = still

        while pending and len(running) < max_parallel:
            _start(*pending.pop(0))

        if running:
            time.sleep(0.1)

    return results


def load_classification_rules() -> list:
    """
    Load the device classification rules from the YAML config file.
    The result is cached at module level after the first call to avoid
    re-reading the file for every device being classified.

    If the file is missing or has invalid YAML, the function logs the
    error and returns an empty list, causing all devices to fall through
    to generic classification. This is graceful degradation - the script
    still works, just without specific device identification.
    """
    global _classification_rules
    if _classification_rules is not None:
        return _classification_rules

    config_path = CONFIG.get(
        "classification_file",
        "/etc/telegraf/device_classification.yml"
    )

    try:
        with open(config_path, "r") as f:
            data = yaml.safe_load(f)
    except FileNotFoundError:
        logger.warning(
            f"Classification file not found at {config_path}. "
            f"All devices will be classified as generic."
        )
        _classification_rules = []
        return _classification_rules
    except yaml.YAMLError as e:
        logger.error(
            f"Classification file {config_path} has invalid YAML: {e}"
        )
        _classification_rules = []
        return _classification_rules

    rules = data.get("rules", [])
    logger.info(f"Loaded {len(rules)} classification rules")
    _classification_rules = rules
    return _classification_rules



def verify_and_identify_device(ip: str, hostname: str = "") -> dict:
    """
    Attempt SNMP identification with a hard subprocess-level timeout.
    The previous signal-based approach failed on devices that accept
    SNMP connections but never complete responses, because pysnmp blocks
    deep inside its socket calls in a way that signals cannot interrupt.
    """
    result_queue = multiprocessing.Queue()
    process = multiprocessing.Process(
        target=_identify_device_worker,
        args=(
            ip, hostname,
            CONFIG["snmp_communities"],
            CONFIG["snmp_timeout"],
            CONFIG["snmp_retries"],
            result_queue
        )
    )
    process.start()

    # Allow up to identify_timeout seconds for all SNMP queries combined.
    # Three OIDs at 3 seconds each plus retries means we need at least
    # 18 seconds in the worst case, so 30 is a safe upper bound.
    timeout_seconds = CONFIG.get("identify_timeout", 30)
    process.join(timeout=timeout_seconds)

    if process.is_alive():
        logger.warning(f"  ? {ip} | identification timed out after {timeout_seconds}s — recording as icmp_only")
        process.terminate()
        process.join(timeout=5)
        if process.is_alive():
            process.kill()
            process.join()
        # Fall through to the failure record below
        snmp_result = None
    else:
        try:
            snmp_result = result_queue.get(timeout=1)
        except Exception:
            snmp_result = None

    if snmp_result is not None:
        logger.info(f"  ✓ {ip} | {snmp_result['device_type'].upper()} | {snmp_result['vendor']} | {snmp_result['sysName']}")
        return snmp_result



    if snmp_result is not None:
        logger.info(f"  ✓ {ip} | {snmp_result['device_type'].upper()} | {snmp_result['vendor']} | {snmp_result['sysName']}")
        return snmp_result
    # SNMP identification failed - build the enriched ping-only record.
    return build_fallback_record(ip, hostname)



def classify_device_from_rules(sys_descr: str, vendor_hint: str = "") -> tuple:
    """
    Apply classification rules to determine device_type and vendor.
    Now accepts an optional vendor_hint that lets rules match based
    on a pre-determined vendor (typically from OUI lookup) rather
    than only on sysDescr text.
    """
    rules = load_classification_rules()
    descr_lower = sys_descr.lower() if sys_descr else ""
    vendor_lower = vendor_hint.lower() if vendor_hint else ""

    for rule in rules:
        # vendor_match: if specified, the vendor_hint must match
        vendor_match = rule.get("vendor_match", "").lower()
        if vendor_match:
            if vendor_match != vendor_lower:
                continue
            # vendor_match rules do not need sysDescr matching,
            # they apply purely on vendor identity
            return (
                rule.get("device_type", "unknown"),
                rule.get("vendor", "generic")
            )

        # Standard sysDescr-based matching as before
        match_all = [p.lower() for p in rule.get("match_all", [])]
        if match_all and not all(p in descr_lower for p in match_all):
            continue

        match_any = [p.lower() for p in rule.get("match_any", [])]
        if match_any and not any(p in descr_lower for p in match_any):
            continue

        excludes = [p.lower() for p in rule.get("exclude", [])]
        if excludes and any(p in descr_lower for p in excludes):
            continue

        return (
            rule.get("device_type", "unknown"),
            rule.get("vendor", "generic")
        )

    return ("unknown", "generic")


# =============================================================================
# TELEGRAF AND PROMETHEUS CONFIG WRITING (unchanged from previous version)
# =============================================================================

def render_vendor_oid_blocks(vendor: str) -> list:
    """Generate TOML config lines for vendor-specific OID blocks."""
    oid_blocks = VENDOR_OIDS.get(vendor, VENDOR_OIDS["generic"])
    lines = []
    for block in oid_blocks:
        lines.append(f"  # {block['comment']}")
        if block["type"] == "field":
            lines.append(f"  [[inputs.snmp.field]]")
            lines.append(f'    name = "{block["name"]}"')
            lines.append(f'    oid = "{block["oid"]}"')
            lines.append("")
        elif block["type"] == "table":
            lines.append(f"  [[inputs.snmp.table]]")
            lines.append(f'    name = "{block["name"]}"')
            lines.append(f'    oid = "{block["oid"]}"')
            lines.append("")
            for field in block.get("fields", []):
                lines.append(f"    [[inputs.snmp.table.field]]")
                lines.append(f'      name = "{field["name"]}"')
                lines.append(f'      oid = "{field["oid"]}"')
                if field.get("is_tag"):
                    lines.append(f'      is_tag = true')
                lines.append("")
    return lines


def write_all_telegraf_configs(registry: dict) -> None:
   # """Write Telegraf SNMP input config files for all device types in the registry."""
   # devices_by_type = {}
   # for ip, device in registry.items():
   #     dtype = device["device_type"]
   #     if dtype not in devices_by_type:
   #         devices_by_type[dtype] = []
   #     devices_by_type[dtype].append(device)
#
   # for device_type, devices in devices_by_type.items():
  #      write_telegraf_config(device_type, devices)
     """Write Telegraf SNMP input config files for all device types."""
     # Consolidate multi-interface devices to one poll target each,
     # leaving same-model devices (printers) as separate targets.
     poll_targets = consolidate_poll_targets(registry)

     devices_by_type = {}
     for device in poll_targets:          # <-- was: for ip, device in registry.items()
         dtype = device["device_type"]
         if dtype not in devices_by_type:
             devices_by_type[dtype] = []
         devices_by_type[dtype].append(device)
     for device_type, devices in devices_by_type.items():
         write_telegraf_config(device_type, devices)


def write_telegraf_config(device_type: str, devices: list) -> None:
    """Write one Telegraf config file for a device type, grouped by vendor."""
    if not devices:
        return

    filename     = os.path.join(CONFIG["telegraf_config_dir"], f"{device_type}s.conf")
    snmp_devices = [d for d in devices if d.get("snmp_status") == "ok"]
    ping_devices = [d for d in devices if d.get("snmp_status") != "ok"]

    lines = []
    lines.append(f"# Auto-generated by discovery.py on {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}")
    lines.append(f"# Device type: {device_type} | SNMP: {len(snmp_devices)} | Ping-only: {len(ping_devices)}")
    lines.append("")

    if ping_devices:
        lines.append("# ── Ping-only devices (no SNMP access) ──")
        for d in ping_devices:
            lines.append(f"# {d['ip']:20s} | {d.get('sysName','unknown'):30s} | snmp={d.get('snmp_status')}")
        lines.append("")

    if not snmp_devices:
        try:
            with open(filename, "w") as f:
                f.write("\n".join(lines))
        except PermissionError:
            logger.error(f"Permission denied: {filename}")
        return

    # Group by (community, vendor)
    groups = {}
    for d in snmp_devices:
        key = (d["community"], d.get("vendor", "generic"))
        groups.setdefault(key, []).append(d)

    for (community, vendor), group in groups.items():
        lines.append(f"# ── {vendor.upper()} | community='{community}' ──")
        lines.append("[[inputs.snmp]]")

        agent_lines = []
        for d in group:
            # Use primary_ip for new-format entries, fall back to ip field
            # for old-format entries that have not been migrated yet.
            poll_ip = d.get("primary_ip") or d.get("ip")
            suffix = "" if d["status"] == "online" else f", # OFFLINE..."
            agent_lines.append(f'   "udp://{poll_ip}:161"{suffix}')



        lines.append("  agents = [")
        lines.append(",\n".join(agent_lines))
        lines.append("  ]")
        lines.append(f'  name_override = "interface"')
        lines.append(f"  version = {CONFIG['snmp_version']}")
        lines.append(f'  community = "{community}"')
        lines.append(f'  timeout = "{CONFIG["snmp_timeout"]}s"')
        lines.append(f"  retries = {CONFIG['snmp_retries']}")
        lines.append(f'  agent_host_tag = "source"')
        lines.append(f'  max_repetitions = 10')
        lines.append(f'  path = ["/usr/share/snmp/mibs", "/usr/share/mibs"]')
        lines.append("")
        lines.append("  [inputs.snmp.tags]")
        lines.append(f'  device_type = "{device_type}"')
        lines.append(f'  vendor = "{vendor}"')
        lines.append("")

        # Universal OIDs
        lines.append("  # Universal OIDs (RFC1213-MIB / IF-MIB)")
        lines.append("  [[inputs.snmp.field]]")
        lines.append('    name = "sysName"')
        lines.append('    oid = "RFC1213-MIB::sysName.0"')
        lines.append('    is_tag = true')
        lines.append("")
        lines.append("  [[inputs.snmp.field]]")
        lines.append('    name = "sysUpTime"')
        lines.append('    oid = "DISMAN-EXPRESSION-MIB::sysUpTimeInstance"')
        lines.append("")
        lines.append("  [[inputs.snmp.table]]")
        lines.append('    name = "interface"')
        lines.append('    inherit_tags = ["agent_host", "sysName"]')
        lines.append('    oid = "IF-MIB::ifTable"')
        lines.append("")
        for fname, foid, tag in [
            ("ifDescr",    "IF-MIB::ifDescr",    True),
            ("ifName",  "IF-MIB::ifName", True),
            ("ifAlias", "IF-MIB::ifAlias", True),
            ("ifInOctets", "IF-MIB::ifInOctets",  False),
            ("ifOutOctets","IF-MIB::ifOutOctets",  False),
            ("ifOperStatus","IF-MIB::ifOperStatus",False),
            ("ifInErrors", "IF-MIB::ifInErrors",   False),
            ("ifOutErrors","IF-MIB::ifOutErrors",   False),
        ]:
            lines.append("    [[inputs.snmp.table.field]]")
            lines.append(f'      name = "{fname}"')
            lines.append(f'      oid = "{foid}"')
            if tag:
                lines.append('      is_tag = true')
            lines.append("")

        # Vendor-specific OIDs
        lines.append(f"  # Vendor-specific OIDs ({vendor.upper()})")
        lines.extend(render_vendor_oid_blocks(vendor))

    try:
        with open(filename, "w") as f:
            f.write("\n".join(lines))
        logger.info(f"  Wrote: {filename}")
    except PermissionError:
        logger.error(f"Permission denied: {filename}")


def write_prometheus_targets(registry: dict) -> None:
    """Write Prometheus service discovery target files from the full registry."""
    type_groups = {}
    for ip, device in registry.items():
        dtype = device["device_type"]
        type_groups.setdefault(dtype, []).append(device)

    targets = [{"targets": [f"{d['ip']}:161" for d in devs],
                "labels": {"device_type": dt, "job": f"snmp_{dt}", "environment": "production"}}
               for dt, devs in type_groups.items()]

    os.makedirs(CONFIG["prometheus_targets_dir"], exist_ok=True)
    path = os.path.join(CONFIG["prometheus_targets_dir"], "discovered_devices.json")
    try:
        with open(path, "w") as f:
            json.dump(targets, f, indent=2)
        logger.info(f"  Wrote Prometheus targets: {len(registry)} devices")
    except PermissionError:
        logger.error(f"Permission denied: {path}")


def reload_services() -> None:
    """Reload Telegraf and Prometheus to pick up new config files."""
    logger.info("Restarting services...")
    for cmd, label in [
        (["systemctl", "restart", "telegraf"], "Telegraf"),
        (["curl", "-s", "-X", "POST", "http://localhost:9090/-/reload"], "Prometheus"),
    ]:
        try:
            subprocess.run(cmd, check=True, capture_output=True, text=True)
            logger.info(f"  ✓ {label} restarted")
        except subprocess.CalledProcessError as e:
            logger.error(f"  ✗ {label} restart failed: {e.stderr}")


# =============================================================================
# MAIN — BFS Network Discovery Loop
# =============================================================================

def main():
    logger.info("=" * 70)
    logger.info("Self-Expanding Network Discovery — Starting")
    logger.info("=" * 70)

    # Loads the data for the Community Strings to be used during SNMP check 
    # and the initial networks to be scanned if no networks file has been created beforehand by the script
    communities, seeds = load_discovery_config()
    CONFIG["snmp_communities"] = communities
    CONFIG["seed_networks"] = seeds

    os.makedirs(CONFIG["telegraf_config_dir"], exist_ok=True)
    os.makedirs(CONFIG["prometheus_targets_dir"], exist_ok=True)

    # Loading the mac database each run so it doesnt interfere
    # with the previously created mac table
    global mac_database
    mac_database = {}

    # ── Load persistent state ──────────────────────────────────────────────
    networks = load_networks()
    registry = load_registry()

    # ── Build the BFS queue ────────────────────────────────────────────────
    # deque (double-ended queue) is used instead of a list because popleft()
    # on a deque is O(1) while pop(0) on a list is O(n) — important for
    # large numbers of subnets.
    scan_queue     = deque(get_all_networks(networks))
    scanned        = set()   # Subnets already processed in this run
    already_queued = set(scan_queue)  # Prevents duplicate queue entries

    total_new_networks = 0

    # ── BFS main loop ──────────────────────────────────────────────────────
    # Each iteration processes one subnet. After scanning, SNMP-capable
    # devices are interrogated for their ARP tables, which may add more
    # subnets to the queue. The loop continues until the queue is empty.
    while scan_queue:
        subnet = scan_queue.popleft()

        if subnet in scanned:
            # Already processed this subnet in this run — skip
            continue

        scanned.add(subnet)
        logger.info(f"\n{'─'*60}")
        logger.info(f"Processing subnet {subnet} ({len(scan_queue)} remaining in queue)")
        logger.info(f"{'─'*60}")

        # ── Phase 1: Discover all live hosts in this subnet ────────────────
        candidates = scan_subnet(subnet)

        # ── Phase 2: Identify each host via SNMP (parallel) ───────────────
        # candidates is this subnet's live hosts. Convert to the (ip, hostname)
        # tuples the parallel identifier expects, run identification with up to
        # snmp_max_parallel workers at once, then process results exactly as
        # the sequential version did.
        live_hosts = [(c["ip"], c["hostname"]) for c in candidates]
        subnet_results = identify_devices_parallel(
            live_hosts, CONFIG["snmp_communities"]
        )

        snmp_devices_this_subnet = [
            d for d in subnet_results if d.get("snmp_status") == "ok"
        ]


        # ── Phase 3: Merge results into registry ───────────────────────────
        registry = merge_scan_results(registry, subnet_results, subnet)

        # ── Phase 3.5: Display the snmp capable devices before ARP table reading begins

        subnet_results = identify_devices_parallel(live_hosts, CONFIG["snmp_communities"])

        snmp_devices_this_subnet = [d for d in subnet_results if d.get("snmp_status") == "ok"]

        for d in snmp_devices_this_subnet:
            logger.info(f"  ✓ {d['ip']} | SNMP OK | {d['device_type']} | {d['vendor']} | {d['sysName']}")


        # ── Phase 4: ARP table walking — the self-expansion step ──────────
        # For every SNMP-capable device found in this subnet, read its ARP
        # table to discover new subnets. New subnets go into the BFS queue
        # and are processed in subsequent iterations of this loop.
        if snmp_devices_this_subnet:
            logger.info(f"  Reading ARP tables from {len(snmp_devices_this_subnet)} SNMP device(s)...")

            for device in snmp_devices_this_subnet:
                new_subnets = discover_new_networks_from_arp(
                    device["ip"],
                    device["community"],
                    networks,
                    already_queued
                )
                for new_subnet in new_subnets:
                    scan_queue.append(new_subnet)
                    total_new_networks += 1
                    logger.info(f"  Queued new subnet for scanning: {new_subnet}")

    # ── Save final registry state ──────────────────────────────────────────
    save_registry(registry)

    # ── Write configs from the complete registry ───────────────────────────
    logger.info(f"\n{'─'*60}")
    logger.info("Writing Telegraf configuration files...")
    write_all_telegraf_configs(registry)

    logger.info("Writing Ping configuration file...")
    write_ping_config(registry)

    logger.info("Writing Prometheus service discovery targets...")
    write_prometheus_targets(registry)

    reload_services()

    # ── Final summary ──────────────────────────────────────────────────────
    online_total   = sum(1 for d in registry.values() if d.get("status") == "online")
    offline_total  = sum(1 for d in registry.values() if d.get("status") == "offline")
    snmp_total     = sum(1 for d in registry.values() if d.get("snmp_status") == "ok")
    pingonly_total = sum(1 for d in registry.values() if d.get("snmp_status") != "ok")

    vendor_counts = {}
    for d in registry.values():
        v = d.get("vendor", "generic")
        vendor_counts[v] = vendor_counts.get(v, 0) + 1

    logger.info(f"\n{'='*70}")
    logger.info("Discovery complete")
    logger.info(f"  Subnets scanned       : {len(scanned)}")
    logger.info(f"  New subnets found     : {total_new_networks} (via ARP table walking)")
    logger.info(f"  Total devices         : {len(registry)}")
    logger.info(f"  Online                : {online_total}")
    logger.info(f"  Offline (retained)    : {offline_total}")
    logger.info(f"  SNMP capable          : {snmp_total}")
    logger.info(f"  Ping only (needs SNMP): {pingonly_total}")
    logger.info(f"  Vendors: " + ", ".join(f"{v}={c}" for v, c in sorted(vendor_counts.items())))
    logger.info(f"  Networks file         : {CONFIG['networks_file']}")
    logger.info(f"  Registry file         : {CONFIG['registry_file']}")
    logger.info(f"{'='*70}")


if __name__ == "__main__":
    main()

