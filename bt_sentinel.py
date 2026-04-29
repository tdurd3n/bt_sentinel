#!/usr/bin/env python3
"""
bt_sentinel.py - Bluetooth Proximity Sensor

Continuously scans for nearby Bluetooth devices, compares them against a
known-device baseline, and flags unknown/new devices.

Usage examples:
    # Console mode, default settings
    python bt_sentinel.py

    # Web mode on port 9090, 15-second refresh
    python bt_sentinel.py --mode web --port 9090 --refresh 15

    # Add all currently visible devices to baseline
    python bt_sentinel.py --add-to-baseline

    # Use a specific adapter with verbose output and CSV logging
    python bt_sentinel.py --adapter hci1 --verbose --log-file detections.csv

    # Custom baseline file and scan duration
    python bt_sentinel.py --baseline /etc/bt_baseline.json --scan-duration 15
"""

import argparse
import asyncio
import csv
import datetime
import hmac
import html
import http.server
import json
import os
import queue
import re
import secrets
import signal
import shutil
import subprocess
import sys
import threading
from urllib.parse import urlsplit
from dataclasses import dataclass, field
from pathlib import Path
from typing import Dict, List, Optional

try:
    from bleak import BleakScanner, BleakClient, BleakError
    HAS_BLEAK = True
except ImportError:
    HAS_BLEAK = False

HAS_BLUETOOTHCTL = shutil.which("bluetoothctl") is not None

# ANSI color codes
RED = "\033[91m"
GREEN = "\033[92m"
YELLOW = "\033[93m"
BOLD = "\033[1m"
RESET = "\033[0m"


@dataclass
class DeviceRecord:
    mac: str
    timestamp: str
    name: Optional[str] = None
    rssi: Optional[int] = None
    device_class: Optional[str] = None
    manufacturer_data: Optional[str] = None
    is_new: bool = False
    source: str = ""  # "ble", "classic", or "both"


def parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        description="Bluetooth proximity sensor - detect and flag unknown devices"
    )
    parser.add_argument(
        "--mode",
        choices=["console", "web"],
        default="console",
        help="Output mode (default: console)",
    )
    parser.add_argument(
        "--port",
        type=int,
        default=8081,
        help="HTTP port for web mode (default: 8080)",
    )
    parser.add_argument(
        "--refresh",
        type=int,
        default=30,
        help="Scan/display refresh interval in seconds (default: 30)",
    )
    parser.add_argument(
        "--adapter",
        default="hci0",
        help="Bluetooth adapter to use (default: hci0)",
    )
    parser.add_argument(
        "--baseline",
        default="./baseline.json",
        help="Path to the baseline JSON file (default: ./baseline.json)",
    )
    parser.add_argument(
        "--scan-duration",
        type=int,
        default=10,
        help="Duration in seconds for each BT scan (default: 10)",
    )
    parser.add_argument(
        "--add-to-baseline",
        action="store_true",
        help="Add all currently visible devices to the baseline file and exit",
    )
    parser.add_argument(
        "--auto-baseline",
        type=int,
        default=3600,
        help="Seconds a new device must be seen before auto-adding to baseline (default: 3600, 0 to disable)",
    )
    parser.add_argument(
        "--query-timeout",
        type=int,
        default=10,
        help="Timeout in seconds for device queries (default: 10)",
    )
    parser.add_argument(
        "--log-file",
        default=None,
        help="Path to a CSV log file for all detections",
    )
    parser.add_argument(
        "--verbose",
        action="store_true",
        help="Enable verbose/debug output",
    )
    return parser.parse_args()


def log_verbose(msg: str, verbose: bool) -> None:
    if verbose:
        ts = datetime.datetime.now().strftime("%H:%M:%S")
        print(f"{YELLOW}[DEBUG {ts}]{RESET} {msg}", file=sys.stderr)


# -- Baseline management --


def load_baseline(path: str) -> Dict[str, dict]:
    p = Path(path)
    if not p.exists():
        return {}
    try:
        with open(p, "r") as f:
            data = json.load(f)
        if not isinstance(data, dict):
            print(f"Warning: baseline file {path} does not contain a JSON object, ignoring", file=sys.stderr)
            return {}
        return data
    except (json.JSONDecodeError, OSError) as e:
        print(f"Warning: could not read baseline file {path}: {e}", file=sys.stderr)
        return {}


def save_baseline(path: str, baseline: Dict[str, dict]) -> None:
    p = Path(path)
    p.parent.mkdir(parents=True, exist_ok=True)
    with open(p, "w") as f:
        json.dump(baseline, f, indent=2, sort_keys=True)
        f.write("\n")


# -- BLE scanning (bleak) --


async def scan_ble(adapter: str, duration: int, verbose: bool) -> List[dict]:
    if not HAS_BLEAK:
        log_verbose("bleak not installed, skipping BLE scan", verbose)
        return []

    log_verbose(f"Starting BLE scan on {adapter} for {duration}s...", verbose)
    try:
        discovered = await asyncio.wait_for(
            BleakScanner.discover(
                timeout=duration,
                return_adv=True,
                adapter=adapter,
            ),
            timeout=duration + 5,
        )
    except asyncio.TimeoutError:
        print(f"BLE scan timed out after {duration + 5}s", file=sys.stderr)
        return []
    except asyncio.CancelledError:
        return []
    except BleakError as e:
        print(f"BLE scan error: {e}", file=sys.stderr)
        return []
    except PermissionError:
        print("BLE scan error: permission denied. Try running with sudo or add your user to the 'bluetooth' group.", file=sys.stderr)
        return []
    except Exception as e:
        print(f"BLE scan error: {e}", file=sys.stderr)
        return []

    results = []
    for _addr, (device, adv) in discovered.items():
        mfr = ""
        if adv.manufacturer_data:
            parts = []
            for company_id, data in adv.manufacturer_data.items():
                parts.append(f"0x{company_id:04X}:{data.hex()}")
            mfr = "; ".join(parts)

        results.append({
            "mac": device.address.upper(),
            "name": adv.local_name or device.name or None,
            "rssi": adv.rssi,
            "device_class": "BLE",
            "manufacturer_data": mfr or None,
            "source": "ble",
        })

    log_verbose(f"BLE scan found {len(results)} device(s)", verbose)
    return results


# -- Classic Bluetooth scanning (bluetoothctl) --


def scan_classic(adapter: str, duration: int, verbose: bool) -> List[dict]:
    if not HAS_BLUETOOTHCTL:
        log_verbose("bluetoothctl not found, skipping classic scan", verbose)
        return []

    log_verbose(f"Starting classic BT scan on {adapter} for {duration}s...", verbose)

    # Select adapter
    try:
        subprocess.run(
            ["bluetoothctl", "select", adapter],
            capture_output=True, text=True, timeout=5
        )
    except (subprocess.TimeoutExpired, FileNotFoundError, OSError) as e:
        print(f"Classic scan error selecting adapter: {e}", file=sys.stderr)
        return []

    # Run scan
    try:
        proc = subprocess.run(
            ["bluetoothctl", "--timeout", str(duration), "scan", "on"],
            capture_output=True, text=True, timeout=duration + 10
        )
    except subprocess.TimeoutExpired:
        log_verbose("bluetoothctl scan timed out, retrieving devices anyway", verbose)
    except (FileNotFoundError, OSError) as e:
        print(f"Classic scan error: {e}", file=sys.stderr)
        return []

    # List discovered devices
    try:
        result = subprocess.run(
            ["bluetoothctl", "devices"],
            capture_output=True, text=True, timeout=5
        )
    except (subprocess.TimeoutExpired, FileNotFoundError, OSError) as e:
        print(f"Classic scan error listing devices: {e}", file=sys.stderr)
        return []

    results = []
    # Parse lines like: Device AA:BB:CC:DD:EE:FF DeviceName
    device_pattern = re.compile(r"^Device\s+([0-9A-Fa-f:]{17})\s+(.*)$")
    for line in result.stdout.splitlines():
        m = device_pattern.match(line.strip())
        if m:
            mac = m.group(1).upper()
            name = m.group(2).strip()
            # bluetoothctl shows MAC as name when no name is available
            if name == mac:
                name = None
            results.append({
                "mac": mac,
                "name": name or None,
                "rssi": None,
                "device_class": "Classic",
                "manufacturer_data": None,
                "source": "classic",
            })

    log_verbose(f"Classic scan found {len(results)} device(s)", verbose)
    return results


# -- Combined scanning --


async def scan_all(adapter: str, duration: int, verbose: bool) -> List[DeviceRecord]:
    # Run BLE scan (async) and classic scan (sync in thread) concurrently
    loop = asyncio.get_event_loop()

    ble_task = asyncio.ensure_future(scan_ble(adapter, duration, verbose))
    classic_task = loop.run_in_executor(None, scan_classic, adapter, duration, verbose)

    try:
        ble_results, classic_results = await asyncio.gather(ble_task, classic_task)
    except asyncio.CancelledError:
        ble_task.cancel()
        classic_task.cancel()
        return []

    # Merge and deduplicate by MAC, preferring BLE (has more metadata)
    merged: Dict[str, dict] = {}
    for dev in classic_results:
        merged[dev["mac"]] = dev

    for dev in ble_results:
        mac = dev["mac"]
        if mac in merged:
            # Merge: keep BLE data but note both sources
            existing = merged[mac]
            dev["source"] = "both"
            dev["name"] = dev["name"] or existing["name"]
            merged[mac] = dev
        else:
            merged[mac] = dev

    now = datetime.datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    records = []
    for dev in merged.values():
        records.append(DeviceRecord(
            mac=dev["mac"],
            timestamp=now,
            name=dev.get("name"),
            rssi=dev.get("rssi"),
            device_class=dev.get("device_class"),
            manufacturer_data=dev.get("manufacturer_data"),
            source=dev.get("source", ""),
        ))

    records.sort(key=lambda r: r.mac)
    return records


# -- Classification --


def classify_devices(devices: List[DeviceRecord], baseline: Dict[str, dict]) -> List[DeviceRecord]:
    for dev in devices:
        dev.is_new = dev.mac not in baseline
    return devices


# -- Console output --


def format_console_table(devices: List[DeviceRecord], scan_num: int) -> str:
    lines = []
    now = datetime.datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    lines.append(f"\n{BOLD}--- Scan #{scan_num} at {now} --- {len(devices)} device(s) found ---{RESET}\n")

    if not devices:
        lines.append("  No devices detected.\n")
        return "\n".join(lines)

    # Column headers
    headers = ["Status", "MAC Address", "Name", "RSSI", "Type", "Source", "Manufacturer"]
    col_widths = [8, 17, 24, 6, 8, 8, 30]

    header_line = "  ".join(h.ljust(w) for h, w in zip(headers, col_widths))
    lines.append(f"  {BOLD}{header_line}{RESET}")
    lines.append("  " + "  ".join("-" * w for w in col_widths))

    for dev in devices:
        status = f"{RED}[NEW]{RESET}  " if dev.is_new else f"{GREEN}[OK]{RESET}   "
        name = (dev.name or "-")[:24]
        rssi = str(dev.rssi) if dev.rssi is not None else "-"
        dtype = (dev.device_class or "-")[:8]
        source = (dev.source or "-")[:8]
        mfr = (dev.manufacturer_data or "-")[:30]

        row = (
            f"  {status}  "
            f"{dev.mac.ljust(17)}  "
            f"{name.ljust(24)}  "
            f"{rssi.ljust(6)}  "
            f"{dtype.ljust(8)}  "
            f"{source.ljust(8)}  "
            f"{mfr}"
        )
        lines.append(row)

    new_count = sum(1 for d in devices if d.is_new)
    known_count = len(devices) - new_count
    lines.append(f"\n  {GREEN}{known_count} known{RESET}, {RED}{new_count} new/unknown{RESET}\n")

    return "\n".join(lines)


# -- HTML output --


def generate_html(devices: List[DeviceRecord], refresh: int, csrf_token: str) -> str:
    now = datetime.datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    new_count = sum(1 for d in devices if d.is_new)
    known_count = len(devices) - new_count

    rows = ""
    if not devices:
        rows = """      <tr>
        <td colspan="8" style="text-align:center; padding:20px; color:#888;">Waiting for first scan to complete...</td>
      </tr>
"""
    for dev in devices:
        style = ' class="new-device"' if dev.is_new else ""
        status = "<strong>[NEW]</strong>" if dev.is_new else "[OK]"
        name = html.escape(dev.name or "-")
        rssi = str(dev.rssi) if dev.rssi is not None else "-"
        dtype = html.escape(dev.device_class or "-")
        source = html.escape(dev.source or "-")
        mfr = html.escape(dev.manufacturer_data or "-")

        query_btn = (
            f'<form method="POST" action="/query" style="display:inline">'
            f'<input type="hidden" name="mac" value="{html.escape(dev.mac)}">'
            f'<input type="hidden" name="csrf_token" value="{html.escape(csrf_token)}">'
            f'<button type="submit" class="query-btn">Query</button>'
            f'</form>'
        )
        cached = device_info_cache.get(dev.mac)
        if cached:
            query_btn = f'<a href="/device/{html.escape(dev.mac)}" class="query-btn cached-link">Info</a>'

        if dev.is_new:
            action = (
                f'<form method="POST" action="/add" class="add-form">'
                f'<input type="hidden" name="mac" value="{html.escape(dev.mac)}">'
                f'<input type="hidden" name="csrf_token" value="{html.escape(csrf_token)}">'
                f'<input type="text" name="label" placeholder="Label" class="label-input">'
                f'<button type="submit" class="add-btn">Mark Known</button>'
                f'</form> '
                f'{query_btn}'
            )
        else:
            action = f'<span class="known-tag">Baseline</span> {query_btn}'

        rows += f"""      <tr{style}>
        <td>{status}</td>
        <td><code>{html.escape(dev.mac)}</code></td>
        <td>{name}</td>
        <td>{rssi}</td>
        <td>{dtype}</td>
        <td>{source}</td>
        <td>{mfr}</td>
        <td>{action}</td>
      </tr>
"""

    return f"""<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="UTF-8">
  <meta http-equiv="refresh" content="{refresh}">
  <title>BT Sentinel - Bluetooth Proximity Monitor</title>
  <style>
    body {{ font-family: monospace; background: #1a1a2e; color: #e0e0e0; padding: 20px; }}
    h1 {{ color: #00d4ff; }}
    .summary {{ margin: 10px 0; font-size: 1.1em; }}
    .known {{ color: #4caf50; }}
    .new {{ color: #ff5252; }}
    table {{ border-collapse: collapse; width: 100%; margin-top: 15px; }}
    th {{ background: #16213e; color: #00d4ff; padding: 10px; text-align: left; border-bottom: 2px solid #0f3460; }}
    td {{ padding: 8px 10px; border-bottom: 1px solid #333; }}
    tr:hover {{ background: #16213e; }}
    .new-device {{ background: #3d0000; color: #ff8a80; font-weight: bold; }}
    .new-device:hover {{ background: #5a0000; }}
    code {{ background: #0f3460; padding: 2px 6px; border-radius: 3px; }}
    .add-form {{ display: flex; gap: 4px; align-items: center; }}
    .label-input {{ background: #16213e; color: #e0e0e0; border: 1px solid #0f3460; padding: 4px 6px; font-family: monospace; font-size: 0.85em; width: 100px; }}
    .label-input:focus {{ outline: 1px solid #00d4ff; }}
    .add-btn {{ background: #0f3460; color: #00d4ff; border: 1px solid #00d4ff; padding: 4px 10px; cursor: pointer; font-family: monospace; font-size: 0.85em; white-space: nowrap; }}
    .add-btn:hover {{ background: #00d4ff; color: #1a1a2e; }}
    .known-tag {{ color: #4caf50; font-size: 0.85em; }}
    .query-btn {{ background: #0f3460; color: #ffd740; border: 1px solid #ffd740; padding: 4px 10px; cursor: pointer; font-family: monospace; font-size: 0.85em; white-space: nowrap; text-decoration: none; display: inline-block; }}
    .query-btn:hover {{ background: #ffd740; color: #1a1a2e; }}
    .cached-link {{ background: #1a3a1a; color: #4caf50; border-color: #4caf50; }}
    .cached-link:hover {{ background: #4caf50; color: #1a1a2e; }}
    .footer {{ margin-top: 20px; font-size: 0.85em; color: #666; }}
  </style>
</head>
<body>
  <h1>BT Sentinel</h1>
  <div class="summary">
    Last scan: {html.escape(now)} |
    Devices: {len(devices)} |
    <span class="known">{known_count} known</span>,
    <span class="new">{new_count} new/unknown</span>
    | Auto-refresh: {refresh}s
  </div>
  <table>
    <thead>
      <tr><th>Status</th><th>MAC Address</th><th>Name</th><th>RSSI</th><th>Type</th><th>Source</th><th>Manufacturer</th><th>Action</th></tr>
    </thead>
    <tbody>
{rows}    </tbody>
  </table>
  <div class="footer">bt_sentinel.py - Bluetooth Proximity Sensor</div>
</body>
</html>
"""


# -- CSV logging --


def log_to_csv(devices: List[DeviceRecord], log_path: str) -> None:
    p = Path(log_path)
    write_header = not p.exists() or p.stat().st_size == 0

    with open(p, "a", newline="") as f:
        writer = csv.writer(f)
        if write_header:
            writer.writerow(["timestamp", "mac", "name", "rssi", "device_class", "manufacturer_data", "is_new", "source"])
        for dev in devices:
            writer.writerow([
                dev.timestamp,
                dev.mac,
                dev.name or "",
                dev.rssi if dev.rssi is not None else "",
                dev.device_class or "",
                dev.manufacturer_data or "",
                dev.is_new,
                dev.source,
            ])


# -- Device query (GATT + Classic) --


# Shared state for device queries
device_info_cache: Dict[str, dict] = {}
query_pending: set = set()
query_queue: queue.Queue = queue.Queue()


# Standard GATT UUIDs for Device Information Service
DIS_UUID = "0000180a-0000-1000-8000-00805f9b34fb"
DIS_CHARS = {
    "0x2A29": ("manufacturer", "00002a29-0000-1000-8000-00805f9b34fb"),
    "0x2A24": ("model", "00002a24-0000-1000-8000-00805f9b34fb"),
    "0x2A25": ("serial", "00002a25-0000-1000-8000-00805f9b34fb"),
    "0x2A26": ("firmware", "00002a26-0000-1000-8000-00805f9b34fb"),
    "0x2A27": ("hardware", "00002a27-0000-1000-8000-00805f9b34fb"),
    "0x2A28": ("software", "00002a28-0000-1000-8000-00805f9b34fb"),
}
BATTERY_CHAR_UUID = "00002a19-0000-1000-8000-00805f9b34fb"


async def query_ble_gatt(mac: str, adapter: str, timeout: int, verbose: bool) -> dict:
    """Connect to a BLE device and read GATT services/characteristics."""
    if not HAS_BLEAK:
        return {"error": "bleak not installed"}

    result = {
        "manufacturer": None, "model": None, "serial": None,
        "firmware": None, "hardware": None, "software": None,
        "battery": None, "gatt_services": [],
    }

    log_verbose(f"GATT query: connecting to {mac}...", verbose)
    try:
        async with BleakClient(mac, adapter=adapter, timeout=timeout) as client:
            # Read Device Information Service characteristics
            for _short, (field_name, uuid) in DIS_CHARS.items():
                try:
                    data = await client.read_gatt_char(uuid)
                    result[field_name] = data.decode("utf-8", errors="replace").strip()
                except Exception:
                    pass

            # Read battery level
            try:
                data = await client.read_gatt_char(BATTERY_CHAR_UUID)
                result["battery"] = data[0]
            except Exception:
                pass

            # List all services
            for service in client.services:
                result["gatt_services"].append({
                    "uuid": service.uuid,
                    "description": service.description or service.uuid,
                })

    except asyncio.TimeoutError:
        result["error"] = f"Connection timed out after {timeout}s"
    except BleakError as e:
        result["error"] = str(e)
    except Exception as e:
        result["error"] = str(e)

    return result


def query_classic_info(mac: str, verbose: bool) -> dict:
    """Query a classic BT device via bluetoothctl info."""
    result = {
        "device_class": None, "icon": None,
        "paired": None, "trusted": None, "connected": None,
        "profiles": [],
    }

    if not HAS_BLUETOOTHCTL:
        result["error"] = "bluetoothctl not available"
        return result

    log_verbose(f"Classic query: bluetoothctl info {mac}", verbose)
    try:
        proc = subprocess.run(
            ["bluetoothctl", "info", mac],
            capture_output=True, text=True, timeout=10
        )
    except (subprocess.TimeoutExpired, OSError) as e:
        result["error"] = str(e)
        return result

    if proc.returncode != 0 or "not available" in proc.stdout:
        result["error"] = "Device not available (out of range or not cached)"
        return result

    for line in proc.stdout.splitlines():
        line = line.strip()
        if line.startswith("Class:"):
            result["device_class"] = line.split(":", 1)[1].strip()
        elif line.startswith("Icon:"):
            result["icon"] = line.split(":", 1)[1].strip()
        elif line.startswith("Paired:"):
            result["paired"] = "yes" in line.lower()
        elif line.startswith("Trusted:"):
            result["trusted"] = "yes" in line.lower()
        elif line.startswith("Connected:"):
            result["connected"] = "yes" in line.lower()
        elif line.startswith("UUID:"):
            # Lines like: UUID: Audio Sink  (0000110b-...)
            result["profiles"].append(line.split(":", 1)[1].strip())

    return result


async def query_device(mac: str, source: str, adapter: str, timeout: int, verbose: bool, name: Optional[str] = None) -> dict:
    """Query a device using the appropriate method based on its source."""
    log_verbose(f"Querying device {mac} (source: {source})", verbose)

    info = {
        "name": name,
        "manufacturer": None, "model": None, "serial": None,
        "firmware": None, "hardware": None, "software": None,
        "battery": None, "gatt_services": [],
        "device_class": None, "icon": None,
        "paired": None, "trusted": None, "connected": None,
        "profiles": [],
        "source": source,
        "queried_at": datetime.datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
        "error": None,
    }

    errors = []

    if source in ("ble", "both"):
        ble_info = await query_ble_gatt(mac, adapter, timeout, verbose)
        ble_err = ble_info.pop("error", None)
        if ble_err:
            errors.append(f"BLE: {ble_err}")
        info.update({k: v for k, v in ble_info.items() if v is not None and v != []})

    if source in ("classic", "both"):
        loop = asyncio.get_running_loop()
        classic_info = await loop.run_in_executor(None, query_classic_info, mac, verbose)
        classic_err = classic_info.pop("error", None)
        if classic_err:
            errors.append(f"Classic: {classic_err}")
        info.update({k: v for k, v in classic_info.items() if v is not None and v != []})

    if errors:
        info["error"] = "; ".join(errors)

    device_info_cache[mac] = info
    query_pending.discard(mac)
    log_verbose(f"Query complete for {mac}", verbose)
    return info


def format_device_info(mac: str, info: dict) -> str:
    """Format device query results for console output."""
    lines = []
    lines.append(f"\n  {BOLD}--- Device Info: {mac} ---{RESET}")
    lines.append(f"  Queried at: {info.get('queried_at', '-')}")
    lines.append(f"  Source:     {info.get('source', '-')}")

    if info.get("error"):
        lines.append(f"  {RED}Error: {info['error']}{RESET}")

    # GATT fields
    gatt_fields = [
        ("Manufacturer", "manufacturer"), ("Model", "model"),
        ("Serial", "serial"), ("Firmware", "firmware"),
        ("Hardware", "hardware"), ("Software", "software"),
        ("Battery", "battery"),
    ]
    has_gatt = False
    for label, key in gatt_fields:
        val = info.get(key)
        if val is not None:
            if key == "battery":
                val = f"{val}%"
            lines.append(f"  {label + ':':14s} {val}")
            has_gatt = True

    if info.get("gatt_services"):
        has_gatt = True
        lines.append(f"  GATT Services ({len(info['gatt_services'])}):")
        for svc in info["gatt_services"]:
            lines.append(f"    {svc['uuid']}  {svc['description']}")

    # Classic fields
    classic_fields = [
        ("Device Class", "device_class"), ("Icon", "icon"),
        ("Paired", "paired"), ("Trusted", "trusted"),
        ("Connected", "connected"),
    ]
    has_classic = False
    for label, key in classic_fields:
        val = info.get(key)
        if val is not None:
            if isinstance(val, bool):
                val = "Yes" if val else "No"
            lines.append(f"  {label + ':':14s} {val}")
            has_classic = True

    if info.get("profiles"):
        has_classic = True
        lines.append(f"  Profiles ({len(info['profiles'])}):")
        for profile in info["profiles"]:
            lines.append(f"    {profile}")

    if not has_gatt and not has_classic and not info.get("error"):
        lines.append(f"  {YELLOW}No detailed information available{RESET}")

    lines.append("")
    return "\n".join(lines)


def generate_device_html(mac: str, info: Optional[dict], pending: bool) -> str:
    """Generate HTML detail page for a queried device."""
    dev_name = info.get("name") if info else None
    if dev_name:
        title = f"{html.escape(dev_name)} ({html.escape(mac)})"
    else:
        title = f"Device: {html.escape(mac)}"

    if pending and info is None:
        body_content = f"""
    <h2>{title}</h2>
    <p class="pending">Querying device... please wait.</p>
    <p><a href="/" class="back-link">Back to device list</a></p>"""
        refresh_tag = '<meta http-equiv="refresh" content="2">'
    elif info is None:
        body_content = f"""
    <h2>{title}</h2>
    <p>No query data available for this device.</p>
    <p><a href="/" class="back-link">Back to device list</a></p>"""
        refresh_tag = ""
    else:
        refresh_tag = ""
        rows = ""

        if info.get("name"):
            rows += f'<tr><td>Name</td><td>{html.escape(info["name"])}</td></tr>\n'

        if info.get("error"):
            rows += f'<tr class="error-row"><td>Error</td><td>{html.escape(info["error"])}</td></tr>\n'

        rows += f'<tr><td>Queried At</td><td>{html.escape(info.get("queried_at", "-"))}</td></tr>\n'
        rows += f'<tr><td>Source</td><td>{html.escape(info.get("source", "-"))}</td></tr>\n'

        # GATT fields
        gatt_fields = [
            ("Manufacturer", "manufacturer"), ("Model", "model"),
            ("Serial", "serial"), ("Firmware", "firmware"),
            ("Hardware", "hardware"), ("Software", "software"),
        ]
        for label, key in gatt_fields:
            val = info.get(key)
            if val is not None:
                rows += f'<tr><td>{label}</td><td>{html.escape(str(val))}</td></tr>\n'

        if info.get("battery") is not None:
            rows += f'<tr><td>Battery</td><td>{info["battery"]}%</td></tr>\n'

        # Classic fields
        classic_fields = [
            ("Device Class", "device_class"), ("Icon", "icon"),
            ("Paired", "paired"), ("Trusted", "trusted"),
            ("Connected", "connected"),
        ]
        for label, key in classic_fields:
            val = info.get(key)
            if val is not None:
                if isinstance(val, bool):
                    val = "Yes" if val else "No"
                rows += f'<tr><td>{label}</td><td>{html.escape(str(val))}</td></tr>\n'

        # Services
        services_html = ""
        if info.get("gatt_services"):
            svc_rows = ""
            for svc in info["gatt_services"]:
                svc_rows += f'<tr><td><code>{html.escape(svc["uuid"])}</code></td><td>{html.escape(svc["description"])}</td></tr>\n'
            services_html = f"""
    <h3>GATT Services ({len(info["gatt_services"])})</h3>
    <table>
      <thead><tr><th>UUID</th><th>Description</th></tr></thead>
      <tbody>{svc_rows}</tbody>
    </table>"""

        profiles_html = ""
        if info.get("profiles"):
            prof_rows = ""
            for p in info["profiles"]:
                prof_rows += f'<tr><td>{html.escape(p)}</td></tr>\n'
            profiles_html = f"""
    <h3>Profiles ({len(info["profiles"])})</h3>
    <table>
      <thead><tr><th>Profile</th></tr></thead>
      <tbody>{prof_rows}</tbody>
    </table>"""

        body_content = f"""
    <h2>{title}</h2>
    <table>
      <thead><tr><th>Field</th><th>Value</th></tr></thead>
      <tbody>{rows}</tbody>
    </table>
    {services_html}
    {profiles_html}
    <p><a href="/" class="back-link">Back to device list</a></p>"""

    return f"""<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="UTF-8">
  {refresh_tag}
  <title>BT Sentinel - {html.escape(title)}</title>
  <style>
    body {{ font-family: monospace; background: #1a1a2e; color: #e0e0e0; padding: 20px; }}
    h2 {{ color: #00d4ff; }}
    h3 {{ color: #00d4ff; margin-top: 20px; }}
    table {{ border-collapse: collapse; width: 100%; margin-top: 10px; }}
    th {{ background: #16213e; color: #00d4ff; padding: 8px 10px; text-align: left; border-bottom: 2px solid #0f3460; }}
    td {{ padding: 6px 10px; border-bottom: 1px solid #333; }}
    tr:hover {{ background: #16213e; }}
    code {{ background: #0f3460; padding: 2px 6px; border-radius: 3px; }}
    .error-row {{ color: #ff8a80; }}
    .pending {{ color: #ffd740; font-size: 1.2em; }}
    .back-link {{ color: #00d4ff; text-decoration: none; margin-top: 15px; display: inline-block; }}
    .back-link:hover {{ text-decoration: underline; }}
  </style>
</head>
<body>
  <h1>BT Sentinel</h1>
  {body_content}
</body>
</html>
"""


# -- Web server --


class SentinelHandler(http.server.BaseHTTPRequestHandler):
    current_page: str = ""
    verbose: bool = False
    baseline_path: str = ""
    csrf_token: str = ""

    def _origin_matches_host(self) -> bool:
        host = self.headers.get("Host", "")
        if not host:
            return False
        origin = self.headers.get("Origin")
        candidate = origin
        if not candidate:
            referer = self.headers.get("Referer")
            if not referer:
                return False
            candidate = referer
        try:
            parsed = urlsplit(candidate)
        except ValueError:
            return False
        if not parsed.netloc:
            return False
        return parsed.netloc == host

    def do_GET(self):
        if self.path.startswith("/device/"):
            mac = self.path[8:].upper()
            info = device_info_cache.get(mac)
            pending = mac in query_pending
            page = generate_device_html(mac, info, pending)
            self._serve_html(page)
        else:
            self._serve_html(self.current_page)

    def _serve_html(self, content_str: str) -> None:
        content = content_str.encode("utf-8")
        self.send_response(200)
        self.send_header("Content-Type", "text/html; charset=utf-8")
        self.send_header("Content-Length", str(len(content)))
        self.end_headers()
        self.wfile.write(content)

    def do_POST(self):
        from urllib.parse import parse_qs

        if not self._origin_matches_host():
            self._respond(403, "Cross-origin request rejected")
            return

        length = int(self.headers.get("Content-Length", 0))
        body = self.rfile.read(length).decode("utf-8")
        params = parse_qs(body)

        token = params.get("csrf_token", [""])[0]
        expected = SentinelHandler.csrf_token
        if not expected or not hmac.compare_digest(token, expected):
            self._respond(403, "CSRF token invalid")
            return

        mac = params.get("mac", [""])[0].strip().upper()
        if not re.match(r"^[0-9A-F]{2}(:[0-9A-F]{2}){5}$", mac):
            self._respond(400, "Invalid MAC address")
            return

        if self.path == "/add":
            label = params.get("label", [""])[0].strip()

            baseline = load_baseline(self.baseline_path)
            name = baseline.get(mac, {}).get("name", "")
            baseline[mac] = {
                "label": label,
                "name": name,
                "first_seen": datetime.datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
            }
            save_baseline(self.baseline_path, baseline)

            self.send_response(303)
            self.send_header("Location", "/")
            self.end_headers()

        elif self.path == "/query":
            if mac not in query_pending and mac not in device_info_cache:
                query_pending.add(mac)
                query_queue.put(mac)

            self.send_response(303)
            self.send_header("Location", f"/device/{mac}")
            self.end_headers()
        else:
            self._respond(404, "Not found")

    def _respond(self, code: int, message: str) -> None:
        content = message.encode("utf-8")
        self.send_response(code)
        self.send_header("Content-Type", "text/plain")
        self.send_header("Content-Length", str(len(content)))
        self.end_headers()
        self.wfile.write(content)

    def log_message(self, format, *a):
        if self.verbose:
            super().log_message(format, *a)


def run_web_server(port: int, verbose: bool, refresh: int, baseline_path: str) -> http.server.HTTPServer:
    SentinelHandler.verbose = verbose
    SentinelHandler.baseline_path = baseline_path
    SentinelHandler.csrf_token = secrets.token_urlsafe(32)
    SentinelHandler.current_page = generate_html([], refresh, SentinelHandler.csrf_token)
    server = http.server.HTTPServer(("0.0.0.0", port), SentinelHandler)
    server.timeout = 0.5
    thread = threading.Thread(target=lambda: server.serve_forever(poll_interval=0.5), daemon=True)
    thread.start()
    print(f"Web server started at http://localhost:{port}/")
    return server


def update_web_page(content: str) -> None:
    SentinelHandler.current_page = content


# -- Add to baseline --


async def add_to_baseline_and_exit(args: argparse.Namespace) -> None:
    print("Scanning for devices to add to baseline...")
    devices = await scan_all(args.adapter, args.scan_duration, args.verbose)

    if not devices:
        print("No devices found during scan.")
        return

    baseline = load_baseline(args.baseline)
    added = 0
    for dev in devices:
        if dev.mac not in baseline:
            baseline[dev.mac] = {
                "label": "",
                "name": dev.name or "",
                "first_seen": dev.timestamp,
            }
            added += 1
            print(f"  Added: {dev.mac} ({dev.name or 'unnamed'})")
        else:
            print(f"  Already in baseline: {dev.mac}")

    save_baseline(args.baseline, baseline)
    print(f"\nBaseline updated: {added} new device(s) added, {len(baseline)} total in {args.baseline}")


# -- Async stdin helper --


async def _async_stdin_readline(timeout: float) -> str:
    """Read a line from stdin without blocking the event loop."""
    loop = asyncio.get_running_loop()
    future: asyncio.Future = loop.create_future()

    def _on_stdin():
        line = sys.stdin.readline()
        if not future.done():
            future.set_result(line)

    loop.add_reader(sys.stdin.fileno(), _on_stdin)
    try:
        return await asyncio.wait_for(future, timeout=timeout)
    except (asyncio.TimeoutError, asyncio.CancelledError):
        print()  # newline after the prompt
        return ""
    finally:
        loop.remove_reader(sys.stdin.fileno())


# -- Main loop --


async def main_loop(args: argparse.Namespace) -> None:
    if not HAS_BLEAK and not HAS_BLUETOOTHCTL:
        print("Error: neither bleak nor bluetoothctl is available. Install bleak (pip install bleak) or ensure bluetoothctl is in PATH.", file=sys.stderr)
        sys.exit(1)

    shutdown_event = asyncio.Event()
    loop = asyncio.get_running_loop()

    for sig in (signal.SIGINT, signal.SIGTERM):
        loop.add_signal_handler(sig, shutdown_event.set)

    baseline = load_baseline(args.baseline)
    log_verbose(f"Loaded baseline with {len(baseline)} device(s) from {args.baseline}", args.verbose)

    web_server: Optional[http.server.HTTPServer] = None
    if args.mode == "web":
        web_server = run_web_server(args.port, args.verbose, args.refresh, args.baseline)

    scan_count = 0
    all_seen: Dict[str, DeviceRecord] = {}
    total_new = 0
    first_seen_at: Dict[str, datetime.datetime] = {}  # MAC -> first detection time
    auto_added = 0

    print(f"BT Sentinel starting - mode: {args.mode}, refresh: {args.refresh}s, adapter: {args.adapter}")
    if HAS_BLEAK:
        print(f"  BLE scanning: enabled (bleak)")
    if HAS_BLUETOOTHCTL:
        print(f"  Classic scanning: enabled (bluetoothctl)")
    print(f"  Baseline: {args.baseline} ({len(baseline)} device(s))")
    if args.log_file:
        print(f"  Logging to: {args.log_file}")
    if args.auto_baseline > 0:
        print(f"  Auto-baseline after: {args.auto_baseline}s")
    print(f"  Press Ctrl+C to stop\n")

    while not shutdown_event.is_set():
        scan_count += 1

        # Reload baseline each cycle so edits are picked up
        baseline = load_baseline(args.baseline)

        # Race scan against shutdown so Ctrl+C is always responsive
        scan_task = asyncio.ensure_future(
            scan_all(args.adapter, args.scan_duration, args.verbose)
        )
        shutdown_task = asyncio.ensure_future(shutdown_event.wait())
        done, pending = await asyncio.wait(
            [scan_task, shutdown_task], return_when=asyncio.FIRST_COMPLETED,
        )
        for t in pending:
            t.cancel()
        if shutdown_event.is_set():
            break
        devices = scan_task.result()
        devices = classify_devices(devices, baseline)

        # Track all seen devices
        now = datetime.datetime.now()
        for dev in devices:
            all_seen[dev.mac] = dev
            if dev.is_new:
                total_new += 1
                first_seen_at.setdefault(dev.mac, now)
            else:
                first_seen_at.pop(dev.mac, None)

        # Auto-add devices seen longer than the threshold
        if args.auto_baseline > 0:
            promoted = []
            for mac, first in list(first_seen_at.items()):
                if (now - first).total_seconds() >= args.auto_baseline:
                    dev = all_seen[mac]
                    baseline[mac] = {
                        "label": "",
                        "name": dev.name or "",
                        "first_seen": dev.timestamp,
                    }
                    promoted.append(mac)
            if promoted:
                save_baseline(args.baseline, baseline)
                for mac in promoted:
                    del first_seen_at[mac]
                    auto_added += 1
                    log_verbose(f"Auto-added {mac} to baseline (seen >= {args.auto_baseline}s)", args.verbose)
                # Re-classify with updated baseline
                devices = classify_devices(devices, baseline)

        # Output
        if args.mode == "console":
            # Clear screen for clean refresh
            if sys.stdout.isatty():
                print("\033[2J\033[H", end="")
            print(format_console_table(devices, scan_count))
        elif args.mode == "web":
            update_web_page(generate_html(devices, args.refresh, SentinelHandler.csrf_token))
            log_verbose("Updated web page content", args.verbose)
            print(f"Scan #{scan_count}: {len(devices)} device(s), "
                  f"{sum(1 for d in devices if d.is_new)} new")

        # CSV logging
        if args.log_file:
            log_to_csv(devices, args.log_file)
            log_verbose(f"Logged {len(devices)} record(s) to {args.log_file}", args.verbose)

        # Process any pending device queries (from web UI)
        while not query_queue.empty():
            try:
                mac = query_queue.get_nowait()
            except queue.Empty:
                break
            seen_dev = all_seen.get(mac)
            source = seen_dev.source if seen_dev else "ble"
            dev_name = seen_dev.name if seen_dev else None
            await query_device(mac, source, args.adapter, args.query_timeout, args.verbose, name=dev_name)

        # Wait for next cycle
        wait = max(0, args.refresh - args.scan_duration)
        if wait > 0:
            if args.mode == "console" and sys.stdin.isatty() and devices:
                # Interactive prompt using async stdin reader so the event
                # loop stays live for signals and shutdown
                print(f"  Enter MAC to query device (or wait {wait}s): ", end="", flush=True)
                mac_input = await _async_stdin_readline(wait)
                mac_input = mac_input.strip().upper()
                if mac_input and re.match(r"^[0-9A-F]{2}(:[0-9A-F]{2}){5}$", mac_input):
                    seen_dev = all_seen.get(mac_input)
                    source = seen_dev.source if seen_dev else "ble"
                    dev_name = seen_dev.name if seen_dev else None
                    info = await query_device(mac_input, source, args.adapter, args.query_timeout, args.verbose, name=dev_name)
                    print(format_device_info(mac_input, info))
                elif mac_input:
                    print(f"  {RED}Invalid MAC format{RESET}")
            else:
                log_verbose(f"Waiting {wait}s until next scan...", args.verbose)
                try:
                    await asyncio.wait_for(shutdown_event.wait(), timeout=wait)
                except asyncio.TimeoutError:
                    pass

    # Cleanup
    if web_server is not None:
        log_verbose("Shutting down web server...", args.verbose)
        web_server.shutdown()

    # Exit summary
    print(f"\n{BOLD}--- BT Sentinel Summary ---{RESET}")
    print(f"  Total scans completed: {scan_count}")
    print(f"  Unique devices seen:   {len(all_seen)}")
    print(f"  New device detections: {total_new}")
    print(f"  Auto-added to baseline: {auto_added}")
    print(f"  Baseline devices:      {len(baseline)}")
    print()


def main() -> None:
    args = parse_args()

    if args.add_to_baseline:
        asyncio.run(add_to_baseline_and_exit(args))
    else:
        asyncio.run(main_loop(args))


if __name__ == "__main__":
    main()
