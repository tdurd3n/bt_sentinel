# BT Sentinel

A Linux Bluetooth proximity sensor that continuously scans for nearby devices, compares them against a known-device baseline, and flags unknown or new devices.

## Features

- **Dual scanning** -- BLE via [bleak](https://github.com/hbldh/bleak) and Classic Bluetooth via `bluetoothctl`, running concurrently
- **Baseline management** -- JSON file of known/trusted devices (MAC as key, with a user-editable `label` field)
- **Console mode** -- ANSI-colored table output with `[NEW]`/`[OK]` status indicators
- **Web mode** -- built-in HTTP server with auto-refreshing HTML dashboard
- **Web-based tagging** -- mark unknown devices as known directly from the web interface with an optional label
- **Auto-baseline** -- devices seen continuously for a configurable duration (default 1 hour) are automatically added to the baseline
- **CSV logging** -- optionally append all detections to a CSV file
- **Graceful shutdown** -- handles SIGINT/SIGTERM, cleans up the web server, and prints a session summary

## Requirements

- Python 3.8+
- Linux with BlueZ (`bluetoothctl`) and/or a BLE-capable adapter
- `bleak` Python package

## Installation

```
pip install -r requirements.txt
```

## Usage

### Console mode (default)

```
python bt_sentinel.py
```

### Web mode

```
python bt_sentinel.py --mode web --port 9090 --refresh 15
```

Open `http://localhost:9090` in a browser. The page auto-refreshes at the configured interval. Unknown devices have a "Mark Known" button to add them to the baseline with an optional label.

### Seed the baseline with currently visible devices

```
python bt_sentinel.py --add-to-baseline
```

This runs a single scan, adds all discovered devices to the baseline file, and exits.

### Specify adapter, logging, and verbose output

```
python bt_sentinel.py --adapter hci1 --verbose --log-file detections.csv
```

### Disable auto-baseline

```
python bt_sentinel.py --auto-baseline 0
```

## CLI Reference

| Argument | Default | Description |
|---|---|---|
| `--mode` | `console` | Output mode: `console` or `web` |
| `--port` | `8080` | HTTP port for web mode |
| `--refresh` | `30` | Scan/display refresh interval in seconds |
| `--adapter` | `hci0` | Bluetooth adapter to use |
| `--baseline` | `./baseline.json` | Path to the baseline JSON file |
| `--scan-duration` | `10` | Duration in seconds for each BT scan |
| `--add-to-baseline` | off | Run one scan, add all devices to baseline, then exit |
| `--auto-baseline` | `3600` | Seconds a new device must be seen before auto-adding to baseline (0 to disable) |
| `--log-file` | none | Path to a CSV log file for all detections |
| `--verbose` | off | Enable verbose/debug output |

## Baseline File Format

The baseline file is human-readable and editable JSON. Each key is a MAC address:

```json
{
  "AA:BB:CC:DD:EE:FF": {
    "label": "My Phone",
    "name": "iPhone",
    "first_seen": "2026-04-15 12:00:00"
  }
}
```

The `label` field is for your own reference -- set it to whatever helps you identify the device. The baseline is reloaded on every scan cycle, so edits take effect without restarting.

## Recorded Fields

Each detected device includes:

- Timestamp (date + time)
- MAC address
- Device name (if advertised)
- RSSI signal strength (BLE only)
- Device type (BLE / Classic)
- Scan source (ble, classic, or both)
- Manufacturer data (BLE only, hex-encoded)

## Permissions

Bluetooth scanning typically requires elevated privileges. Either run with `sudo` or add your user to the `bluetooth` group:

```
sudo usermod -aG bluetooth $USER
```

Log out and back in for the group change to take effect.
