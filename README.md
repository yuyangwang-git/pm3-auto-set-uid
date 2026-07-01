# PM3 Auto Set UID

Command-line helper for Proxmark3 / PM3-SE-Hub devices that finds an available PM3 serial port, waits for a writable MIFARE Classic-compatible card, and rewrites the card UID.

Use this only with cards you own or are authorized to test.

## Features

- Automatically scans serial ports with `pyserial`
- Prioritizes USB Proxmark3-like devices and skips Bluetooth ports by default
- Uses a persistent PM3 client session for low-latency card-position feedback
- Supports dry-run mode before writing
- Can rewrite the current UID when no target UID is provided interactively

## Requirements

- Python 3.10+
- Proxmark3 client executable, by default at `install/client/proxmark3.exe` relative to the parent PM3-SE-Hub package
- Python dependency:

```powershell
python -m pip install -r requirements.txt
```

## Usage

Run interactively:

```powershell
python .\pm3_auto_set_uid.py
```

Write a specific 4-byte UID:

```powershell
python .\pm3_auto_set_uid.py A1B2C3D4
python .\pm3_auto_set_uid.py "A1 B2 C3 D4"
```

Specify a serial port:

```powershell
python .\pm3_auto_set_uid.py A1B2C3D4 --port COM8
```

Preview without writing:

```powershell
python .\pm3_auto_set_uid.py A1B2C3D4 --dry-run
```

If you press Enter at the interactive UID prompt, the script reads the current card UID and rewrites block 0 with that same UID and a recalculated BCC.

## Useful Options

```text
--repeat          Continue processing more cards after one write
--verbose         Show full port descriptions and raw PM3 command output
--oneshot         Start a new PM3 process per command for diagnostics
--all-ports       Include Bluetooth serial ports in scanning
--idle-timeout    Tune command-completion detection in persistent mode
```

## Notes

The script uses `hf mf rdbl --blk 0` and `hf mf wrbl --blk 0`, so it is intended for MIFARE Classic-compatible magic/CUID cards where block 0 is writable with the provided sector 0 key.
