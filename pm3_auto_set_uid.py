#!/usr/bin/env python3
"""
Find a Proxmark3, wait for a writable MIFARE Classic-compatible card, then
rewrite its 4-byte UID.

Examples:
    python pm3_auto_set_uid.py
    python pm3_auto_set_uid.py "A1 B2 C3 D4"
    python pm3_auto_set_uid.py A1B2C3D4 --port COM8
    python pm3_auto_set_uid.py A1B2C3D4 --repeat
"""

from __future__ import annotations

import argparse
import queue
import re
import subprocess
import sys
import threading
import time
from dataclasses import dataclass
from pathlib import Path


ROOT = Path(__file__).resolve().parent
DEFAULT_KEY = "FFFFFFFFFFFF"


def default_client_path() -> Path:
    candidates = (
        ROOT.parent / "install" / "client" / "proxmark3.exe",
        ROOT / "install" / "client" / "proxmark3.exe",
    )
    return next((path for path in candidates if path.exists()), candidates[0])


DEFAULT_CLIENT = default_client_path()

PM3_PORT_HINTS = (
    "PROXMARK",
    "PM3",
    "9AC4:4B8F",
    "2D2D:504D",
)

CLASSIC_SIGNATURES = {
    ("0004", "08"): "MIFARE Classic 1K",
    ("0002", "18"): "MIFARE Classic 4K",
    ("0044", "08"): "MIFARE Classic-compatible",
}


@dataclass(frozen=True)
class CommandResult:
    returncode: int
    output: str
    timed_out: bool = False


@dataclass(frozen=True)
class PortCandidate:
    name: str
    description: str = ""
    hwid: str = ""


@dataclass(frozen=True)
class CardSnapshot:
    block0: str
    uid: str
    bcc: str
    sak: str
    atqa: str
    card_type: str


@dataclass(frozen=True)
class CardRead:
    card: CardSnapshot | None
    output: str


ANSI_RE = re.compile(r"\x1b\[[0-9;]*m")


class Console:
    def __init__(self, verbose: bool = False) -> None:
        self.verbose = verbose
        self._section_count = 0

    def section(self, title: str) -> None:
        if self._section_count:
            print()
        print(title)
        print("-" * len(title))
        self._section_count += 1

    def field(self, label: str, value: object) -> None:
        print(f"  {label:<12} {value}")

    def message(self, text: str) -> None:
        print(f"  {text}")

    def detail(self, text: str) -> None:
        if self.verbose:
            for line in text.rstrip().splitlines():
                print(f"  {line}")


def normalize_hex(value: str, expected_bytes: int | None = None) -> str:
    hex_value = re.sub(r"[^0-9A-Fa-f]", "", value).upper()
    if not hex_value:
        raise ValueError("empty hex value")
    if len(hex_value) % 2:
        raise ValueError(f"hex value has odd length: {value!r}")
    byte_count = len(hex_value) // 2
    if expected_bytes is not None and byte_count != expected_bytes:
        raise ValueError(f"expected {expected_bytes} bytes, got {byte_count}")
    return hex_value


def pretty_hex(hex_value: str) -> str:
    return " ".join(hex_value[i : i + 2] for i in range(0, len(hex_value), 2))


def uid_bcc(uid_hex: str) -> str:
    bcc = 0
    for i in range(0, len(uid_hex), 2):
        bcc ^= int(uid_hex[i : i + 2], 16)
    return f"{bcc:02X}"


def natural_port_key(port: str) -> tuple[str, int]:
    match = re.search(r"(\d+)$", port)
    if not match:
        return port.upper(), -1
    return port[: match.start()].upper(), int(match.group(1))


def is_bluetooth_port(port: PortCandidate) -> bool:
    text = f"{port.description} {port.hwid}".upper()
    return "BTHENUM" in text or "BLUETOOTH" in text or "蓝牙" in text


def port_rank(port: PortCandidate) -> tuple[int, str, int]:
    text = f"{port.description} {port.hwid}".upper()
    if any(hint in text for hint in PM3_PORT_HINTS):
        score = 0
    elif "USB" in text or "VID:" in text:
        score = 10
    else:
        score = 50

    if is_bluetooth_port(port):
        score += 1000

    prefix, number = natural_port_key(port.name)
    return score, prefix, number


def describe_port(port: PortCandidate) -> str:
    details = " ".join(part for part in (port.description, port.hwid) if part)
    if not details:
        return port.name

    details = re.sub(r"\s+", " ", details).strip()
    if len(details) > 90:
        details = details[:87] + "..."
    return f"{port.name} ({details})"


def list_port_candidates(include_all_ports: bool) -> list[PortCandidate]:
    try:
        from serial.tools import list_ports
    except ImportError as exc:
        raise RuntimeError(
            "pyserial is required for automatic port scanning; "
            "install it with `python -m pip install pyserial`, or pass --port."
        ) from exc

    candidates_by_name: dict[str, PortCandidate] = {}
    for item in list_ports.comports():
        candidate = PortCandidate(
            name=item.device,
            description=item.description or "",
            hwid=item.hwid or "",
        )
        if not include_all_ports and is_bluetooth_port(candidate):
            continue
        candidates_by_name[candidate.name.upper()] = candidate

    return sorted(candidates_by_name.values(), key=port_rank)


def run_pm3_once(client: Path, port: str, commands: str, timeout: float) -> CommandResult:
    try:
        proc = subprocess.run(
            [str(client), port, "-f", "-c", commands],
            cwd=str(client.parent),
            stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=timeout,
        )
        return CommandResult(proc.returncode, clean_output(proc.stdout))
    except subprocess.TimeoutExpired as exc:
        output = exc.stdout or ""
        if isinstance(output, bytes):
            output = output.decode("utf-8", errors="replace")
        return CommandResult(124, clean_output(output), timed_out=True)


def clean_output(output: str) -> str:
    return ANSI_RE.sub("", output)


class PersistentPm3:
    def __init__(
        self,
        client: Path,
        port: str,
        startup_timeout: float = 3.0,
        idle_timeout: float = 0.15,
    ) -> None:
        self.idle_timeout = idle_timeout
        self._lines: queue.Queue[str] = queue.Queue()
        self._process = subprocess.Popen(
            [str(client), port, "-f"],
            cwd=str(client.parent),
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT,
            text=True,
            encoding="utf-8",
            errors="replace",
            bufsize=1,
        )
        self._reader = threading.Thread(target=self._read_stdout, daemon=True)
        self._reader.start()
        self._drain_until_idle(timeout=startup_timeout, idle_timeout=0.25)

    def close(self) -> None:
        if self._process.poll() is not None:
            return
        try:
            if self._process.stdin:
                self._process.stdin.write("quit\n")
                self._process.stdin.flush()
        except OSError:
            pass
        try:
            self._process.wait(timeout=1.0)
        except subprocess.TimeoutExpired:
            self._process.terminate()

    def run(self, command: str, timeout: float = 15.0) -> CommandResult:
        if self._process.poll() is not None:
            return CommandResult(
                returncode=self._process.returncode or 1,
                output="Proxmark3 session is not running",
            )
        if not self._process.stdin:
            return CommandResult(returncode=1, output="Proxmark3 stdin is unavailable")

        self._clear_pending_output()
        try:
            self._process.stdin.write(command + "\n")
            self._process.stdin.flush()
        except OSError as exc:
            return CommandResult(returncode=1, output=str(exc))

        output = self._drain_until_idle(timeout=timeout, idle_timeout=self.idle_timeout)
        return CommandResult(returncode=0, output=clean_output(output))

    def _read_stdout(self) -> None:
        if not self._process.stdout:
            return
        for line in self._process.stdout:
            self._lines.put(line)

    def _clear_pending_output(self) -> None:
        while True:
            try:
                self._lines.get_nowait()
            except queue.Empty:
                return

    def _drain_until_idle(self, timeout: float, idle_timeout: float) -> str:
        output: list[str] = []
        saw_output = False
        last_output = time.monotonic()
        deadline = time.monotonic() + timeout

        while time.monotonic() < deadline:
            try:
                line = self._lines.get(timeout=0.03)
            except queue.Empty:
                if saw_output and time.monotonic() - last_output >= idle_timeout:
                    break
                continue

            output.append(line)
            saw_output = True
            last_output = time.monotonic()

        return "".join(output)


class OneshotPm3:
    def __init__(self, client: Path, port: str) -> None:
        self.client = client
        self.port = port

    def run(self, command: str, timeout: float = 15.0) -> CommandResult:
        result = run_pm3_once(
            client=self.client,
            port=self.port,
            commands=command,
            timeout=timeout,
        )
        return CommandResult(
            returncode=result.returncode,
            output=result.output,
            timed_out=result.timed_out,
        )

    def close(self) -> None:
        return


Pm3Runner = PersistentPm3 | OneshotPm3


def looks_like_pm3(output: str) -> bool:
    return any(
        marker in output
        for marker in (
            "Communicating with PM3",
            "[ Proxmark3 ]",
            "Proxmark3",
            "PM3-SE-Hub",
        )
    )


def find_pm3_port(
    client: Path,
    preferred_port: str | None,
    include_all_ports: bool,
    probe_timeout: float,
    console: Console,
) -> str:
    if preferred_port:
        candidates = [PortCandidate(name=preferred_port)]
    else:
        candidates = list_port_candidates(include_all_ports=include_all_ports)

    if not candidates:
        hint = "no serial ports found"
        if not include_all_ports:
            hint += " (Bluetooth ports are skipped by default; try --all-ports)"
        raise RuntimeError(hint)

    console.section("Port")
    console.field("candidates", ", ".join(port.name for port in candidates))
    if console.verbose:
        for candidate in candidates:
            console.field(candidate.name, describe_port(candidate))

    for candidate in candidates:
        console.field("probe", candidate.name)
        result = run_pm3_once(
            client=client,
            port=candidate.name,
            commands="hw ping",
            timeout=max(1.0, probe_timeout),
        )
        if result.returncode == 0 and looks_like_pm3(result.output):
            console.field("connected", candidate.name)
            return candidate.name

        reason = "timeout" if result.timed_out else "not a Proxmark3"
        console.field(candidate.name, reason)

    raise RuntimeError("could not find a Proxmark3 on the available serial ports")


def parse_block0(output: str) -> str | None:
    table_line = re.search(
        r"\|\s*((?:[0-9A-Fa-f]{2}\s+){15}[0-9A-Fa-f]{2})\s*\|",
        output,
    )
    if table_line:
        return normalize_hex(table_line.group(1), expected_bytes=16)

    return None


def snapshot_from_block0(block0: str) -> CardSnapshot:
    uid = block0[:8]
    bcc = block0[8:10]
    sak = block0[10:12]
    atqa = block0[14:16] + block0[12:14]
    card_type = CLASSIC_SIGNATURES.get((atqa, sak), "MIFARE Classic-compatible")
    return CardSnapshot(
        block0=block0,
        uid=uid,
        bcc=bcc,
        sak=sak,
        atqa=atqa,
        card_type=card_type,
    )


def is_supported_card(card: CardSnapshot) -> bool:
    return (card.atqa, card.sak) in CLASSIC_SIGNATURES


def read_block0(
    runner: Pm3Runner,
    key: str,
) -> CardRead:
    result = runner.run(f"hf mf rdbl --blk 0 -a -k {key}", timeout=3)
    block0 = parse_block0(result.output)
    if block0 is None:
        return CardRead(card=None, output=result.output)
    return CardRead(card=snapshot_from_block0(block0), output=result.output)


def read_failure_message(output: str) -> str:
    lower_output = output.lower()
    if "multiple tags detected" in lower_output or "collision" in lower_output:
        return "multiple tags detected; keep only one card on the antenna."
    if "can't select card" in lower_output or "cant select card" in lower_output:
        return "no selectable card; place one card on the antenna or adjust its position."
    return "no card detected; adjust its position on the antenna."


def wait_for_supported_card(
    runner: Pm3Runner,
    key: str,
    interval: float,
    total_timeout: float,
    console: Console,
) -> CardSnapshot:
    start = time.monotonic()
    warned_uid: str | None = None
    console.section("Card")

    while True:
        if total_timeout and time.monotonic() - start > total_timeout:
            raise TimeoutError("timed out waiting for a supported card")

        read = read_block0(runner=runner, key=key)
        if read.card is None:
            message = read_failure_message(read.output)
            console.field("status", message)
            console.detail(read.output)
            time.sleep(interval)
            continue

        card = read.card
        console.field("type", card.card_type)
        console.field("uid", pretty_hex(card.uid))
        console.field("atqa/sak", f"{card.atqa} / {card.sak}")

        if is_supported_card(card):
            return card

        if warned_uid != card.uid:
            console.field("status", "unsupported card signature; remove it to continue.")
            warned_uid = card.uid
        time.sleep(interval)


def build_block0_with_uid(old_block0: str, new_uid: str) -> str:
    return new_uid + uid_bcc(new_uid) + old_block0[10:]


def write_uid(
    runner: Pm3Runner,
    key: str,
    uid_hex: str,
    old_block0: str,
    dry_run: bool,
    console: Console,
) -> bool:
    new_block0 = build_block0_with_uid(old_block0, uid_hex)

    console.section("Write")
    console.field("old block0", old_block0)
    console.field("target uid", pretty_hex(uid_hex))
    console.field("target bcc", new_block0[8:10])
    console.field("new block0", new_block0)

    if dry_run:
        console.field("mode", "dry-run; no data written")
        return True

    command = (
        "hf mf wrbl --blk 0 "
        f"-a -k {key} --force -d {new_block0}; "
        f"hf mf rdbl --blk 0 -a -k {key}"
    )
    result = runner.run(command, timeout=90)
    console.detail(result.output)

    if "Write ( ok )" not in result.output:
        console.field("status", "failed; PM3 did not report a successful write")
        return False

    verified_block0 = parse_block0(result.output)
    if verified_block0 and verified_block0[:8] == uid_hex:
        console.field("status", "ok")
        console.field("verified", pretty_hex(uid_hex))
        return True

    console.field("status", "write completed, but expected UID was not confirmed")
    return False


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description=(
            "Automatically find a Proxmark3, wait for a MIFARE Classic-compatible "
            "card, and write a 4-byte UID."
        )
    )
    parser.add_argument(
        "uid",
        nargs="?",
        help="target 4-byte UID, e.g. A1B2C3D4 or 'A1 B2 C3 D4'",
    )
    parser.add_argument(
        "--client",
        type=Path,
        default=DEFAULT_CLIENT,
        help=f"path to proxmark3 client (default: {DEFAULT_CLIENT})",
    )
    parser.add_argument("--port", help="serial port to use, e.g. COM8")
    parser.add_argument(
        "--key",
        default=DEFAULT_KEY,
        help=f"sector 0 key A used for reading and writing block 0 (default: {DEFAULT_KEY})",
    )
    parser.add_argument(
        "--interval",
        type=float,
        default=0.05,
        help="seconds to pause between card polling attempts (default: 0.05)",
    )
    parser.add_argument(
        "--timeout",
        type=float,
        default=0.0,
        help="seconds to wait for a supported card; 0 means forever (default: 0)",
    )
    parser.add_argument(
        "--probe-timeout",
        type=float,
        default=5.0,
        help="seconds to wait for each serial-port probe (default: 5.0)",
    )
    parser.add_argument(
        "--all-ports",
        action="store_true",
        help="also probe low-priority ports such as Bluetooth serial ports",
    )
    parser.add_argument(
        "--repeat",
        action="store_true",
        help="continue waiting for more cards after a successful write",
    )
    parser.add_argument(
        "--dry-run",
        action="store_true",
        help="show the generated block 0 data without writing",
    )
    parser.add_argument(
        "--oneshot",
        action="store_true",
        help="start a new proxmark3 process for each command; slower, useful for diagnostics",
    )
    parser.add_argument(
        "--idle-timeout",
        type=float,
        default=0.15,
        help="quiet seconds before an interactive PM3 command is considered complete (default: 0.15)",
    )
    parser.add_argument(
        "--verbose",
        action="store_true",
        help="show full port descriptions and raw Proxmark3 command output",
    )
    return parser


def prompt_for_uid() -> str | None:
    prompt = "\nTarget UID [Enter = rewrite current UID]: "
    while True:
        try:
            value = input(prompt).strip()
        except EOFError as exc:
            raise RuntimeError("no UID provided") from exc

        if not value:
            print("Will rewrite the card with its current UID.")
            return None

        try:
            return normalize_hex(value, expected_bytes=4)
        except ValueError as exc:
            print(f"Invalid UID: {exc}")


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)

    try:
        key_hex = normalize_hex(args.key, expected_bytes=6)
        uid_hex = normalize_hex(args.uid, expected_bytes=4) if args.uid else None
    except ValueError as exc:
        parser.error(str(exc))

    client = args.client.resolve()
    if not client.exists():
        print(f"[error] proxmark3 client not found: {client}", file=sys.stderr)
        return 2

    console = Console(verbose=args.verbose)
    runner: Pm3Runner | None = None

    try:
        port = find_pm3_port(
            client=client,
            preferred_port=args.port,
            include_all_ports=args.all_ports,
            probe_timeout=args.probe_timeout,
            console=console,
        )
        if uid_hex is None:
            uid_hex = prompt_for_uid()

        if args.oneshot:
            console.field("mode", "oneshot subprocess")
            runner = OneshotPm3(client=client, port=port)
        else:
            runner = PersistentPm3(
                client=client,
                port=port,
                idle_timeout=max(0.05, args.idle_timeout),
            )
            console.field("mode", "persistent session")

        while True:
            card = wait_for_supported_card(
                runner=runner,
                key=key_hex,
                interval=args.interval,
                total_timeout=args.timeout,
                console=console,
            )
            target_uid = uid_hex or card.uid
            if uid_hex is None:
                console.field("target", f"current UID ({pretty_hex(target_uid)})")

            ok = write_uid(
                runner=runner,
                key=key_hex,
                uid_hex=target_uid,
                old_block0=card.block0,
                dry_run=args.dry_run,
                console=console,
            )
            if not ok:
                return 1
            if not args.repeat:
                return 0

            console.section("Repeat")
            console.message("remove the current card; waiting before the next scan ...")
            time.sleep(max(args.interval, 2.0))
    except KeyboardInterrupt:
        print("\n[exit] interrupted by user")
        return 130
    except Exception as exc:
        print(f"[error] {exc}", file=sys.stderr)
        return 1
    finally:
        if runner is not None:
            runner.close()


if __name__ == "__main__":
    raise SystemExit(main())
