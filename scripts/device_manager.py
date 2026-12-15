#!/usr/bin/env python3

import argparse
import fcntl
import json
import os
import pwd
import select
import signal
import stat
import subprocess
import sys
import time

from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
PYTHON = ROOT / ".venv/bin/python"
DEVICE_DIR = ROOT / "infrastructure/devices"
LOG_DIR = ROOT / "logs/devices"

RUNTIME = Path("/run/edge-ai-secure-iot-gateway")

CLIENTS = ["camera", "hvac", "lock", "printer"]
DEVICES = ["server", *CLIENTS]

SERVER_IP = "10.10.10.15"
HTTP_PORT = 8080
UDP_PORT = 5000

BOOT_ID = Path(
    "/proc/sys/kernel/random/boot_id"
).read_text().strip()


def namespace(device):
    return f"iot-{device}"


def record_path(device):
    return RUNTIME / f"{device}.json"


def command_for(device):
    if device == "server":
        return [
            str(PYTHON),
            str(DEVICE_DIR / "server.py")
        ]

    return [
        str(PYTHON),
        str(DEVICE_DIR / "emulator.py"),
        device
    ]


def run_command(command, timeout=10):
    return subprocess.run(
        command,
        capture_output=True,
        text=True,
        timeout=timeout,
        check=True
    )


def namespace_pids(device):
    result = run_command([
        "ip", "netns", "pids", namespace(device)
    ])

    return {
        int(value)
        for value in result.stdout.split()
    }


def process_start_time(pid):
    try:
        raw = Path(f"/proc/{pid}/stat").read_text()
        fields = raw.rsplit(")", 1)[1].split()

        if fields[0] == "Z":
            return None

        return fields[19]

    except (OSError, IndexError):
        return None


def namespace_inode(device):
    return Path(
        f"/run/netns/{namespace(device)}"
    ).stat().st_ino


def read_record(device):
    try:
        return json.loads(record_path(device).read_text())
    except FileNotFoundError:
        return None


def write_record(device, pid):
    start_time = process_start_time(pid)

    if start_time is None:
        raise RuntimeError(
            f"{device} exited during startup"
        )

    record = {
        "device": device,
        "pid": pid,
        "start_time": start_time,
        "boot_id": BOOT_ID,
        "namespace_inode": namespace_inode(device)
    }

    temporary = RUNTIME / f"{device}.tmp"

    temporary.write_text(json.dumps(record))
    temporary.chmod(0o600)
    temporary.replace(record_path(device))


def process_matches(device, record):
    if not record:
        return False

    try:
        pid = int(record["pid"])

        if record["device"] != device:
            return False

        if record["boot_id"] != BOOT_ID:
            return False

        if process_start_time(pid) != record["start_time"]:
            return False

        if namespace_inode(device) != record["namespace_inode"]:
            return False

        actual_namespace = Path(
            f"/proc/{pid}/ns/net"
        ).stat().st_ino

        if actual_namespace != record["namespace_inode"]:
            return False

        raw = Path(f"/proc/{pid}/cmdline").read_bytes()

        arguments = [
            value.decode(errors="replace")
            for value in raw.split(b"\0")
            if value
        ]

        return arguments == command_for(device)

    except (OSError, KeyError, ValueError):
        return False


def running_pid(device):
    record = read_record(device)

    if process_matches(device, record):
        return int(record["pid"])

    return None


def invoking_user():
    username = os.environ.get("SUDO_USER")

    if not username or username == "root":
        raise RuntimeError(
            "Run the manager through sudo from your normal user."
        )

    return pwd.getpwnam(username)


def unprivileged_command(command):
    user = invoking_user()

    return [
        "setpriv",
        f"--reuid={user.pw_uid}",
        f"--regid={user.pw_gid}",
        "--init-groups",
        "--no-new-privs",
        "--",
        *command
    ]


def collector_health():
    http_ok = False
    udp_ok = False

    code = """
import json
import urllib.request

opener = urllib.request.build_opener(
    urllib.request.ProxyHandler({})
)

with opener.open(
    'http://10.10.10.15:8080/health',
    timeout=2
) as response:
    data = json.load(response)

    if response.status != 200:
        raise RuntimeError("HTTP status failure")

    if data.get("status") != "online":
        raise RuntimeError("Collector unavailable")
"""

    try:
        run_command([
            "ip", "netns", "exec", "iot-server",
            *unprivileged_command([
                str(PYTHON), "-c", code
            ])
        ], timeout=5)

        http_ok = True

    except (subprocess.SubprocessError, OSError):
        pass

    try:
        result = run_command([
            "ip", "netns", "exec", "iot-server",
            "ss", "-H", "-lunp"
        ])

        expected = f"{SERVER_IP}:{UDP_PORT}"
        server_pid = running_pid("server")

        udp_ok = bool(server_pid) and any(
            expected in line.split()
            and f"pid={server_pid}," in line
            for line in result.stdout.splitlines()
        )

    except (subprocess.SubprocessError, OSError):
        pass

    return http_ok, udp_ok


def preflight():
    if not PYTHON.is_file():
        raise RuntimeError("Virtual environment missing")

    run_command(["ovs-vsctl", "br-exists", "iot-bridge"])

    for device in DEVICES:
        if not Path(
            f"/run/netns/{namespace(device)}"
        ).exists():
            raise RuntimeError(
                f"Missing namespace: {namespace(device)}"
            )

        managed = running_pid(device)

        unmanaged = namespace_pids(device) - (
            {managed} if managed else set()
        )

        if unmanaged:
            raise RuntimeError(
                f"Unmanaged processes in {namespace(device)}: "
                f"{sorted(unmanaged)}"
            )

    print("[PASS] Network and process preflight")


def start_device(device):
    existing = running_pid(device)

    if existing:
        print(f"[SKIP] {device}: PID {existing}")
        return False

    record_path(device).unlink(missing_ok=True)

    user = invoking_user()

    command = [
        "ip", "netns", "exec", namespace(device),
        *unprivileged_command(command_for(device))
    ]

    log_path = LOG_DIR / f"{device}.log"

    fd = os.open(
        log_path,
        os.O_WRONLY | os.O_CREAT | os.O_APPEND | os.O_NOFOLLOW,
        0o640
    )

    with os.fdopen(fd, "a") as output:
        os.fchown(output.fileno(), user.pw_uid, user.pw_gid)

        output.write(
            f"\n===== START {time.ctime()} =====\n"
        )
        output.flush()

        process = subprocess.Popen(
            command,
            stdin=subprocess.DEVNULL,
            stdout=output,
            stderr=subprocess.STDOUT,
            start_new_session=True,
            cwd=ROOT,
            env={
                **os.environ,
                "HOME": user.pw_dir,
                "USER": user.pw_name,
                "LOGNAME": user.pw_name,
                "PYTHONUNBUFFERED": "1"
            }
        )

    try:
        deadline = time.monotonic() + 5

        while time.monotonic() < deadline:
            if process.poll() is not None:
                raise RuntimeError(
                    f"{device} exited. Check {log_path}"
                )

            write_record(device, process.pid)

            if running_pid(device):
                break

            time.sleep(0.2)

        else:
            raise RuntimeError(
                f"Identity verification failed: {device}"
            )

    except BaseException:
        if process.poll() is None:
            process.terminate()

            try:
                process.wait(timeout=3)
            except subprocess.TimeoutExpired:
                process.kill()
                process.wait()

        record_path(device).unlink(missing_ok=True)
        raise

    print(f"[STARTED] {device}: PID {process.pid}")
    return True


def stop_device(device):
    record = read_record(device)

    if not process_matches(device, record):
        record_path(device).unlink(missing_ok=True)
        print(f"[SKIP] {device}: no matching managed process")
        return

    pid = int(record["pid"])

    try:
        fd = os.pidfd_open(pid)
    except ProcessLookupError:
        record_path(device).unlink(missing_ok=True)
        return

    try:
        if not process_matches(device, record):
            raise RuntimeError(
                f"Process identity changed: {device}"
            )

        poller = select.poll()
        poller.register(fd, select.POLLIN)

        for sig, timeout in [
            (signal.SIGINT, 5000),
            (signal.SIGTERM, 3000),
            (signal.SIGKILL, 2000)
        ]:
            if poller.poll(0):
                break

            try:
                signal.pidfd_send_signal(fd, sig)
            except ProcessLookupError:
                break

            if poller.poll(timeout):
                break

        else:
            raise RuntimeError(
                f"Unable to stop {device}"
            )

    finally:
        os.close(fd)

    record_path(device).unlink(missing_ok=True)

    print(f"[STOPPED] {device}")


def start_all():
    preflight()

    started = []

    try:
        if start_device("server"):
            started.append("server")

        deadline = time.monotonic() + 30

        while time.monotonic() < deadline:
            http_ok, udp_ok = collector_health()

            if http_ok and udp_ok:
                print("[PASS] Collector HTTP ready")
                print("[PASS] Collector UDP ready")
                break

            time.sleep(1)

        else:
            raise RuntimeError(
                "Collector readiness verification failed"
            )

        for device in CLIENTS:
            if start_device(device):
                started.append(device)

        time.sleep(2)

        if not all(running_pid(d) for d in DEVICES):
            raise RuntimeError(
                "Final process verification failed"
            )

        print("\n[SUCCESS] All five IoT devices running")

    except BaseException:
        print("[ROLLBACK] Stopping newly started devices")

        for device in reversed(started):
            try:
                stop_device(device)
            except Exception as error:
                print(f"[ROLLBACK ERROR] {device}: {error}")

        raise


def stop_all():
    errors = []

    for device in CLIENTS + ["server"]:
        try:
            stop_device(device)
        except Exception as error:
            errors.append(f"{device}: {error}")

    if errors:
        raise RuntimeError("; ".join(errors))

    print("\n[SUCCESS] Managed device shutdown complete")


def status_all():
    print("\nEDGE AI SECURE IoT GATEWAY")
    print("=" * 58)
    print(f"{'DEVICE':<15}{'PID':<12}{'STATUS':<15}")
    print("-" * 58)

    online = 0

    for device in DEVICES:
        pid = running_pid(device)

        if pid:
            online += 1

        status = "RUNNING" if pid else "STOPPED"

        print(
            f"{device.upper():<15}"
            f"{str(pid or '-'):<12}"
            f"{status:<15}"
        )

    http_ok, udp_ok = (
        collector_health()
        if running_pid("server")
        else (False, False)
    )

    print("-" * 58)
    print(f"Running devices: {online}/{len(DEVICES)}")

    print(
        "Collector HTTP:",
        "HEALTHY" if http_ok else "UNAVAILABLE"
    )

    print(
        "Collector UDP:",
        "LISTENING" if udp_ok else "UNAVAILABLE"
    )

    print("=" * 58)

    return 0 if (
        online == len(DEVICES)
        and http_ok
        and udp_ok
    ) else 1


def main():
    parser = argparse.ArgumentParser(
        description="Edge AI IoT device lifecycle manager"
    )

    parser.add_argument(
        "action",
        choices=["start", "stop", "status", "restart"]
    )

    args = parser.parse_args()

    if os.geteuid() != 0:
        print("Run through sudo.")
        return 1

    invoking_user()

    RUNTIME.mkdir(mode=0o700, exist_ok=True)

    info = RUNTIME.lstat()

    if (
        not stat.S_ISDIR(info.st_mode)
        or info.st_uid != 0
        or stat.S_IMODE(info.st_mode) != 0o700
    ):
        raise RuntimeError("Unsafe runtime directory")

    if not LOG_DIR.is_dir():
        raise RuntimeError("Device log directory missing")

    lock_path = RUNTIME / "manager.lock"

    with open(lock_path, "a") as lock:
        fcntl.flock(lock, fcntl.LOCK_EX)

        try:
            if args.action == "start":
                start_all()

            elif args.action == "stop":
                stop_all()

            elif args.action == "status":
                return status_all()

            elif args.action == "restart":
                stop_all()
                start_all()

        except KeyboardInterrupt:
            print("\n[INTERRUPTED]")
            return 130

        except Exception as error:
            print(f"[ERROR] {error}", file=sys.stderr)
            return 1

    return 0


if __name__ == "__main__":
    sys.exit(main())
