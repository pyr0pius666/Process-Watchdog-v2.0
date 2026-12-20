import os
import socket
from typing import Dict, List, Tuple
import psutil

try:
    import winreg
    _WINREG = True
except Exception:
    _WINREG = False


def get_active_connections(limit: int = 80) -> List[Dict]:
    proc_names: Dict[int, str] = {}
    for proc in psutil.process_iter(["pid", "name"]):
        try:
            proc_names[proc.info["pid"]] = proc.info.get("name") or f"PID-{proc.info['pid']}"
        except (psutil.NoSuchProcess, psutil.AccessDenied, psutil.ZombieProcess):
            continue

    rows: List[Dict] = []
    try:
        conns = psutil.net_connections(kind="inet")
    except Exception:
        return rows

    for c in conns:
        if len(rows) >= limit:
            break
        proto = "TCP" if c.type == socket.SOCK_STREAM else "UDP"
        laddr = f"{c.laddr.ip}:{c.laddr.port}" if c.laddr else "-"
        raddr = f"{c.raddr.ip}:{c.raddr.port}" if c.raddr else "LISTEN / *"
        status = c.status or ("BOUND" if proto == "UDP" else "UNKNOWN")
        pid = c.pid or 0
        pname = proc_names.get(pid, "System" if pid in (0, 4) else f"PID-{pid}")
        rows.append({
            "proto": proto,
            "local": laddr,
            "remote": raddr,
            "status": status,
            "pid": pid,
            "proc": pname,
        })

    rows.sort(key=lambda r: (0 if r["status"] == "LISTEN" else 1, r["proc"].lower()))
    return rows


def get_disk_summary() -> Dict:
    drives: List[Dict] = []
    for part in psutil.disk_partitions(all=False):
        try:
            usage = psutil.disk_usage(part.mountpoint)
            drives.append({
                "device": part.device,
                "mount": part.mountpoint,
                "fstype": part.fstype,
                "free_gb": round(usage.free / (1024 ** 3), 1),
                "total_gb": round(usage.total / (1024 ** 3), 1),
                "pct": round(usage.percent, 1),
            })
        except Exception:
            continue

    io = psutil.disk_io_counters(perdisk=False)
    return {
        "drives": drives,
        "read_bytes": int(io.read_bytes) if io else 0,
        "write_bytes": int(io.write_bytes) if io else 0,
    }


def get_startup_entries() -> List[Dict]:
    if not _WINREG:
        return []

    entries: List[Dict] = []
    locations = [
        (winreg.HKEY_CURRENT_USER, r"Software\Microsoft\Windows\CurrentVersion\Run", "HKCU Run"),
        (winreg.HKEY_LOCAL_MACHINE, r"Software\Microsoft\Windows\CurrentVersion\Run", "HKLM Run"),
    ]

    for hive, subkey, scope in locations:
        try:
            with winreg.OpenKey(hive, subkey, 0, winreg.KEY_READ) as key:
                count = winreg.QueryInfoKey(key)[1]
                for idx in range(count):
                    try:
                        name, cmd, _ = winreg.EnumValue(key, idx)
                        entries.append({
                            "name": str(name),
                            "command": str(cmd),
                            "scope": scope,
                            "hive": hive,
                            "subkey": subkey,
                        })
                    except OSError:
                        continue
        except OSError:
            continue

    entries.sort(key=lambda x: x["name"].lower())
    return entries


def remove_startup_entry(hive, subkey: str, value_name: str) -> Tuple[bool, str]:
    if not _WINREG:
        return False, "Registry access is only available on Windows."
    try:
        with winreg.OpenKey(hive, subkey, 0, winreg.KEY_SET_VALUE) as key:
            winreg.DeleteValue(key, value_name)
        return True, f"Removed startup entry '{value_name}'."
    except PermissionError:
        return False, f"Permission denied removing '{value_name}' (try running as Administrator)."
    except Exception as exc:
        return False, f"Could not remove startup entry: {exc}"


def open_file_folder(path: str) -> Tuple[bool, str]:
    if not path or not os.path.exists(path):
        return False, "Executable path is unavailable or restricted."
    try:
        folder = os.path.dirname(path)
        os.startfile(folder)
        return True, f"Opened folder: {folder}"
    except Exception as exc:
        return False, f"Failed to open folder: {exc}"