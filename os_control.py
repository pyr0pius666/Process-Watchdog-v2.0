import ctypes
import time
from typing import Callable, Dict, List, Optional, Tuple
import psutil

_IS_WIN = hasattr(ctypes, "windll")
_PROTECTED_NAMES = {
    "system",
    "system idle process",
    "registry",
    "smss.exe",
    "csrss.exe",
    "wininit.exe",
    "services.exe",
    "lsass.exe",
    "winlogon.exe",
    "fontdrvhost.exe",
    "dwm.exe",
}

if _IS_WIN:
    _kernel32 = ctypes.windll.kernel32
    _psapi = ctypes.windll.psapi
    _user32 = ctypes.windll.user32
    _PROCESS_SET_QUOTA = 0x0100
    _PROCESS_QUERY_INFORMATION = 0x0400
    _PROCESS_VM_READ = 0x0010
    _EMPTY_WORKING_SET = getattr(_psapi, "EmptyWorkingSet", None)
    _IS_HUNG_WINDOW = getattr(_user32, "IsHungAppWindow", None)
    _ENUM_WINDOWS = getattr(_user32, "EnumWindows", None)
    _GET_WINDOW_THREAD_PROCESS_ID = getattr(_user32, "GetWindowThreadProcessId", None)
else:
    _kernel32 = None
    _psapi = None
    _user32 = None
    _PROCESS_SET_QUOTA = 0
    _PROCESS_QUERY_INFORMATION = 0
    _PROCESS_VM_READ = 0
    _EMPTY_WORKING_SET = None
    _IS_HUNG_WINDOW = None
    _ENUM_WINDOWS = None
    _GET_WINDOW_THREAD_PROCESS_ID = None


class ControlActionLog:
    def __init__(self, max_entries: int = 100):
        self.max_entries = max_entries
        self.entries: List[Dict[str, object]] = []

    def record(self, action: str, pid: int, name: str, ok: bool, detail: str) -> Dict[str, object]:
        item = {
            "ts": time.strftime("%H:%M:%S"),
            "action": action,
            "pid": int(pid),
            "name": name or "Unknown",
            "ok": bool(ok),
            "detail": detail,
        }
        self.entries.insert(0, item)
        if len(self.entries) > self.max_entries:
            self.entries = self.entries[: self.max_entries]
        return item

    def recent(self, limit: int = 50) -> List[Dict[str, object]]:
        return list(self.entries[:limit])


def cpu_count_logical() -> int:
    return max(1, psutil.cpu_count(logical=True) or 1)


def _guard_process(pid: int) -> Tuple[Optional[psutil.Process], Optional[str]]:
    if pid <= 4:
        return None, "Protected kernel PID."
    try:
        proc = psutil.Process(int(pid))
        name = (proc.name() or "").lower()
        if name in _PROTECTED_NAMES:
            return None, f"Blocked protected system process ({proc.name()})."
        return proc, None
    except psutil.NoSuchProcess:
        return None, f"PID {pid} no longer exists."
    except psutil.AccessDenied:
        return None, f"Access denied for PID {pid}."
    except Exception as exc:
        return None, str(exc)


def get_affinity_cores(pid: int) -> Tuple[bool, List[int], str]:
    try:
        proc = psutil.Process(int(pid))
        if not hasattr(proc, "cpu_affinity"):
            return False, [], "CPU affinity unsupported on this platform."
        cores = sorted(int(c) for c in proc.cpu_affinity())
        return True, cores, f"Cores: {','.join(str(c) for c in cores)}"
    except psutil.NoSuchProcess:
        return False, [], f"PID {pid} no longer exists."
    except psutil.AccessDenied:
        return False, [], f"Access denied reading affinity for PID {pid}."
    except Exception as exc:
        return False, [], str(exc)


def set_core_affinity(pid: int, cores: List[int], log: Optional[ControlActionLog] = None) -> Tuple[bool, str]:
    valid_cores = sorted({int(c) for c in cores if 0 <= int(c) < cpu_count_logical()})
    if not valid_cores:
        return False, "Select at least one valid CPU core."
    proc, err = _guard_process(pid)
    name = f"PID {pid}"
    try:
        name = psutil.Process(int(pid)).name() or name
    except Exception:
        pass
    if err or proc is None:
        msg = err or "Unable to access process."
        if log:
            log.record("AFFINITY", pid, name, False, msg)
        return False, msg
    try:
        if not hasattr(proc, "cpu_affinity"):
            msg = "CPU affinity unsupported on this platform."
            if log:
                log.record("AFFINITY", pid, proc.name(), False, msg)
            return False, msg
        proc.cpu_affinity(valid_cores)
        msg = f"Pinned {proc.name()} to cores {valid_cores}."
        if log:
            log.record("AFFINITY", pid, proc.name(), True, msg)
        return True, msg
    except psutil.AccessDenied:
        msg = f"Access denied pinning {proc.name()} (PID {pid})."
        if log:
            log.record("AFFINITY", pid, proc.name(), False, msg)
        return False, msg
    except Exception as exc:
        msg = str(exc)
        if log:
            log.record("AFFINITY", pid, proc.name(), False, msg)
        return False, msg


def trim_working_set(pid: int, log: Optional[ControlActionLog] = None) -> Tuple[bool, str, float]:
    proc, err = _guard_process(pid)
    name = f"PID {pid}"
    try:
        name = psutil.Process(int(pid)).name() or name
    except Exception:
        pass
    if err or proc is None:
        msg = err or "Unable to access process."
        if log:
            log.record("TRIM_RAM", pid, name, False, msg)
        return False, msg, 0.0
    if not _IS_WIN or _EMPTY_WORKING_SET is None:
        msg = "Working-set trim requires Windows."
        if log:
            log.record("TRIM_RAM", pid, proc.name(), False, msg)
        return False, msg, 0.0

    before_mb = 0.0
    try:
        before_mb = proc.memory_info().rss / (1024 * 1024)
    except Exception:
        pass

    handle = _kernel32.OpenProcess(_PROCESS_SET_QUOTA | _PROCESS_QUERY_INFORMATION | _PROCESS_VM_READ, False, int(pid))
    if not handle:
        msg = f"OpenProcess denied for {proc.name()} (PID {pid})."
        if log:
            log.record("TRIM_RAM", pid, proc.name(), False, msg)
        return False, msg, 0.0
    try:
        ok = bool(_EMPTY_WORKING_SET(handle))
    finally:
        _kernel32.CloseHandle(handle)

    if not ok:
        msg = f"EmptyWorkingSet failed for {proc.name()} (PID {pid})."
        if log:
            log.record("TRIM_RAM", pid, proc.name(), False, msg)
        return False, msg, 0.0

    after_mb = before_mb
    try:
        after_mb = proc.memory_info().rss / (1024 * 1024)
    except Exception:
        pass
    saved_mb = max(0.0, before_mb - after_mb)
    msg = f"Trimmed {proc.name()} working set: {before_mb:.1f} -> {after_mb:.1f} MB (-{saved_mb:.1f} MB)."
    if log:
        log.record("TRIM_RAM", pid, proc.name(), True, msg)
    return True, msg, saved_mb


def check_hung_window(pid: int, log: Optional[ControlActionLog] = None) -> Tuple[bool, str]:
    proc_name = f"PID {pid}"
    try:
        proc_name = psutil.Process(int(pid)).name() or proc_name
    except Exception:
        pass
    if not _IS_WIN or _ENUM_WINDOWS is None or _IS_HUNG_WINDOW is None:
        return False, f"{proc_name}: hung-window check requires Windows."

    hung_hwnds: List[int] = []
    total_hwnds = 0

    @ctypes.WINFUNCTYPE(ctypes.c_bool, ctypes.c_void_p, ctypes.c_void_p)
    def _cb(hwnd, _lparam):
        nonlocal total_hwnds
        win_pid = ctypes.c_ulong(0)
        _GET_WINDOW_THREAD_PROCESS_ID(hwnd, ctypes.byref(win_pid))
        if int(win_pid.value) == int(pid):
            total_hwnds += 1
            if _IS_HUNG_WINDOW(hwnd):
                hung_hwnds.append(int(hwnd))
        return True

    _ENUM_WINDOWS(_cb, 0)
    if total_hwnds == 0:
        msg = f"{proc_name} (PID {pid}) has no top-level windows."
        if log:
            log.record("HUNG_CHECK", pid, proc_name, True, msg)
        return False, msg
    if hung_hwnds:
        msg = f"{proc_name} (PID {pid}) has {len(hung_hwnds)}/{total_hwnds} hung window(s)."
        if log:
            log.record("HUNG_CHECK", pid, proc_name, False, msg)
        return True, msg
    msg = f"{proc_name} (PID {pid}) responsive ({total_hwnds} window(s))."
    if log:
        log.record("HUNG_CHECK", pid, proc_name, True, msg)
    return False, msg


def collect_process_diagnostics(entries: List[object], limit: int = 20) -> List[Dict[str, object]]:
    rows: List[Dict[str, object]] = []
    for e in entries[:limit]:
        pid = getattr(e, "pid", 0)
        name = getattr(e, "name", "Unknown")
        threads = getattr(e, "threads", 0)
        handles = getattr(e, "handles", 0)
        ram_mb = getattr(e, "ram_mb", 0.0)
        cpu_pct = getattr(e, "cpu_pct", 0.0)
        ok_aff, cores, _ = get_affinity_cores(pid)
        rows.append(
            {
                "pid": pid,
                "name": name,
                "ram_mb": round(float(ram_mb), 1),
                "cpu_pct": round(float(cpu_pct), 1),
                "threads": int(threads or 0),
                "handles": int(handles or 0),
                "affinity": cores if ok_aff else "n/a",
            }
        )
    return rows


def run_in_background(root, fn: Callable[[], Tuple[bool, str]], on_done: Callable[[bool, str], None]):
    import threading

    def _worker():
        try:
            ok, msg = fn()
        except Exception as exc:
            ok, msg = False, str(exc)
        root.after(0, lambda: on_done(ok, msg))

    threading.Thread(target=_worker, daemon=True).start()