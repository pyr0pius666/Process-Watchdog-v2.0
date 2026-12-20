from collections import defaultdict, deque
from dataclasses import dataclass
import csv
import json
import os
import sqlite3
import threading
import time
import psutil

SYSTEM_PROTECTED = {
    "system", "idle", "system idle process", "registry", "smss.exe", "csrss.exe",
    "wininit.exe", "services.exe", "lsass.exe", "svchost.exe", "fontdrvhost.exe",
    "dwm.exe", "explorer.exe", "memory compression", "memcompression",
    "secure system", "spoolsv.exe", "dashost.exe", "audiodg.exe", "conhost.exe",
    "dllhost.exe", "runtimebroker.exe", "searchhost.exe", "shellexperiencehost.exe",
    "startmenuexperiencehost.exe", "taskhostw.exe", "wudfhost.exe", "ctfmon.exe",
}

PRIORITY_MAP = {
    "Low": getattr(psutil, "IDLE_PRIORITY_CLASS", 64),
    "Below Normal": getattr(psutil, "BELOW_NORMAL_PRIORITY_CLASS", 16384),
    "Normal": getattr(psutil, "NORMAL_PRIORITY_CLASS", 32),
    "High": getattr(psutil, "HIGH_PRIORITY_CLASS", 128),
}


@dataclass
class ProcessEntry:
    pid: int
    ppid: int
    name: str
    ram_mb: float
    cpu_pct: float
    status: str
    health: str
    is_system: bool = False
    exe_path: str = ""
    threads: int = 0
    handles: int = 0
    create_time: float = 0.0
    leak_rate_mb_min: float = 0.0
    leak_r2: float = 0.0
    is_leaking: bool = False
    handle_rate_min: float = 0.0
    is_handle_leaking: bool = False
    tree_ram_mb: float = 0.0
    tree_cpu_pct: float = 0.0
    child_count: int = 0
    cmdline_str: str = ""
    io_str: str = ""
    uptime_str: str = ""


@dataclass
class AlertRecord:
    timestamp: str
    category: str
    pid: int
    name: str
    action: str
    reason: str


@dataclass
class AppRule:
    max_ram_mb: float | None = None
    max_cpu_pct: float | None = None
    auto_throttle: bool = False
    never_kill: bool = False
    always_notify: bool = False


class WatchdogEngine:
    def __init__(self, db_path: str = "watchdog_history.db"):
        self.max_ram_mb = 1500.0
        self.max_cpu_pct = 85.0
        self.max_temp_c = 85.0
        self.simulated_temp_c = None
        self.target_filter = ""
        self.auto_kill = False
        self.hide_system_apps = False
        self.stop_detecting_system_apps = False
        self.whitelist = {"system", "explorer.exe", "python.exe", "pythonw.exe", "processwatchdog.exe"}
        self.app_rules: dict[str, AppRule] = {}

        self.cpu_cores = max(1, os.cpu_count() or 1)
        self.alerts = []
        self.freed_ram_mb = 0.0
        self.last_alert_ts = {}
        self._db_lock = threading.Lock()
        self._ram_samples = defaultdict(lambda: deque(maxlen=12))
        self._handle_samples = defaultdict(lambda: deque(maxlen=12))
        self._temp_samples = deque(maxlen=4)
        self._seen_cpu_pids: set[int] = set()
        self.baseline_procs: dict[str, float] = {}
        self.baseline_ports: set[str] = set()
        self.baseline_ts: str = ""
        self.db_path = db_path
        self._init_db()
        self.load_latest_baseline()

    def _normalize_cpu_pct(self, raw_cpu: float) -> float:
        val = max(0.0, float(raw_cpu or 0.0))
        if val > 100.0 and self.cpu_cores > 1:
            return min(100.0, val / self.cpu_cores)
        return min(100.0, val)

    def _connect(self):
        conn = sqlite3.connect(self.db_path, timeout=5.0)
        conn.execute("PRAGMA journal_mode=WAL;")
        conn.execute("PRAGMA synchronous=NORMAL;")
        return conn

    def _init_db(self):
        try:
            with self._db_lock, self._connect() as conn:
                conn.execute(
                    """
                    CREATE TABLE IF NOT EXISTS alerts (
                        id INTEGER PRIMARY KEY AUTOINCREMENT,
                        ts TEXT NOT NULL,
                        category TEXT NOT NULL,
                        pid INTEGER NOT NULL,
                        name TEXT NOT NULL,
                        action TEXT NOT NULL,
                        reason TEXT NOT NULL
                    )
                    """
                )
                conn.execute(
                    """
                    CREATE TABLE IF NOT EXISTS baselines (
                        id INTEGER PRIMARY KEY AUTOINCREMENT,
                        ts TEXT NOT NULL,
                        procs_json TEXT NOT NULL,
                        ports_json TEXT NOT NULL
                    )
                    """
                )
                conn.commit()
        except Exception:
            pass

    def _record_db_alert(self, rec: AlertRecord):
        try:
            with self._db_lock, self._connect() as conn:
                conn.execute(
                    "INSERT INTO alerts (ts, category, pid, name, action, reason) VALUES (?, ?, ?, ?, ?, ?)",
                    (rec.timestamp, rec.category, rec.pid, rec.name, rec.action, rec.reason),
                )
                conn.commit()
        except Exception:
            pass

    def load_recent_db_alerts(self, limit: int = 100):
        try:
            with self._db_lock, self._connect() as conn:
                cur = conn.execute(
                    "SELECT ts, category, pid, name, action, reason FROM alerts ORDER BY id DESC LIMIT ?",
                    (limit,),
                )
                return cur.fetchall()
        except Exception:
            return [(a.timestamp, a.category, a.pid, a.name, a.action, a.reason) for a in reversed(self.alerts[-limit:])]

    def save_baseline(self, entries: list[ProcessEntry], ports: list[str] | None = None):
        procs = defaultdict(float)
        for e in entries:
            procs[e.name.lower()] += e.ram_mb
        ports_set = set(ports or [])
        ts = time.strftime("%Y-%m-%d %H:%M:%S")
        self.baseline_procs = dict(procs)
        self.baseline_ports = ports_set
        self.baseline_ts = ts
        try:
            with self._db_lock, self._connect() as conn:
                conn.execute(
                    "INSERT INTO baselines (ts, procs_json, ports_json) VALUES (?, ?, ?)",
                    (ts, json.dumps(self.baseline_procs), json.dumps(sorted(self.baseline_ports))),
                )
                conn.commit()
        except Exception:
            pass
        return ts

    def load_latest_baseline(self):
        try:
            with self._db_lock, self._connect() as conn:
                row = conn.execute(
                    "SELECT ts, procs_json, ports_json FROM baselines ORDER BY id DESC LIMIT 1"
                ).fetchone()
                if row:
                    self.baseline_ts = row[0]
                    self.baseline_procs = json.loads(row[1] or "{}")
                    self.baseline_ports = set(json.loads(row[2] or "[]"))
        except Exception:
            pass

    def baseline_drift(self, entries: list[ProcessEntry]):
        current = defaultdict(float)
        for e in entries:
            current[e.name.lower()] += e.ram_mb
        new_apps = sorted(k for k in current if k not in self.baseline_procs)
        drifted = []
        for name, ram in current.items():
            base = self.baseline_procs.get(name)
            if base is not None and ram - base >= 250.0 and ram >= base * 1.4:
                drifted.append((name, ram - base))
        drifted.sort(key=lambda x: x[1], reverse=True)
        return new_apps, drifted

    def export_csv(self, filepath: str):
        rows = self.load_recent_db_alerts(limit=5000)
        try:
            with open(filepath, "w", newline="", encoding="utf-8") as f:
                writer = csv.writer(f)
                writer.writerow(["Timestamp", "Category", "PID", "Process", "Action", "Reason"])
                writer.writerows(rows)
            return True, f"Exported {len(rows)} alert records to {filepath}"
        except Exception as e:
            return False, f"Export failed: {e}"

    def get_rule(self, name: str) -> AppRule:
        return self.app_rules.get((name or "").strip().lower(), AppRule())

    def set_rule(self, name: str, rule: AppRule):
        low = (name or "").strip().lower()
        if not low:
            return
        if not any([rule.max_ram_mb is not None, rule.max_cpu_pct is not None, rule.auto_throttle, rule.never_kill, rule.always_notify]):
            self.app_rules.pop(low, None)
        else:
            self.app_rules[low] = rule

    def is_protected(self, name: str) -> bool:
        low = (name or "").strip().lower()
        rule = self.app_rules.get(low)
        if rule and rule.never_kill:
            return True
        return low in SYSTEM_PROTECTED or low in self.whitelist

    def is_system_process(self, name: str, exe_path: str = "", pid: int = 0) -> bool:
        low = (name or "").strip().lower()
        if pid <= 4 or low in SYSTEM_PROTECTED:
            return True
        path_low = (exe_path or "").replace("/", "\\").lower()
        return bool(path_low and ("\\windows\\system32\\" in path_low or "\\windows\\syswow64\\" in path_low or "\\windows\\winsxs\\" in path_low))

    def add_to_whitelist(self, name: str):
        low = (name or "").strip().lower()
        if low:
            self.whitelist.add(low)

    @staticmethod
    def _ols_slope_and_r2(samples: deque, min_window_min: float = 0.25):
        if len(samples) < 4:
            return 0.0, 0.0
        t0 = samples[0][0]
        xs = [(t - t0) / 60.0 for t, _ in samples]
        ys = [v for _, v in samples]
        if xs[-1] - xs[0] < min_window_min:
            return 0.0, 0.0
        n = len(xs)
        mx = sum(xs) / n
        my = sum(ys) / n
        sxx = sum((x - mx) ** 2 for x in xs)
        if sxx <= 1e-9:
            return 0.0, 0.0
        sxy = sum((x - mx) * (y - my) for x, y in zip(xs, ys))
        syy = sum((y - my) ** 2 for y in ys)
        slope = sxy / sxx
        r2 = (sxy * sxy) / (sxx * syy) if syy > 1e-9 else 0.0
        return slope, max(0.0, min(1.0, r2))

    def _compute_leak_metrics(self, pid: int, ram_mb: float, handles: int, now: float):
        ram_q = self._ram_samples[pid]
        ram_q.append((now, ram_mb))
        slope, r2 = self._ols_slope_and_r2(ram_q)
        is_leaking = slope >= 25.0 and ram_mb >= 300.0 and r2 >= 0.55

        h_rate = 0.0
        h_leaking = False
        if handles > 0:
            h_q = self._handle_samples[pid]
            h_q.append((now, float(handles)))
            h_slope, h_r2 = self._ols_slope_and_r2(h_q)
            h_rate = round(h_slope, 1)
            h_leaking = h_slope >= 150.0 and handles >= 800 and h_r2 >= 0.55
        return round(slope, 1), round(r2, 2), is_leaking, h_rate, h_leaking

    def read_temperature_c(self, cpu_pct: float = 0.0):
        if self.simulated_temp_c is not None:
            return float(self.simulated_temp_c), "Simulated"
        try:
            temps = psutil.sensors_temperatures()
            if temps:
                for _, entries in temps.items():
                    for item in entries:
                        if item.current and item.current > 0:
                            val = float(item.current)
                            self._temp_samples.append(val)
                            return round(sum(self._temp_samples) / len(self._temp_samples), 1), "Hardware Sensor"
        except Exception:
            pass
        est = 38.0 + (max(0.0, min(100.0, float(cpu_pct))) * 0.47)
        self._temp_samples.append(est)
        return round(sum(self._temp_samples) / len(self._temp_samples), 1), "Estimated (CPU)"

    def scan_processes(self, search: str = "", sort_by: str = "ram", inspect_pid: int | None = None):
        q = (search or "").strip().lower()
        target = (self.target_filter or "").strip().lower()
        now = time.time()
        entries = []
        active_pids = set()

        attrs = ["pid", "ppid", "name", "memory_info", "cpu_percent", "status", "exe", "num_threads", "create_time"]
        for proc in psutil.process_iter(attrs):
            try:
                info = proc.info
                pid = int(info["pid"])
                if pid <= 4:
                    continue
                name = info.get("name") or f"pid_{pid}"
                exe_path = str(info.get("exe") or "")
                is_sys = self.is_system_process(name, exe_path, pid)

                if self.stop_detecting_system_apps and is_sys:
                    self._ram_samples.pop(pid, None)
                    self._handle_samples.pop(pid, None)
                    continue

                low = name.lower()
                if q and q not in low and q not in str(pid):
                    continue
                if target and target not in low:
                    continue

                mem = info.get("memory_info")
                ram_mb = (mem.rss / (1024 * 1024)) if mem else 0.0
                cores = max(1, os.cpu_count() or 1)
                raw_cpu = max(0.0, float(info.get("cpu_percent") or 0.0))
                cpu_pct = 0.0 if pid not in self._seen_cpu_pids else min(100.0, raw_cpu / cores)
                self._seen_cpu_pids.add(pid)
                status = str(info.get("status") or "running")
                threads = int(info.get("num_threads") or 0)
                ctime = float(info.get("create_time") or 0.0)

                handles = 0
                should_read_handles = (not is_sys and ram_mb >= 120.0) or (pid in self._handle_samples) or (inspect_pid == pid)
                if should_read_handles and hasattr(proc, "num_handles"):
                    try:
                        handles = int(proc.num_handles())
                    except Exception:
                        handles = 0

                active_pids.add(pid)
                leak_rate, r2, is_leaking, h_rate, h_leaking = self._compute_leak_metrics(pid, ram_mb, handles, now)

                rule = self.get_rule(name)
                cap_ram = rule.max_ram_mb if rule.max_ram_mb is not None else self.max_ram_mb
                cap_cpu = rule.max_cpu_pct if rule.max_cpu_pct is not None else self.max_cpu_pct

                if ram_mb >= cap_ram or cpu_pct >= cap_cpu:
                    health = "Critical"
                elif is_leaking or h_leaking or ram_mb >= cap_ram * 0.75 or cpu_pct >= cap_cpu * 0.75:
                    health = "Heavy"
                else:
                    health = "Normal"

                entries.append(
                    ProcessEntry(
                        pid=pid, ppid=int(info.get("ppid") or 0), name=name, ram_mb=ram_mb,
                        cpu_pct=cpu_pct, status=status, health=health, is_system=is_sys,
                        exe_path=exe_path, threads=threads, handles=handles, create_time=ctime,
                        leak_rate_mb_min=leak_rate, leak_r2=r2, is_leaking=is_leaking,
                        handle_rate_min=h_rate, is_handle_leaking=h_leaking,
                    )
                )
            except (psutil.NoSuchProcess, psutil.AccessDenied, psutil.ZombieProcess):
                continue

        children_map = defaultdict(list)
        by_pid = {e.pid: e for e in entries}
        for e in entries:
            if e.ppid in by_pid and e.ppid != e.pid:
                children_map[e.ppid].append(e)

        def _tree_stats(root_e: ProcessEntry, seen: set[int]):
            seen.add(root_e.pid)
            tot_ram, tot_cpu, cnt = root_e.ram_mb, root_e.cpu_pct, 0
            for ch in children_map.get(root_e.pid, []):
                if ch.pid in seen:
                    continue
                cnt += 1
                cr, cc, ccnt = _tree_stats(ch, seen)
                tot_ram += cr
                tot_cpu += cc
                cnt += ccnt
            return tot_ram, min(100.0, tot_cpu), cnt

        for e in entries:
            e.tree_ram_mb, e.tree_cpu_pct, e.child_count = _tree_stats(e, set())

        for stale_pid in list(self._ram_samples.keys()):
            if stale_pid not in active_pids:
                del self._ram_samples[stale_pid]
                self._handle_samples.pop(stale_pid, None)
        self._seen_cpu_pids.intersection_update(active_pids)

        if sort_by == "cpu":
            entries.sort(key=lambda e: e.cpu_pct, reverse=True)
        elif sort_by == "pid":
            entries.sort(key=lambda e: e.pid)
        elif sort_by == "name":
            entries.sort(key=lambda e: e.name.lower())
        else:
            entries.sort(key=lambda e: e.ram_mb, reverse=True)
        return entries

    def enrich_process_details(self, entry: ProcessEntry) -> ProcessEntry:
        try:
            p = psutil.Process(entry.pid)
            try:
                cmd = p.cmdline()
                entry.cmdline_str = " ".join(cmd)[:180] if cmd else (entry.exe_path or entry.name)
            except Exception:
                entry.cmdline_str = entry.exe_path or entry.name
            try:
                io = p.io_counters()
                entry.io_str = f"Read: {io.read_bytes / (1024*1024):.1f} MB | Write: {io.write_bytes / (1024*1024):.1f} MB"
            except Exception:
                entry.io_str = "I/O: N/A"
            if entry.create_time > 0:
                sec = max(0, int(time.time() - entry.create_time))
                h, rem = divmod(sec, 3600)
                m, s = divmod(rem, 60)
                entry.uptime_str = f"{h}h {m}m {s}s" if h else f"{m}m {s}s"
            else:
                entry.uptime_str = "N/A"
        except Exception:
            entry.cmdline_str = entry.exe_path or entry.name
            entry.io_str = "I/O: N/A"
            entry.uptime_str = "N/A"
        return entry

    def _log_alert(self, key: str, pid: int, name: str, category: str, action: str, reason: str, cooldown_sec: float = 12.0):
        now = time.time()
        if now - self.last_alert_ts.get(key, 0.0) < cooldown_sec:
            return None
        self.last_alert_ts[key] = now
        rec = AlertRecord(time.strftime("%H:%M:%S"), category, pid, name, action, reason)
        self.alerts.append(rec)
        self._record_db_alert(rec)
        return rec

    def terminate_process(self, pid: int, include_children: bool = False):
        try:
            proc = psutil.Process(pid)
            name = proc.name()
            if self.is_protected(name):
                return False, f"Protected process '{name}' cannot be closed."
            freed_mb = proc.memory_info().rss / (1024 * 1024)
            targets = [c for c in proc.children(recursive=True) if not self.is_protected(c.name())] if include_children else []
            targets.append(proc)
            for t in targets:
                try:
                    t.terminate()
                except Exception:
                    pass
            _, alive = psutil.wait_procs(targets, timeout=2.0)
            for t in alive:
                try:
                    t.kill()
                except Exception:
                    pass
            self.freed_ram_mb += freed_mb
            self._ram_samples.pop(pid, None)
            self._handle_samples.pop(pid, None)
            return True, f"Closed {name} (PID {pid}), freed ~{freed_mb:.0f} MB."
        except psutil.NoSuchProcess:
            return False, f"PID {pid} already closed."
        except psutil.AccessDenied:
            return False, f"Permission denied closing PID {pid} (try Run as Administrator)."
        except Exception as e:
            return False, f"Could not close PID {pid}: {e}"

    def suspend_tree(self, pid: int):
        try:
            root = psutil.Process(pid)
            targets = [root] + root.children(recursive=True)
            stopped = 0
            for p in targets:
                try:
                    if self.is_protected(p.name()):
                        continue
                    p.resume() if p.status() == psutil.STATUS_STOPPED else p.suspend()
                    stopped += 1
                except Exception:
                    pass
            return True, f"Paused/resumed {stopped} process(es) in group."
        except Exception as e:
            return False, f"Group pause failed: {e}"

    def set_tree_priority(self, pid: int, level_name: str):
        cls = PRIORITY_MAP.get(level_name)
        if cls is None:
            return False, f"Unknown speed '{level_name}'."
        try:
            root = psutil.Process(pid)
            changed = 0
            for p in [root] + root.children(recursive=True):
                try:
                    p.nice(cls)
                    changed += 1
                except Exception:
                    pass
            return True, f"Set {level_name} speed on {changed} process(es)."
        except Exception as e:
            return False, f"Speed change failed: {e}"

    def suspend_or_resume(self, pid: int):
        try:
            proc = psutil.Process(pid)
            name = proc.name()
            if self.is_protected(name):
                return False, f"Protected app '{name}' cannot be paused."
            if proc.status() == psutil.STATUS_STOPPED:
                proc.resume()
                return True, f"Resumed {name} (PID {pid})."
            proc.suspend()
            return True, f"Paused {name} (PID {pid})."
        except Exception as e:
            return False, f"Pause/resume failed for PID {pid}: {e}"

    def set_priority(self, pid: int, level_name: str):
        cls = PRIORITY_MAP.get(level_name)
        if cls is None:
            return False, f"Unknown speed '{level_name}'."
        try:
            proc = psutil.Process(pid)
            proc.nice(cls)
            return True, f"Set {proc.name()} (PID {pid}) speed to {level_name}."
        except Exception as e:
            return False, f"Speed change failed: {e}"

    def enforce_policies(self, entries, temp_c: float):
        fired = []
        if temp_c >= self.max_temp_c:
            rec = self._log_alert("temp_global", 0, "System Thermal", "TEMP", "WARNED", f"Temp {temp_c:.1f}C >= {self.max_temp_c:.1f}C", cooldown_sec=15.0)
            if rec:
                fired.append(rec)

        for e in entries:
            if (self.stop_detecting_system_apps or self.hide_system_apps) and e.is_system:
                continue
            rule = self.get_rule(e.name)
            cap_ram = rule.max_ram_mb if rule.max_ram_mb is not None else self.max_ram_mb
            cap_cpu = rule.max_cpu_pct if rule.max_cpu_pct is not None else self.max_cpu_pct
            cooldown = 5.0 if rule.always_notify else 12.0

            if e.is_leaking and not self.is_protected(e.name):
                rec = self._log_alert(f"leak_{e.pid}", e.pid, e.name, "LEAK", "WARNED", f"Memory climbing {e.leak_rate_mb_min:+.1f} MB/min (confidence {int(e.leak_r2*100)}%) at {e.ram_mb:.0f} MB", cooldown_sec=30.0)
                if rec:
                    fired.append(rec)

            if e.is_handle_leaking and not self.is_protected(e.name):
                rec = self._log_alert(f"hleak_{e.pid}", e.pid, e.name, "LEAK", "WARNED", f"System handles {e.handles} rising {e.handle_rate_min:+.0f}/min", cooldown_sec=30.0)
                if rec:
                    fired.append(rec)

            over_ram = e.ram_mb >= cap_ram
            over_cpu = e.cpu_pct >= cap_cpu
            if not (over_ram or over_cpu):
                continue

            reasons = []
            if over_ram:
                reasons.append(f"RAM {e.ram_mb:.0f}MB > {cap_ram:.0f}MB")
            if over_cpu:
                reasons.append(f"CPU {e.cpu_pct:.0f}% > {cap_cpu:.0f}%")
            reason_str = " & ".join(reasons)

            if rule.auto_throttle and not self.is_protected(e.name):
                ok, msg = self.set_priority(e.pid, "Below Normal")
                rec = self._log_alert(f"thr_{e.pid}", e.pid, e.name, "RESOURCE", "THROTTLED" if ok else "WARNED", f"{reason_str} ({msg})", cooldown_sec=cooldown)
                if rec:
                    fired.append(rec)
                continue

            if self.auto_kill and not self.is_protected(e.name):
                ok, msg = self.terminate_process(e.pid, include_children=False)
                rec = self._log_alert(f"kill_{e.pid}", e.pid, e.name, "RESOURCE", "AUTO-KILLED" if ok else "KILL-FAILED", f"{reason_str} ({msg})", cooldown_sec=cooldown)
                if rec:
                    fired.append(rec)
            else:
                action = "PROTECTED" if self.is_protected(e.name) else "WARNED"
                rec = self._log_alert(f"warn_{e.pid}", e.pid, e.name, "RESOURCE", action, reason_str, cooldown_sec=cooldown)
                if rec:
                    fired.append(rec)
        return fired

    def boost_memory(self, min_ram_mb: float = 250.0):
        killed, freed = 0, 0.0
        for proc in psutil.process_iter(["pid", "name", "memory_info", "exe"]):
            try:
                pid = int(proc.info["pid"])
                if pid == os.getpid():
                    continue
                name = proc.info.get("name") or ""
                exe_path = str(proc.info.get("exe") or "")
                if self.is_protected(name) or self.is_system_process(name, exe_path, pid):
                    continue
                mem = proc.info.get("memory_info")
                ram_mb = (mem.rss / (1024 * 1024)) if mem else 0.0
                if ram_mb >= min_ram_mb:
                    ok, _ = self.terminate_process(pid, include_children=False)
                    if ok:
                        killed += 1
                        freed += ram_mb
            except Exception:
                continue
        return killed, freed