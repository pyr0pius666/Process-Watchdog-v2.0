import datetime
import io
import json
import os
import platform
import zipfile
from typing import Iterable, List, Optional, Sequence
import psutil


def export_diagnostic_bundle(
    engine,
    entries: Sequence[object],
    temp_c: float,
    temp_source: str,
    out_dir: str = "diagnostics_bundles",
    control_actions: Optional[Iterable[dict]] = None,
    process_diagnostics: Optional[Iterable[dict]] = None,
):
    os.makedirs(out_dir, exist_ok=True)
    stamp = datetime.datetime.now().strftime("%Y%m%d_%H%M%S")
    zip_path = os.path.join(out_dir, f"watchdog_bundle_{stamp}.zip")

    vm = psutil.virtual_memory()
    top_procs = []
    for e in list(entries)[:30]:
        top_procs.append(
            {
                "pid": getattr(e, "pid", None),
                "name": getattr(e, "name", ""),
                "ram_mb": round(float(getattr(e, "ram_mb", 0.0)), 1),
                "cpu_pct": round(float(getattr(e, "cpu_pct", 0.0)), 1),
                "handles": int(getattr(e, "handles", 0) or 0),
                "leak_rate_mb_min": round(float(getattr(e, "leak_rate_mb_min", 0.0)), 2),
                "is_leaking": bool(getattr(e, "is_leaking", False)),
                "health": getattr(e, "health", "Normal"),
            }
        )

    actions_list = list(control_actions) if control_actions is not None else list(getattr(getattr(engine, "control_log", None), "entries", [])[:80])
    diag_list = list(process_diagnostics) if process_diagnostics is not None else []

    summary = {
        "generated_at": datetime.datetime.now().isoformat(timespec="seconds"),
        "platform": platform.platform(),
        "cpu_percent": psutil.cpu_percent(interval=None),
        "ram_percent": vm.percent,
        "ram_used_mb": round(vm.used / (1024 * 1024), 1),
        "ram_total_mb": round(vm.total / (1024 * 1024), 1),
        "temperature_c": round(float(temp_c), 1),
        "temperature_source": temp_source,
        "freed_ram_mb": round(float(getattr(engine, "freed_ram_mb", 0.0)), 1),
        "baseline_ts": getattr(engine, "baseline_ts", None),
        "recent_alerts": [
            {
                "ts": getattr(a, "timestamp", ""),
                "pid": getattr(a, "pid", 0),
                "name": getattr(a, "name", ""),
                "category": getattr(a, "category", ""),
                "action": getattr(a, "action", ""),
                "reason": getattr(a, "reason", ""),
            }
            for a in list(getattr(engine, "alerts", []))[-40:]
        ],
        "recent_control_actions": actions_list,
        "process_diagnostics": diag_list,
        "top_processes": top_procs,
    }

    csv_buf = io.StringIO()
    csv_buf.write("pid,name,ram_mb,cpu_pct,handles,leak_rate_mb_min,is_leaking,health\n")
    for p in top_procs:
        csv_buf.write(
            f"{p['pid']},\"{p['name']}\",{p['ram_mb']},{p['cpu_pct']},{p['handles']},{p['leak_rate_mb_min']},{p['is_leaking']},{p['health']}\n"
        )

    try:
        with zipfile.ZipFile(zip_path, "w", compression=zipfile.ZIP_DEFLATED) as zf:
            zf.writestr("summary.json", json.dumps(summary, indent=2))
            zf.writestr("top_processes.csv", csv_buf.getvalue())
            if os.path.exists("watchdog_config.json"):
                zf.write("watchdog_config.json", arcname="watchdog_config.json")
        return True, f"Saved report ZIP: {zip_path}"
    except Exception as exc:
        return False, f"Failed to export report ZIP: {exc}"