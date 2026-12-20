import argparse
from collections import deque
import subprocess
import ctypes
from datetime import datetime
import json
import os
from pathlib import Path
import sys
import threading
import time
import tkinter as tk
from tkinter import ttk, messagebox, filedialog
import traceback
import zipfile
from PIL import ImageTk
import psutil
from PIL import Image, ImageDraw, ImageTk
from tray_popup import show_hide_to_tray_popup
from diagnostics_bundle import export_diagnostic_bundle
from os_control import (
    ControlActionLog,
    check_hung_window,
    collect_process_diagnostics,
    cpu_count_logical,
    get_affinity_cores,
    run_in_background,
    set_core_affinity,
    trim_working_set,
)
from ui_components import (
    THEME, MetricCard, IconCache, AlertNotifier,
    apply_dark_style, apply_dark_titlebar_and_logo, render_watchdog_dog_image,
)
from watchdog_engine import WatchdogEngine, AppRule
from os_analyzers import (
    get_active_connections, get_disk_summary, get_startup_entries,
    remove_startup_entry, open_file_folder,
)

try:
    from tray_menu import WatchdogTrayMenu
except Exception:
    WatchdogTrayMenu = None  # type: ignore[assignment]

REFRESH_MS = 4500
MAX_VISIBLE_ROWS = 28
CONFIG_FILE = "watchdog_config.json"


def _app_base_dir() -> Path:
    if getattr(sys, "frozen", False):
        return Path(sys.executable).resolve().parent
    return Path(__file__).resolve().parent


def _resource_path(filename: str) -> Path:
    base = Path(getattr(sys, "_MEIPASS", Path(__file__).resolve().parent))
    return base / filename


def _append_error_log(filename: str, context: str, exc: BaseException) -> Path:
    log_path = _app_base_dir() / filename
    tb = "".join(traceback.format_exception(type(exc), exc, exc.__traceback__))
    try:
        with log_path.open("a", encoding="utf-8") as fh:
            fh.write(f"\n[{datetime.now().isoformat()}] {context}\n{tb}\n")
    except OSError:
        pass
    return log_path


DEFAULT_PRESETS = {
    "Balanced": (3000.0, 85.0, 85.0, False),
    "Strict Guard": (2000.0, 70.0, 78.0, True),
    "Gaming Mode": (5000.0, 95.0, 90.0, False),
    "Low Overhead": (4000.0, 90.0, 88.0, False),
}


def _preset_dirs() -> list[Path]:
    dirs = [_app_base_dir() / "presets"]
    bundled = _resource_path("presets")
    if bundled not in dirs:
        dirs.append(bundled)
    return [d for d in dirs if d.is_dir()]


def _force_dark_windows_bar(root: tk.Tk):
    if sys.platform != "win32":
        return
    try:
        root.update_idletasks()
        hwnd = ctypes.windll.user32.GetParent(root.winfo_id()) or root.winfo_id()
        dwmapi = ctypes.windll.dwmapi
        for attr in (20, 19):
            val = ctypes.c_int(1)
            dwmapi.DwmSetWindowAttribute(hwnd, attr, ctypes.byref(val), ctypes.sizeof(val))
        caption_color = ctypes.c_uint32(0x001E1611)
        text_color = ctypes.c_uint32(0x00F8FAFC)
        dwmapi.DwmSetWindowAttribute(hwnd, 35, ctypes.byref(caption_color), ctypes.sizeof(caption_color))
        dwmapi.DwmSetWindowAttribute(hwnd, 36, ctypes.byref(text_color), ctypes.sizeof(text_color))
    except Exception:
        pass


class ProcessWatchdogWorkbench:
    PROC_CPU_IS_PER_CORE = False

    def __init__(self, root: tk.Tk):
        self.root = root
        self.root.title("Process Watchdog — System Guard & Utility Suite")
        self.root.geometry("1380x820")
        self.root.minsize(1040, 620)
        apply_dark_style(self.root)
        apply_dark_titlebar_and_logo(self.root)
        self._apply_window_icon()
        _force_dark_windows_bar(self.root)

        self.engine = WatchdogEngine()
        self.icons = IconCache()
        self.control_log = ControlActionLog(max_entries=120)
        self.engine.control_log = self.control_log

        self.paused = False
        self.scanning = False
        self.active_preset = "Custom"
        self.preset_var = tk.StringVar(value=self.active_preset)
        self._banner_mode = "alert"
        self._banner_is_background = False
        self.always_on_top = False
        self._scan_seq = 0
        self._resizing_until = 0.0
        self._scrolling_until = 0.0
        self._switching_page = False
        self._pending_scan_done = None
        self._last_root_size = (0, 0)
        self._chart_resize_job = None
        self._inspector_canvas = None
        self._inspector_right_host = None
        self.ram_unit = "MB"
        self.cpu_unit = "cores"
        self.group_by_app = False
        self.proc_scope = "All"
        self.hidden_to_tray = False
        self._tray_alerts_since_hide = 0
        self._tray_freed_start = 0.0
        self._last_bundle_ts = 0.0
        self._last_chart_sig = None
        self.selected_proc = None
        self.selected_drive = "C:"
        self._drive_cards = {}
        self.procs_by_pid = {}
        self.conn_by_iid = {}
        self.startup_by_iid = {}
        self.leak_by_iid = {}
        self._all_connections = []
        self._all_alerts = []
        self._leak_entries = []
        self.current_page = "Watchdog"
        self._scan_job = None
        self._filter_after_id = None
        self._save_after_id = None
        self._prev_disk_io = psutil.disk_io_counters(perdisk=False)
        self._last_metrics = (0.0, 0.0, 0.0, 0.0, "Sensor")
        self._last_entries = []
        self._cpu_hist = deque(maxlen=3)
        self._total_ram_mb = max(1.0, psutil.virtual_memory().total / (1024 * 1024))
        self._cpu_cores = cpu_count_logical()
        psutil.cpu_percent(interval=None)

        self._build_chrome()
        self.notifier = AlertNotifier(self.root, self.banner, self.banner_text, dismiss_btn=self.dismiss_btn)
        self._build_pages()
        self.load_config_json()
        self.switch_page("Watchdog")

        self.tray_menu = None
        self._start_tray_menu()

        self.root.bind("<Configure>", self._on_root_configure, add="+")
        self.root.bind_all("<MouseWheel>", self._on_global_wheel, add="+")
        self.root.protocol("WM_DELETE_WINDOW", self.hide_to_tray)
        self.root.update_idletasks()
        self.root.after(120, lambda: (self._apply_window_icon(), _force_dark_windows_bar(self.root)))
        self._scan_job = self.root.after(350, self.trigger_scan)

    def _start_tray_menu(self) -> bool:
        if WatchdogTrayMenu is None:
            return False
        if self.tray_menu is not None and getattr(self.tray_menu, "available", False):
            return True
        try:
            menu = WatchdogTrayMenu(
                icon_image=render_watchdog_dog_image(64),
                on_open=lambda: self.root.after(0, self.show_from_tray),
                on_toggle_guard=lambda: self.root.after(0, self.toggle_pause),
                on_apply_preset=lambda p: self.root.after(0, lambda preset=p: self.apply_tray_preset(preset)),
                on_open_tab=lambda k: self.root.after(0, lambda key=k: (self.show_from_tray(), self.switch_page(key))),
                on_boost_ram=lambda: self.root.after(0, self.boost_ram),
                on_toggle_topmost=lambda: self.root.after(0, self.toggle_always_on_top),
                on_save_report=lambda: self.root.after(0, self.export_bundle_now),
                on_exit=lambda: self.root.after(0, self.quit_app),
                is_paused=lambda: self.paused,
                is_topmost=lambda: self.always_on_top,
                get_preset=lambda: self.active_preset,
            )
            menu.start("Process Watchdog")
            self.tray_menu = menu
            return bool(getattr(menu, "available", True))
        except Exception as exc:
            _append_error_log("tray_error.log", "WatchdogTrayMenu.start", exc)
            self.tray_menu = None
            return False

    def _apply_window_icon(self):
        ico = _resource_path("watchdog.ico")
        if ico.exists():
            try:
                self.root.iconbitmap(default=str(ico))
            except Exception:
                pass

    def save_baseline_now(self):
        out_dir = _app_base_dir() / "snapshots"
        try:
            out_dir.mkdir(parents=True, exist_ok=True)
            stamp = datetime.now().strftime("%Y%m%d_%H%M%S")
            out_path = out_dir / f"snapshot_{stamp}.json"
            cpu, ram, disk_mbs, temp, temp_src = self._last_metrics
            payload = {
                "timestamp": datetime.now().isoformat(),
                "paused": bool(self.paused),
                "preset": self.active_preset,
                "cpu_pct": cpu,
                "ram_pct": ram,
                "disk_mbs": disk_mbs,
                "temp_c": temp,
                "temp_source": temp_src,
                "freed_ram_mb": float(getattr(self.engine, "freed_ram_mb", 0.0) or 0.0),
                "process_count": len(self._last_entries),
            }
            out_path.write_text(json.dumps(payload, indent=2), encoding="utf-8")
            self.status_lbl.config(text=f"Snapshot saved: {out_path}")
            messagebox.showinfo("Snapshot Saved", f"Saved snapshot to:\n{out_path}")
        except Exception as exc:
            err_log = _append_error_log("snapshot_error.log", "save_baseline_now", exc)
            messagebox.showerror("Snapshot Failed", f"{exc}\n\nLogged to:\n{err_log}")

    def export_bundle_now(self):
        _cpu, _ram, _disk, temp, temp_src = self._last_metrics
        entries = list(self._last_entries)
        diag_rows = collect_process_diagnostics(entries, limit=25)
        self.status_lbl.config(text="Building report ZIP...")

        def _bg():
            try:
                ok, msg = export_diagnostic_bundle(
                    self.engine, entries, temp, temp_src,
                    control_actions=self.control_log.recent(80), process_diagnostics=diag_rows,
                )
            except Exception as exc:
                err_log = _append_error_log("snapshot_error.log", "export_bundle_now", exc)
                ok, msg = False, f"{exc} (logged to {err_log})"

            def _done():
                self.status_lbl.config(text=msg)
                (messagebox.showinfo if ok else messagebox.showwarning)("Report ZIP", msg)

            self.root.after(0, _done)

        threading.Thread(target=_bg, daemon=True).start()

    def _on_root_configure(self, event):
        if event.widget is not self.root:
            return
        size = (event.width, event.height)
        if size == self._last_root_size:
            return
        self._last_root_size = size
        self._resizing_until = time.monotonic() + 0.16
        if self._chart_resize_job is not None:
            self.root.after_cancel(self._chart_resize_job)
        self._chart_resize_job = self.root.after(140, self._flush_after_resize)

    def _flush_after_resize(self):
        self._chart_resize_job = None
        if self.current_page == "Leaks":
            self._draw_leak_bars(force=True)
        if self._pending_scan_done is not None and time.monotonic() >= self._scrolling_until:
            payload = self._pending_scan_done
            self._pending_scan_done = None
            self._apply_scan_done(*payload)

    def _on_global_wheel(self, event):
        self._scrolling_until = time.monotonic() + 0.25
        canvas = self._inspector_canvas
        host = self._inspector_right_host
        if not canvas or not host or self.current_page != "Watchdog":
            return
        try:
            x0, y0 = host.winfo_rootx(), host.winfo_rooty()
            x1, y1 = x0 + host.winfo_width(), y0 + host.winfo_height()
            if x0 <= event.x_root <= x1 and y0 <= event.y_root <= y1:
                delta = int(-1 * (event.delta / 120)) if event.delta else 0
                if delta:
                    canvas.yview_scroll(delta, "units")
                    return "break"
        except Exception:
            pass

    def _build_chrome(self):
        self.body = tk.Frame(self.root, bg=THEME["bg"])
        self.body.pack(fill="both", expand=True)

        sidebar = tk.Frame(self.body, bg=THEME["sidebar"], width=230)
        sidebar.pack(side="left", fill="y")
        sidebar.pack_propagate(False)

        brand = tk.Frame(sidebar, bg=THEME["sidebar"], padx=18, pady=20)
        brand.pack(fill="x")
        brand_row = tk.Frame(brand, bg=THEME["sidebar"])
        brand_row.pack(anchor="w")
        self._dog_logo_img = ImageTk.PhotoImage(render_watchdog_dog_image(36))
        tk.Label(brand_row, image=self._dog_logo_img, bg=THEME["sidebar"]).pack(side="left", padx=(0, 10))
        brand_text = tk.Frame(brand_row, bg=THEME["sidebar"])
        brand_text.pack(side="left")
        tk.Label(brand_text, text="WATCHDOG", font=("Segoe UI", 13, "bold"), fg=THEME["text"], bg=THEME["sidebar"]).pack(anchor="w")
        tk.Label(brand_text, text="created by Ahnaf Muhim", font=("Segoe UI", 7), fg=THEME["muted"], bg=THEME["sidebar"]).pack(anchor="w")

        live_pill = tk.Frame(brand, bg=THEME["sidebar"])
        live_pill.pack(anchor="w", pady=(8, 0))
        self.live_dot = tk.Label(live_pill, text="●", font=("Segoe UI", 9, "bold"), fg=THEME["green"], bg=THEME["sidebar"])
        self.live_dot.pack(side="left", padx=(0, 5))
        self.live_txt = tk.Label(live_pill, text="GUARD ACTIVE", font=("Segoe UI", 8, "bold"), fg=THEME["muted"], bg=THEME["sidebar"])
        self.live_txt.pack(side="left")
        tk.Frame(sidebar, bg=THEME["border"], height=1).pack(fill="x", padx=16, pady=(0, 12))

        self.nav_buttons = {}
        for key, label in [
            ("Watchdog", "Processes & Guard"),
            ("Control", "Process Control"),
            ("Leaks", "Memory Growth"),
            ("Network", "Network & Ports"),
            ("Storage", "Disk & Startup"),
            ("History", "Alert Log & Export"),
        ]:
            btn = tk.Button(
                sidebar, text=f"  {label}", font=("Segoe UI", 10, "bold"), fg=THEME["muted"], bg=THEME["sidebar"],
                activebackground=THEME["card"], activeforeground=THEME["text"], relief="flat", anchor="w",
                padx=14, pady=12, cursor="hand2", command=lambda k=key: self.switch_page(k),
            )
            btn.pack(fill="x", padx=12, pady=4)
            self.nav_buttons[key] = btn

        right_col = tk.Frame(self.body, bg=THEME["bg"])
        right_col.pack(side="left", fill="both", expand=True)

        self.banner = tk.Frame(
            right_col,
            bg=THEME["banner_bg"],
            highlightbackground=THEME["red"],
            highlightthickness=1,
            width=600,
            height=38,
        )
        self.banner.pack_propagate(False)
        self.banner_text = tk.Label(
            self.banner,
            text="",
            font=("Segoe UI", 9, "bold"),
            fg=THEME["banner_fg"],
            bg=THEME["banner_bg"],
            anchor="w",
        )
        self.banner_text.place(x=12, rely=0.5, relwidth=0.85, anchor="w")
        self.dismiss_btn = tk.Button(
            self.banner, text="Dismiss", font=("Segoe UI", 8, "bold"), fg="#FFFFFF", bg="#991B1B",
            relief="flat", padx=12, pady=3, cursor="hand2", command=self._dismiss_banner,
        )

        top_bar = tk.Frame(right_col, bg=THEME["bg"], padx=24, pady=14, height=64)
        top_bar.pack(fill="x")
        top_bar.pack_propagate(False)
        self.page_title = tk.Label(top_bar, text="Processes & Guard", font=("Segoe UI", 19, "bold"), fg=THEME["text"], bg=THEME["bg"], width=22, anchor="w")
        self.page_title.pack(side="left")

        action_box = tk.Frame(top_bar, bg=THEME["bg"])
        action_box.pack(side="right")
        tk.Button(action_box, text="Save Snapshot", font=("Segoe UI", 9, "bold"), fg=THEME["text"], bg=THEME["panel"], relief="flat", padx=12, pady=7, cursor="hand2", command=self.save_baseline_now).pack(side="left", padx=(0, 8))
        tk.Button(action_box, text="Save Report ZIP", font=("Segoe UI", 9, "bold"), fg="#061423", bg=THEME["accent"], relief="flat", padx=12, pady=7, cursor="hand2", command=self.export_bundle_now).pack(side="left", padx=(0, 8))
        tk.Button(action_box, text="Free RAM Now", font=("Segoe UI", 9, "bold"), fg="#052E16", bg=THEME["green"], relief="flat", padx=14, pady=7, cursor="hand2", command=self.boost_ram).pack(side="left", padx=(0, 8))
        self.pause_btn = tk.Button(action_box, text="Pause", font=("Segoe UI", 9, "bold"), fg=THEME["text"], bg=THEME["card"], relief="flat", padx=14, pady=7, cursor="hand2", command=self.toggle_pause)
        self.pause_btn.pack(side="left")

        def _render_exit_icon(size: int = 18, color: str = "#FFFFFF") -> ImageTk.PhotoImage:
            scale = 4
            s = size * scale
            img = Image.new("RGBA", (s, s), (0, 0, 0, 0))
            draw = ImageDraw.Draw(img)

            stroke = max(2, int(s * 0.11))
            pad = int(s * 0.14)
            draw.arc(
                [pad, pad, s - pad, s - pad],
                start=-135,
                end=135,
                fill=color,
                width=stroke,
            )
            mid_y = s * 0.5
            shaft_start_x = s * 0.10
            shaft_end_x = s * 0.72
            draw.line(
                [(shaft_start_x, mid_y), (shaft_end_x, mid_y)],
                fill=color,
                width=stroke,
            )
            head_len = s * 0.24
            draw.line(
                [(shaft_end_x - head_len, mid_y - head_len), (shaft_end_x, mid_y)],
                fill=color,
                width=stroke,
            )
            draw.line(
                [(shaft_end_x - head_len, mid_y + head_len), (shaft_end_x, mid_y)],
                fill=color,
                width=stroke,
            )

            return ImageTk.PhotoImage(img.resize((size, size), Image.Resampling.LANCZOS))

        self._exit_btn_logo_img = _render_exit_icon(18, color="#FFFFFF")
        tk.Button(
            action_box,
            text=" Exit",
            image=self._exit_btn_logo_img,
            compound="left",
            font=("Segoe UI", 9, "bold"),
            fg="#FFFFFF",
            bg=THEME["red"],
            relief="flat",
            padx=10,
            pady=7,
            cursor="hand2",
            command=self.quit_app,
        ).pack(side="left", padx=(8, 0))

        metrics_row = tk.Frame(right_col, bg=THEME["bg"], padx=24)
        metrics_row.pack(fill="x", pady=(0, 12))
        self.m_cpu = MetricCard(metrics_row, "CPU Load", "0%", "Processor use", THEME["accent"], spark_max=100.0)
        self.m_ram = MetricCard(metrics_row, "RAM Usage", "0%", "Memory in use", THEME["yellow"], spark_max=100.0)
        self.m_disk = MetricCard(metrics_row, "Disk Speed", "0.0 MB/s", "Read + write", THEME["accent"], spark_max=50.0)
        self.m_temp = MetricCard(metrics_row, "Temperature", "0.0°C", "Sensor / estimate", THEME["green"], spark_max=100.0)
        self.m_freed = MetricCard(metrics_row, "RAM Freed", "0 MB", "This session", THEME["green"], spark_max=1000.0)
        for idx, card in enumerate((self.m_cpu, self.m_ram, self.m_disk, self.m_temp, self.m_freed)):
            metrics_row.columnconfigure(idx, weight=1, uniform="metrics")
            card.grid(row=0, column=idx, sticky="nsew", padx=(0, 10 if idx < 4 else 0))

        self.page_host = tk.Frame(right_col, bg=THEME["bg"], padx=24)
        self.page_host.pack(fill="both", expand=True, pady=(0, 8))
        self.status_lbl = tk.Label(self.root, text="Ready — starting first scan.", font=("Segoe UI", 9), fg=THEME["muted"], bg=THEME["sidebar"], anchor="w", padx=18, pady=7)
        self.status_lbl.pack(fill="x", side="bottom")

    def toggle_always_on_top(self):
        self.always_on_top = not self.always_on_top
        self.root.attributes("-topmost", self.always_on_top)
        if self.tray_menu is not None:
            self.tray_menu.refresh_menu()
        self.status_lbl.config(text=f"Always On Top: {'ON' if self.always_on_top else 'OFF'}.")

    def load_presets_from_folder(self) -> dict[str, tuple[float, float, float, bool]]:
        loaded = dict(DEFAULT_PRESETS)
        for pdir in reversed(_preset_dirs()):
            for fp in sorted(pdir.glob("*.json")):
                try:
                    data = json.loads(fp.read_text(encoding="utf-8"))
                except Exception:
                    continue
                name = str(data.get("name") or fp.stem.replace("_", " ").title()).strip()
                if not name:
                    continue
                fallback = loaded.get(name, DEFAULT_PRESETS.get("Balanced", (3000.0, 85.0, 85.0, False)))
                try:
                    loaded[name] = (
                        float(data.get("max_ram_mb", fallback[0])),
                        float(data.get("max_cpu_pct", fallback[1])),
                        float(data.get("max_temp_c", fallback[2])),
                        bool(data.get("auto_kill", fallback[3])),
                    )
                except (TypeError, ValueError):
                    continue
        return loaded

    def list_preset_names(self) -> list[str]:
        return list(self.load_presets_from_folder().keys())

    def apply_tray_preset(self, preset: str):
        presets = self.load_presets_from_folder()
        ram_lim, cpu_lim, temp_lim, auto_kill = presets.get(preset, presets["Balanced"])
        self.active_preset = preset
        if hasattr(self, "preset_var"):
            self.preset_var.set(preset)
        self.engine.max_ram_mb = ram_lim
        self.engine.max_cpu_pct = cpu_lim
        self.engine.max_temp_c = temp_lim
        self.engine.auto_kill = auto_kill
        self.ram_entry_var.set(str(int(ram_lim)) if ram_lim.is_integer() else str(ram_lim))
        self.cpu_entry_var.set(str(int(cpu_lim)) if cpu_lim.is_integer() else str(cpu_lim))
        self.temp_entry_var.set(str(int(temp_lim)) if temp_lim.is_integer() else str(temp_lim))
        self.autokill_chk.set(auto_kill)
        self.sync_preset_dropdown()
        self.save_config_json()
        if self.tray_menu is not None:
            self.tray_menu.refresh_menu()
        self.status_lbl.config(text=f"Applied tray preset: {preset}.")

    def sync_preset_dropdown(self):
        names = ["Custom"] + self.list_preset_names()
        combo = getattr(self, "preset_combo", None)
        if combo is not None and combo.winfo_exists():
            combo["values"] = names
        current = getattr(self, "active_preset", "Custom")
        if hasattr(self, "preset_var"):
            self.preset_var.set(current if current in names else "Custom")

    def _on_preset_dropdown_selected(self, _event=None):
        chosen = self.preset_var.get().strip() if hasattr(self, "preset_var") else ""
        if not chosen:
            return
        if chosen == "Custom":
            self.active_preset = "Custom"
            self.save_config_json()
            if self.tray_menu is not None:
                self.tray_menu.refresh_menu()
            self.status_lbl.config(text="Preset set to Custom.")
            return
        self.apply_tray_preset(chosen)

    def _is_tray_banner_text(self) -> bool:
        try:
            txt = str(self.banner_text.cget("text") or "").upper()
            return "[TRAY]" in txt or "RUNNING IN THE BACKGROUND" in txt
        except Exception:
            return False

    def _apply_banner_palette(self):
        is_bg = (getattr(self, "_banner_mode", "alert") == "background") or self._is_tray_banner_text()
        if is_bg:
            bg, border, fg, btn_bg, btn_fg = "#14532D", THEME["green"], "#DCFCE7", "#166534", "#FFFFFF"
        else:
            bg, border, fg, btn_bg, btn_fg = THEME["banner_bg"], THEME["red"], THEME["banner_fg"], "#991B1B", "#FFFFFF"
        try:
            self.banner.configure(bg=bg, highlightbackground=border)
            self.banner_text.configure(bg=bg, fg=fg)
            self.dismiss_btn.configure(bg=btn_bg, fg=btn_fg)
        except Exception:
            pass

    def _dismiss_banner(self):
        self._banner_mode = "alert"
        self.notifier.hide()
        self._apply_banner_palette()

    def hide_to_tray(self):
        if getattr(self, "_tray_popup_win", None) is not None and self._tray_popup_win.winfo_exists():
            self._tray_popup_win.lift()
            self._tray_popup_win.focus_force()
            return

        def _finish_hide():
            self.hidden_to_tray = True
            self._tray_alerts_since_hide = 0
            self._tray_freed_start = float(getattr(self.engine, "freed_ram_mb", 0.0) or 0.0)

            tray = getattr(self, "tray_menu", None)
            if tray is None or not getattr(tray, "available", True):
                if not self._start_tray_menu():
                    self.hidden_to_tray = False
                    self.root.iconify()
                    self.status_lbl.config(text="Tray unavailable — minimized window instead (check tray_error.log).")
                    return

            self.root.withdraw()

            bg_msg = "Process Watchdog is still running in the background (system tray)."
            self._banner_mode = "background"
            if self.notifier is not None:
                try:
                    self.notifier.trigger("TRAY", bg_msg, urgent=False, show_dialog=False)
                except Exception:
                    pass
            if not self.banner.winfo_manager():
                self.banner.pack(fill="x", padx=24, pady=(8, 0))
            self._apply_banner_palette()
            self.root.after_idle(self._apply_banner_palette)
            if self.tray_menu is not None and hasattr(self.tray_menu, "notify"):
                try:
                    self.tray_menu.notify("Process Watchdog is still running in the background.", "Process Watchdog")
                except Exception:
                    pass
            self.status_lbl.config(text="Closed to tray — Process Watchdog is still running in the background.")

            def _verify_tray_alive():
                cur = getattr(self, "tray_menu", None)
                if cur is None or not getattr(cur, "available", True):
                    self.hidden_to_tray = False
                    self.root.deiconify()
                    self.root.lift()
                    self.status_lbl.config(text="Tray icon failed to stay open — check tray_error.log.")

            self.root.after(400, _verify_tray_alive)

        popup_icon = getattr(self, "_exit_btn_logo_img", None) or getattr(self, "_dog_logo_img", None)
        show_hide_to_tray_popup(
            parent=self.root,
            theme=THEME,
            on_okay=_finish_hide,
            on_exit=self.quit_app,
            icon_image=popup_icon,
        )

    def show_from_tray(self):
        self.root.deiconify()
        self.root.lift()
        self.root.focus_force()
        self._apply_window_icon()
        _force_dark_windows_bar(self.root)
        if self.hidden_to_tray:
            freed_delta = max(0.0, self.engine.freed_ram_mb - self._tray_freed_start)
            self.status_lbl.config(text=f"While hidden: {self._tray_alerts_since_hide} alert(s), {freed_delta:.0f} MB freed.")
            self.hidden_to_tray = False
            if not self._is_tray_banner_text():
                self._banner_mode = "alert"
                self._apply_banner_palette()
            if self.current_page == "History":
                self.refresh_history_table()

    def quit_app(self):
        for job in (self._scan_job, self._filter_after_id, self._save_after_id, self._chart_resize_job):
            if job is not None:
                try:
                    self.root.after_cancel(job)
                except Exception:
                    pass
        if self.tray_menu is not None:
            try:
                self.tray_menu.stop()
            except Exception:
                pass
        self.root.destroy()

    def _build_pages(self):
        self.pages = {k: tk.Frame(self.page_host, bg=THEME["bg"]) for k in ("Watchdog", "Control", "Leaks", "Network", "Storage", "History")}
        self._build_watchdog_page(self.pages["Watchdog"])
        self._build_control_page(self.pages["Control"])
        self._build_leaks_page(self.pages["Leaks"])
        self._build_network_page(self.pages["Network"])
        self._build_storage_page(self.pages["Storage"])
        self._build_history_page(self.pages["History"])

    def switch_page(self, key: str):
        if self._switching_page or (key == self.current_page and self.pages[key].winfo_manager()):
            return
        self._switching_page = True
        try:
            self.current_page = key
            titles = {
                "Watchdog": "Processes & Guard", "Control": "Process Control", "Leaks": "Memory Growth",
                "Network": "Network & Ports", "Storage": "Disk & Startup", "History": "Alert Log & Export",
            }
            self.page_title.config(text=titles.get(key, key))
            for k, btn in self.nav_buttons.items():
                active = k == key
                btn.config(bg=THEME["card"] if active else THEME["sidebar"], fg=THEME["text"] if active else THEME["muted"])
            for k, p in self.pages.items():
                if k != key:
                    p.pack_forget()
            self.pages[key].pack(fill="both", expand=True)
            if key == "Control":
                self.refresh_control_page()
            elif key == "Leaks":
                self.refresh_leaks_page()
            elif key == "Network":
                self.refresh_network_table()
            elif key == "Storage":
                self.refresh_storage_page()
            elif key == "History":
                self.refresh_history_table()
        finally:
            self.root.after_idle(lambda: setattr(self, "_switching_page", False))

    def _build_control_page(self, parent):
        parent.columnconfigure(0, weight=2, minsize=360)
        parent.columnconfigure(1, weight=3)
        parent.rowconfigure(0, weight=1)

        left = tk.Frame(parent, bg=THEME["panel"], highlightbackground=THEME["border"], highlightthickness=1, padx=16, pady=16)
        left.grid(row=0, column=0, sticky="nsew", padx=(0, 12))

        tk.Label(left, text="App", font=("Segoe UI", 10, "bold"), fg=THEME["text"], bg=THEME["panel"]).pack(anchor="w")
        pick_row = tk.Frame(left, bg=THEME["panel"])
        pick_row.pack(fill="x", pady=(6, 10))
        self.ctrl_proc_var = tk.StringVar()
        self.ctrl_proc_combo = ttk.Combobox(pick_row, textvariable=self.ctrl_proc_var, state="readonly")
        self.ctrl_proc_combo.pack(side="left", fill="x", expand=True, padx=(0, 8))
        self.ctrl_proc_combo.bind("<<ComboboxSelected>>", self._on_control_proc_picked)
        tk.Button(pick_row, text="Refresh", font=("Segoe UI", 9, "bold"), fg=THEME["text"], bg=THEME["card"], relief="flat", padx=10, pady=4, cursor="hand2", command=self._reload_control_proc_list).pack(side="left")

        info_box = tk.Frame(left, bg=THEME["card"], highlightbackground=THEME["border"], highlightthickness=1, padx=12, pady=10)
        info_box.pack(fill="x", pady=(0, 16))
        self.ctrl_target_lbl = tk.Label(info_box, text="No app selected", font=("Segoe UI", 10, "bold"), fg=THEME["text"], bg=THEME["card"], anchor="w")
        self.ctrl_target_lbl.pack(fill="x")
        self.ctrl_stats_lbl = tk.Label(info_box, text="RAM: —  •  CPU: —  •  Cores: —", font=("Segoe UI", 9), fg=THEME["muted"], bg=THEME["card"], anchor="w", justify="left")
        self.ctrl_stats_lbl.pack(fill="x", pady=(4, 0))

        tk.Label(left, text="Actions", font=("Segoe UI", 10, "bold"), fg=THEME["text"], bg=THEME["panel"]).pack(anchor="w", pady=(0, 6))
        btn_row = tk.Frame(left, bg=THEME["panel"])
        btn_row.pack(fill="x", pady=(0, 6))
        tk.Button(btn_row, text="Trim RAM", font=("Segoe UI", 9, "bold"), fg="#052E16", bg=THEME["green"], relief="flat", padx=12, pady=8, cursor="hand2", command=self._run_trim_ram).pack(side="left", padx=(0, 8))
        tk.Button(btn_row, text="Hung Check", font=("Segoe UI", 9, "bold"), fg="#061423", bg=THEME["accent"], relief="flat", padx=12, pady=8, cursor="hand2", command=self._run_hung_check).pack(side="left", padx=(0, 8))
        tk.Button(btn_row, text="Open Folder", font=("Segoe UI", 9, "bold"), fg=THEME["text"], bg=THEME["card"], relief="flat", padx=12, pady=8, cursor="hand2", command=self.open_selected_folder).pack(side="left")

        tk.Label(left, text="CPU Limit", font=("Segoe UI", 10, "bold"), fg=THEME["text"], bg=THEME["panel"]).pack(anchor="w", pady=(12, 6))
        core_row = tk.Frame(left, bg=THEME["panel"])
        core_row.pack(fill="x")
        tk.Button(core_row, text="All Cores", font=("Segoe UI", 9, "bold"), fg="#061423", bg=THEME["accent"], relief="flat", padx=12, pady=7, cursor="hand2", command=self._apply_all_cores).pack(side="left", padx=(0, 8))
        tk.Button(core_row, text="Half Cores", font=("Segoe UI", 9, "bold"), fg=THEME["text"], bg=THEME["card"], relief="flat", padx=12, pady=7, cursor="hand2", command=self._apply_half_cores).pack(side="left")

        right = tk.Frame(parent, bg=THEME["panel"], highlightbackground=THEME["border"], highlightthickness=1, padx=16, pady=16)
        right.grid(row=0, column=1, sticky="nsew")
        head = tk.Frame(right, bg=THEME["panel"])
        head.pack(fill="x", pady=(0, 10))
        tk.Label(head, text="Recent Actions", font=("Segoe UI", 10, "bold"), fg=THEME["text"], bg=THEME["panel"]).pack(side="left")
        tk.Button(head, text="Clear", font=("Segoe UI", 8, "bold"), fg=THEME["muted"], bg=THEME["card"], relief="flat", padx=10, pady=4, cursor="hand2", command=self._clear_control_log).pack(side="right")

        wrap = tk.Frame(right, bg=THEME["panel"])
        wrap.pack(fill="both", expand=True)
        self.ctrl_tree = ttk.Treeview(wrap, columns=("ts", "action", "app", "detail"), show="headings", style="Watchdog.Treeview")
        for col, title, w in [("ts", "Time", 80), ("action", "Action", 110), ("app", "App", 170), ("detail", "Result", 360)]:
            self.ctrl_tree.heading(col, text=title)
            self.ctrl_tree.column(col, width=w, anchor="w")
        self.ctrl_tree.tag_configure("ok", foreground=THEME["green"])
        self.ctrl_tree.tag_configure("fail", foreground=THEME["red"])
        sb = ttk.Scrollbar(wrap, orient="vertical", command=self.ctrl_tree.yview)
        self.ctrl_tree.configure(yscrollcommand=sb.set)
        self.ctrl_tree.pack(side="left", fill="both", expand=True)
        sb.pack(side="right", fill="y")

    def _clear_control_log(self):
        self.control_log._entries.clear()
        self.refresh_control_page()

    def _reload_control_proc_list(self):
        pool = [e for e in self._last_entries if not e.is_system] or list(self._last_entries[:60])
        items = [f"{e.name} ({e.pid}) — {e.ram_mb:.0f} MB" for e in pool[:60]]
        self.ctrl_proc_combo["values"] = items
        if self.selected_proc:
            suffix = f"({self.selected_proc.pid})"
            match = next((it for it in items if suffix in it), None)
            if match:
                self.ctrl_proc_var.set(match)
        elif items and not self.ctrl_proc_var.get():
            self.ctrl_proc_var.set(items[0])
            self._on_control_proc_picked()

    def _on_control_proc_picked(self, _event=None):
        raw = self.ctrl_proc_var.get()
        if "(" not in raw or ")" not in raw:
            return
        try:
            pid = int(raw.split("(", 1)[1].split(")", 1)[0].strip())
        except ValueError:
            return
        entry = self.procs_by_pid.get(pid)
        if entry:
            self.selected_proc = entry
            self.refresh_control_page()

    def _require_control_target(self):
        if self.selected_proc is None:
            self._reload_control_proc_list()
            self._on_control_proc_picked()
        if self.selected_proc is None:
            self.ctrl_stats_lbl.config(text="Select an app first.")
            return None
        return self.selected_proc

    def _run_trim_ram(self):
        target = self._require_control_target()
        if not target:
            return
        run_in_background(
            self.root,
            lambda: trim_working_set(target.pid, self.control_log),
            lambda _ok, msg: (self.status_lbl.config(text=msg), self.refresh_control_page()),
        )

    def _run_hung_check(self):
        target = self._require_control_target()
        if not target:
            return
        run_in_background(
            self.root,
            lambda: check_hung_window(target.pid, self.control_log),
            lambda _ok, msg: (self.status_lbl.config(text=msg), self.refresh_control_page()),
        )

    def _apply_all_cores(self):
        target = self._require_control_target()
        if not target:
            return
        cores = list(range(self._cpu_cores))
        run_in_background(
            self.root,
            lambda: set_core_affinity(target.pid, cores, self.control_log),
            lambda _ok, msg: (self.status_lbl.config(text=msg), self.refresh_control_page()),
        )

    def _apply_half_cores(self):
        target = self._require_control_target()
        if not target:
            return
        half = max(1, self._cpu_cores // 2)
        cores = list(range(half))
        run_in_background(
            self.root,
            lambda: set_core_affinity(target.pid, cores, self.control_log),
            lambda _ok, msg: (self.status_lbl.config(text=msg), self.refresh_control_page()),
        )

    def refresh_control_page(self):
        self._reload_control_proc_list()
        if self.selected_proc:
            e = self.selected_proc
            ok, cores, _info = get_affinity_cores(e.pid)
            core_txt = f"{len(cores)}/{self._cpu_cores} cores" if ok else "default"
            self.ctrl_target_lbl.config(text=f"{e.name}  (PID {e.pid})")
            self.ctrl_stats_lbl.config(text=f"RAM: {e.ram_mb:.0f} MB  •  CPU: {e.cpu_pct:.1f}%  •  {core_txt}")
        else:
            self.ctrl_target_lbl.config(text="No app selected")
            self.ctrl_stats_lbl.config(text="RAM: —  •  CPU: —  •  Cores: —")

        self.ctrl_tree.delete(*self.ctrl_tree.get_children())
        for i, item in enumerate(self.control_log.recent(50)):
            ok = bool(item["ok"])
            self.ctrl_tree.insert(
                "", "end", iid=str(i),
                values=(item["ts"], item["action"], item["name"], item["detail"]),
                tags=("ok" if ok else "fail",),
            )

    def _read_process_priority_label(self, pid: int) -> str:
        try:
            nice_val = psutil.Process(pid).nice()
        except Exception:
            return "Normal"
        if isinstance(nice_val, int):
            if nice_val <= psutil.HIGH_PRIORITY_CLASS - 1:
                return "High"
            if nice_val >= psutil.IDLE_PRIORITY_CLASS + 1:
                return "Low"
            if nice_val >= psutil.BELOW_NORMAL_PRIORITY_CLASS:
                return "Below Normal"
        return "Normal"

    def _sync_speed_menus(self):
        if not self.selected_proc:
            return
        cur = self._read_process_priority_label(self.selected_proc.pid)
        self._app_speed_var.set(cur)
        self._group_speed_var.set(cur)

    def _apply_speed_change(self, level: str, include_children: bool):
        if not self.selected_proc:
            return
        if include_children:
            ok, msg = self.engine.set_tree_priority(self.selected_proc.pid, level)
        else:
            ok, msg = self.engine.set_priority(self.selected_proc.pid, level)
        self.status_lbl.config(text=msg)
        self._sync_speed_menus()
        if not ok:
            messagebox.showwarning("Process Watchdog", msg)

    def _schedule_filter_scan(self, _event=None):
        if self._filter_after_id is not None:
            self.root.after_cancel(self._filter_after_id)
        self._filter_after_id = self.root.after(180, lambda: self.trigger_scan(schedule=False))

    def _build_watchdog_page(self, parent):
        parent.columnconfigure(0, weight=3)
        parent.columnconfigure(1, weight=0, minsize=350)
        parent.rowconfigure(0, weight=1)

        left = tk.Frame(parent, bg=THEME["bg"])
        left.grid(row=0, column=0, sticky="nsew", padx=(0, 14))

        bar = tk.Frame(left, bg=THEME["panel"], highlightbackground=THEME["border"], highlightthickness=1, padx=14, pady=10)
        bar.pack(fill="x", pady=(0, 6))
        tk.Label(bar, text="Search:", font=("Segoe UI", 9, "bold"), fg=THEME["muted"], bg=THEME["panel"]).pack(side="left")
        self.search_var = tk.StringVar()
        ent = tk.Entry(bar, textvariable=self.search_var, bg=THEME["card"], fg=THEME["text"], insertbackground=THEME["text"], relief="flat", width=16, font=("Segoe UI", 9))
        ent.pack(side="left", padx=(8, 8), ipady=4)
        ent.bind("<KeyRelease>", self._schedule_filter_scan)

        tk.Label(bar, text="Sort:", font=("Segoe UI", 9, "bold"), fg=THEME["muted"], bg=THEME["panel"]).pack(side="left")
        self.sort_var = tk.StringVar(value="ram")
        cmb = ttk.Combobox(bar, textvariable=self.sort_var, values=["ram", "cpu", "pid", "name"], state="readonly", width=7)
        cmb.pack(side="left", padx=(4, 8))
        cmb.bind("<<ComboboxSelected>>", self._on_sort_change)

        tk.Label(bar, text="RAM:", font=("Segoe UI", 9, "bold"), fg=THEME["muted"], bg=THEME["panel"]).pack(side="left")
        self.ram_unit_var = tk.StringVar(value="MB")
        ram_cmb = ttk.Combobox(bar, textvariable=self.ram_unit_var, values=["MB", "GB", "%"], state="readonly", width=6)
        ram_cmb.pack(side="left", padx=(4, 8))
        ram_cmb.bind("<<ComboboxSelected>>", lambda _e: self._on_column_unit_change())

        tk.Label(bar, text="CPU:", font=("Segoe UI", 9, "bold"), fg=THEME["muted"], bg=THEME["panel"]).pack(side="left")
        self.cpu_unit_var = tk.StringVar(value="cores")
        cpu_cmb = ttk.Combobox(bar, textvariable=self.cpu_unit_var, values=["cores", "%"], state="readonly", width=6)
        cpu_cmb.pack(side="left", padx=(4, 8))
        cpu_cmb.bind("<<ComboboxSelected>>", lambda _e: self._on_column_unit_change())

        self.group_chk = tk.BooleanVar(value=False)
        tk.Checkbutton(bar, text="Group by App", variable=self.group_chk, font=("Segoe UI", 8, "bold"), fg=THEME["text"], bg=THEME["panel"], selectcolor=THEME["card"], activebackground=THEME["panel"], activeforeground=THEME["text"], command=self._on_group_toggle).pack(side="left")

        scope_bar = tk.Frame(left, bg=THEME["bg"])
        scope_bar.pack(fill="x", pady=(0, 8))
        self.scope_btns = {}
        for mode in ("All", "Apps Only", "System Only"):
            btn = tk.Button(scope_bar, text=mode, font=("Segoe UI", 8, "bold"), fg=THEME["muted"], bg=THEME["panel"], relief="flat", padx=10, pady=4, cursor="hand2", command=lambda m=mode: self._set_proc_scope(m))
            btn.pack(side="left", padx=(0, 6))
            self.scope_btns[mode] = btn

        self.hide_sys_chk = tk.BooleanVar(value=False)
        tk.Checkbutton(scope_bar, text="Hide System Apps", variable=self.hide_sys_chk, font=("Segoe UI", 8, "bold"), fg=THEME["text"], bg=THEME["bg"], selectcolor=THEME["card"], activebackground=THEME["bg"], activeforeground=THEME["text"], command=self._on_system_policy_change).pack(side="left", padx=(12, 8))
        self.stop_sys_chk = tk.BooleanVar(value=False)
        tk.Checkbutton(scope_bar, text="Ignore System Apps", variable=self.stop_sys_chk, font=("Segoe UI", 8, "bold"), fg=THEME["yellow"], bg=THEME["bg"], selectcolor=THEME["card"], activebackground=THEME["bg"], activeforeground=THEME["yellow"], command=self._on_system_policy_change).pack(side="left")
        self._sync_scope_buttons()

        tbl_frame = tk.Frame(left, bg=THEME["panel"], highlightbackground=THEME["border"], highlightthickness=1)
        tbl_frame.pack(fill="both", expand=True)
        cols = ("kind", "pid", "ram", "cpu", "status")
        self.proc_tree = ttk.Treeview(tbl_frame, columns=cols, show="tree headings", style="Watchdog.Treeview", selectmode="browse")
        for col, title, w, anc in [("#0", "Process", 250, "w"), ("kind", "Type", 80, "center"), ("pid", "PID", 80, "e"), ("ram", "RAM (MB)", 110, "e"), ("cpu", "CPU (cores)", 100, "e"), ("status", "State", 105, "center")]:
            self.proc_tree.heading(col, text=title)
            self.proc_tree.column(col, width=w, anchor=anc)
        self.proc_tree.tag_configure("Critical", foreground=THEME["red"])
        self.proc_tree.tag_configure("Heavy", foreground=THEME["yellow"])
        self.proc_tree.tag_configure("Normal", foreground=THEME["green"])
        sb = ttk.Scrollbar(tbl_frame, orient="vertical", command=self.proc_tree.yview)
        self.proc_tree.configure(yscrollcommand=sb.set)
        self.proc_tree.pack(side="left", fill="both", expand=True)
        sb.pack(side="right", fill="y")
        self.proc_tree.bind("<<TreeviewSelect>>", self.on_proc_select)

        ctx = tk.Menu(self.proc_tree, tearoff=0, bg=THEME["card"], fg=THEME["text"], activebackground=THEME["accent_soft"], activeforeground="#FFFFFF")
        ctx.add_command(label="Pause / Resume App", command=self.toggle_suspend_selected)
        ctx.add_command(label="Pause / Resume Group", command=self.toggle_suspend_tree_selected)
        ctx.add_command(label="Open Control Tab", command=lambda: self.switch_page("Control"))
        ctx.add_command(label="Open App Folder", command=self.open_selected_folder)
        ctx.add_command(label="Always Trust App", command=self.whitelist_selected)
        ctx.add_command(label="Custom App Limit...", command=self.open_rule_dialog)
        ctx.add_separator()

        levels = ("Low", "Below Normal", "Normal", "High")
        self._app_speed_var = tk.StringVar(value="Normal")
        self._group_speed_var = tk.StringVar(value="Normal")

        pri_menu = tk.Menu(ctx, tearoff=0, bg=THEME["card"], fg=THEME["text"], selectcolor=THEME["accent"])
        for lvl in levels:
            pri_menu.add_radiobutton(
                label=lvl, variable=self._app_speed_var, value=lvl,
                command=lambda l=lvl: self._apply_speed_change(l, include_children=False),
            )
        ctx.add_cascade(label="App Speed", menu=pri_menu)

        tpri_menu = tk.Menu(ctx, tearoff=0, bg=THEME["card"], fg=THEME["text"], selectcolor=THEME["accent"])
        for lvl in levels:
            tpri_menu.add_radiobutton(
                label=lvl, variable=self._group_speed_var, value=lvl,
                command=lambda l=lvl: self._apply_speed_change(l, include_children=True),
            )
        ctx.add_cascade(label="Group Speed", menu=tpri_menu)

        ctx.add_separator()
        ctx.add_command(label="Force Close App", command=lambda: self.stop_selected(False))
        ctx.add_command(label="Force Close Group", command=lambda: self.stop_selected(True))

        def _popup_ctx(ev):
            row = self.proc_tree.identify_row(ev.y)
            if not row:
                return
            self.proc_tree.selection_set(row)
            self.on_proc_select()
            self._sync_speed_menus()
            ctx.tk_popup(ev.x_root, ev.y_root)

        self.proc_tree.bind("<Button-3>", _popup_ctx)

        right_host = tk.Frame(parent, bg=THEME["bg"], width=350)
        right_host.grid(row=0, column=1, sticky="nsew")
        right_host.pack_propagate(False)
        self._inspector_right_host = right_host

        canvas = tk.Canvas(right_host, bg=THEME["bg"], highlightthickness=0, bd=0)
        self._inspector_canvas = canvas
        vscroll = ttk.Scrollbar(right_host, orient="vertical", command=canvas.yview)
        inner = tk.Frame(canvas, bg=THEME["bg"])
        inner.bind("<Configure>", lambda _e: canvas.configure(scrollregion=canvas.bbox("all") or (0, 0, 1, 1)))
        win_id = canvas.create_window((0, 0), window=inner, anchor="nw")
        canvas.bind("<Configure>", lambda e: canvas.itemconfig(win_id, width=max(1, e.width - 14)))
        canvas.configure(yscrollcommand=vscroll.set)
        canvas.pack(side="left", fill="both", expand=True)
        vscroll.pack(side="right", fill="y")

        insp = tk.Frame(inner, bg=THEME["panel"], highlightbackground=THEME["border"], highlightthickness=1, padx=16, pady=14)
        insp.pack(fill="x", pady=(0, 12))
        tk.Label(insp, text="SELECTED APP", font=("Segoe UI", 9, "bold"), fg=THEME["accent"], bg=THEME["panel"]).pack(anchor="w")
        self.insp_title = tk.Label(insp, text="Nothing selected", font=("Segoe UI", 11, "bold"), fg=THEME["text"], bg=THEME["panel"], wraplength=295, justify="left")
        self.insp_title.pack(anchor="w", pady=(6, 3))
        self.insp_meta = tk.Label(insp, text="Click a row to see memory, speed, and actions.", font=("Segoe UI", 9), fg=THEME["muted"], bg=THEME["panel"], wraplength=295, justify="left")
        self.insp_meta.pack(anchor="w", pady=(0, 4))

        cfg = tk.Frame(inner, bg=THEME["panel"], highlightbackground=THEME["border"], highlightthickness=1, padx=16, pady=14)
        cfg.pack(fill="x", pady=(0, 16))
        tk.Label(cfg, text="GUARD SETTINGS", font=("Segoe UI", 9, "bold"), fg=THEME["accent"], bg=THEME["panel"]).pack(anchor="w")
        preset_row = tk.Frame(cfg, bg=THEME["panel"])
        preset_row.pack(fill="x", pady=(6, 4))
        tk.Label(preset_row, text="Preset", font=("Segoe UI", 8, "bold"), fg=THEME["muted"], bg=THEME["panel"]).pack(side="left", padx=(0, 8))
        self.preset_combo = ttk.Combobox(
            preset_row,
            textvariable=self.preset_var,
            values=["Custom"] + self.list_preset_names(),
            state="readonly",
            width=18,
        )
        self.preset_combo.pack(side="right", fill="x", expand=True)
        self.preset_combo.bind("<<ComboboxSelected>>", self._on_preset_dropdown_selected)
        self.sound_chk = tk.BooleanVar(value=True)
        tk.Checkbutton(cfg, text="Sound alerts", variable=self.sound_chk, font=("Segoe UI", 9), fg=THEME["text"], bg=THEME["panel"], selectcolor=THEME["card"], activebackground=THEME["panel"], activeforeground=THEME["text"], command=self._on_param_change).pack(anchor="w", pady=(8, 2))
        self.vis_chk = tk.BooleanVar(value=True)
        tk.Checkbutton(cfg, text="Top banner & popups", variable=self.vis_chk, font=("Segoe UI", 9), fg=THEME["text"], bg=THEME["panel"], selectcolor=THEME["card"], activebackground=THEME["panel"], activeforeground=THEME["text"], command=self._on_param_change).pack(anchor="w", pady=(2, 2))
        self.autokill_chk = tk.BooleanVar(value=False)
        tk.Checkbutton(cfg, text="Auto-close runaway apps", variable=self.autokill_chk, font=("Segoe UI", 9, "bold"), fg=THEME["text"], bg=THEME["panel"], selectcolor=THEME["card"], activebackground=THEME["panel"], activeforeground=THEME["text"], command=self._on_param_change).pack(anchor="w", pady=(2, 10))

        for lbl, attr, default in [
            ("RAM Alert Limit (MB)", "ram_entry_var", "1500"),
            ("CPU Alert Limit (%)", "cpu_entry_var", "85"),
            ("Heat Alert Limit (°C)", "temp_entry_var", "85"),
            ("Test Temperature (°C) — blank = auto", "sim_temp_var", ""),
            ("Watch Only Apps Matching", "target_entry_var", ""),
        ]:
            tk.Label(cfg, text=lbl, font=("Segoe UI", 8, "bold"), fg=THEME["muted"], bg=THEME["panel"]).pack(anchor="w")
            v = tk.StringVar(value=default)
            setattr(self, attr, v)
            entry = tk.Entry(cfg, textvariable=v, bg=THEME["card"], fg=THEME["text"], insertbackground=THEME["text"], relief="flat", font=("Segoe UI", 9))
            entry.pack(fill="x", pady=(2, 7), ipady=4)
            entry.bind("<FocusOut>", self._on_param_change)
            entry.bind("<KeyRelease>", self._on_param_change)

        tk.Button(cfg, text="Save & Apply", font=("Segoe UI", 9, "bold"), fg="#061423", bg=THEME["accent"], relief="flat", pady=7, cursor="hand2", command=self.apply_policy).pack(fill="x", pady=(4, 6))
        tk.Button(cfg, text="Test Alert", font=("Segoe UI", 9, "bold"), fg="#111827", bg=THEME["yellow"], relief="flat", pady=7, cursor="hand2", command=self.test_alert).pack(fill="x")

    def open_rule_dialog(self):
        if not self.selected_proc:
            return
        name = self.selected_proc.name
        cur = self.engine.get_rule(name)
        win = tk.Toplevel(self.root)
        win.title(f"Limit — {name}")
        win.configure(bg=THEME["panel"])
        win.geometry("340x275")
        win.transient(self.root)
        win.grab_set()
        tk.Label(win, text=f"Custom Rule: {name}", font=("Segoe UI", 11, "bold"), fg=THEME["text"], bg=THEME["panel"]).pack(anchor="w", padx=16, pady=(14, 10))
        ram_var = tk.StringVar(value="" if cur.max_ram_mb is None else str(cur.max_ram_mb))
        cpu_var = tk.StringVar(value="" if cur.max_cpu_pct is None else str(cur.max_cpu_pct))
        thr_var = tk.BooleanVar(value=cur.auto_throttle)
        nkill_var = tk.BooleanVar(value=cur.never_kill)
        notif_var = tk.BooleanVar(value=cur.always_notify)
        for lbl, var in [("RAM Limit (MB, blank = default)", ram_var), ("CPU Limit (%, blank = default)", cpu_var)]:
            tk.Label(win, text=lbl, font=("Segoe UI", 8, "bold"), fg=THEME["muted"], bg=THEME["panel"]).pack(anchor="w", padx=16)
            tk.Entry(win, textvariable=var, bg=THEME["card"], fg=THEME["text"], relief="flat").pack(fill="x", padx=16, pady=(2, 8), ipady=4)
        for lbl, var in [("Slow down automatically", thr_var), ("Never auto-close this app", nkill_var), ("Alert me sooner", notif_var)]:
            tk.Checkbutton(win, text=lbl, variable=var, font=("Segoe UI", 9), fg=THEME["text"], bg=THEME["panel"], selectcolor=THEME["card"], activebackground=THEME["panel"], activeforeground=THEME["text"]).pack(anchor="w", padx=16, pady=2)

        def _save():
            try:
                r_mb = float(ram_var.get().strip()) if ram_var.get().strip() else None
                c_pct = float(cpu_var.get().strip()) if cpu_var.get().strip() else None
            except ValueError:
                messagebox.showwarning("Invalid Rule", "Limits must be numbers or blank.", parent=win)
                return
            self.engine.set_rule(name, AppRule(max_ram_mb=r_mb, max_cpu_pct=c_pct, auto_throttle=thr_var.get(), never_kill=nkill_var.get(), always_notify=notif_var.get()))
            self.save_config_json()
            win.destroy()

        tk.Button(win, text="Save Rule", font=("Segoe UI", 9, "bold"), fg="#061423", bg=THEME["accent"], relief="flat", pady=7, command=_save).pack(fill="x", padx=16, pady=12)

    def _set_proc_scope(self, mode: str):
        self.proc_scope = mode
        self._sync_scope_buttons()
        self.save_config_json()
        self._render_process_table()

    def _sync_scope_buttons(self):
        for mode, btn in self.scope_btns.items():
            btn.config(bg=THEME["card"] if mode == self.proc_scope else THEME["panel"], fg=THEME["text"] if mode == self.proc_scope else THEME["muted"])

    def _on_system_policy_change(self):
        self.engine.hide_system_apps = bool(self.hide_sys_chk.get())
        self.engine.stop_detecting_system_apps = bool(self.stop_sys_chk.get())
        if self.engine.hide_system_apps and self.proc_scope == "System Only":
            self.proc_scope = "All"
            self._sync_scope_buttons()
        self.save_config_json()
        self.trigger_scan(schedule=False)

    def _visible_entries(self):
        out = []
        for e in self._last_entries:
            if (self.engine.stop_detecting_system_apps or self.engine.hide_system_apps) and e.is_system:
                continue
            if self.proc_scope == "Apps Only" and e.is_system:
                continue
            if self.proc_scope == "System Only" and not e.is_system:
                continue
            out.append(e)
        return out

    def _build_leaks_page(self, parent):
        header = tk.Frame(parent, bg=THEME["panel"], highlightbackground=THEME["border"], highlightthickness=1, padx=16, pady=12)
        header.pack(fill="x", pady=(0, 10))
        title_col = tk.Frame(header, bg=THEME["panel"])
        title_col.pack(side="left")
        tk.Label(title_col, text="MEMORY GROWTH WATCH", font=("Segoe UI", 9, "bold"), fg=THEME["accent"], bg=THEME["panel"]).pack(anchor="w")
        self.leak_summary_lbl = tk.Label(title_col, text="Spots apps whose RAM or handles keep climbing steadily.", font=("Segoe UI", 9), fg=THEME["muted"], bg=THEME["panel"])
        self.leak_summary_lbl.pack(anchor="w", pady=(2, 0))
        tk.Button(header, text="Force Close App", font=("Segoe UI", 9, "bold"), fg="#FFFFFF", bg=THEME["red"], relief="flat", padx=12, pady=6, cursor="hand2", command=self.stop_selected_leak).pack(side="right", padx=(8, 0))
        tk.Button(header, text="Always Trust", font=("Segoe UI", 9, "bold"), fg=THEME["text"], bg=THEME["card"], relief="flat", padx=12, pady=6, cursor="hand2", command=self.whitelist_selected_leak).pack(side="right", padx=(8, 0))
        tk.Button(header, text="Refresh", font=("Segoe UI", 9, "bold"), fg="#061423", bg=THEME["accent"], relief="flat", padx=12, pady=6, cursor="hand2", command=self.refresh_leaks_page).pack(side="right")

        kpi_row = tk.Frame(parent, bg=THEME["bg"])
        kpi_row.pack(fill="x", pady=(0, 10))
        self.leak_kpi_cards = {}
        for idx, (key, title, accent) in enumerate([("active", "LIKELY LEAKS", THEME["red"]), ("climbing", "CLIMBING APPS", THEME["yellow"]), ("peak", "FASTEST CLIMB", THEME["accent"]), ("footprint", "FLAGGED RAM", "#FB923C")]):
            card = tk.Frame(kpi_row, bg=THEME["panel"], highlightbackground=THEME["border"], highlightthickness=1, padx=14, pady=10)
            card.grid(row=0, column=idx, sticky="nsew", padx=(0, 10 if idx < 3 else 0))
            kpi_row.columnconfigure(idx, weight=1, uniform="leak_kpi")
            tk.Label(card, text=title, font=("Segoe UI", 8, "bold"), fg=THEME["muted"], bg=THEME["panel"]).pack(anchor="w")
            val_lbl = tk.Label(card, text="0", font=("Segoe UI", 17, "bold"), fg=accent, bg=THEME["panel"])
            val_lbl.pack(anchor="w", pady=(2, 0))
            self.leak_kpi_cards[key] = val_lbl

        split = tk.Frame(parent, bg=THEME["bg"])
        split.pack(fill="both", expand=True)
        split.columnconfigure(0, weight=3)
        split.columnconfigure(1, weight=2, minsize=360)
        split.rowconfigure(0, weight=1)

        left = tk.Frame(split, bg=THEME["bg"])
        left.grid(row=0, column=0, sticky="nsew", padx=(0, 12))
        filter_bar = tk.Frame(left, bg=THEME["bg"])
        filter_bar.pack(fill="x", pady=(0, 8))
        self.leak_filter_var = tk.StringVar(value="All")
        self.leak_filter_btns = {}
        for mode in ("All", "Likely Leaks", "Climbing"):
            btn = tk.Button(filter_bar, text=mode, font=("Segoe UI", 9, "bold"), fg=THEME["muted"], bg=THEME["panel"], relief="flat", padx=12, pady=5, cursor="hand2", command=lambda m=mode: self._set_leak_filter(m))
            btn.pack(side="left", padx=(0, 6))
            self.leak_filter_btns[mode] = btn
        tk.Checkbutton(filter_bar, text="Hide System", variable=self.hide_sys_chk, font=("Segoe UI", 8, "bold"), fg=THEME["text"], bg=THEME["bg"], selectcolor=THEME["card"], activebackground=THEME["bg"], activeforeground=THEME["text"], command=self._on_system_policy_change).pack(side="left", padx=(12, 0))

        wrap = tk.Frame(left, bg=THEME["panel"], highlightbackground=THEME["border"], highlightthickness=1)
        wrap.pack(fill="both", expand=True)
        cols = ("app", "kind", "pid", "ram", "rate", "handles", "status")
        self.leak_tree = ttk.Treeview(wrap, columns=cols, show="tree headings", style="Watchdog.Treeview", selectmode="browse")
        for col, title, w, anc in [("#0", "Icon", 44, "center"), ("app", "App", 190, "w"), ("kind", "Type", 70, "center"), ("pid", "PID", 70, "e"), ("ram", "RAM", 110, "e"), ("rate", "Climb Speed", 135, "e"), ("handles", "Handles", 85, "e"), ("status", "Status", 125, "center")]:
            self.leak_tree.heading(col, text=title)
            self.leak_tree.column(col, width=w, anchor=anc)
        self.leak_tree.tag_configure("leak", foreground=THEME["red"])
        self.leak_tree.tag_configure("climb", foreground=THEME["yellow"])
        self.leak_tree.tag_configure("steady", foreground=THEME["green"])
        sb = ttk.Scrollbar(wrap, orient="vertical", command=self.leak_tree.yview)
        self.leak_tree.configure(yscrollcommand=sb.set)
        self.leak_tree.pack(side="left", fill="both", expand=True)
        sb.pack(side="right", fill="y")
        self._sync_leak_filter_buttons()

        chart_box = tk.Frame(split, bg=THEME["panel"], highlightbackground=THEME["border"], highlightthickness=1, padx=14, pady=12)
        chart_box.grid(row=0, column=1, sticky="nsew")
        tk.Label(chart_box, text="FASTEST GROWING APPS (MB / MIN)", font=("Segoe UI", 8, "bold"), fg=THEME["muted"], bg=THEME["panel"]).pack(anchor="w", pady=(0, 8))
        self.leak_chart = tk.Canvas(chart_box, bg=THEME["card"], highlightthickness=0, bd=0)
        self.leak_chart.pack(fill="both", expand=True)
        self.leak_chart.bind("<Configure>", self._schedule_chart_redraw)

    def _schedule_chart_redraw(self, _event=None):
        if self._chart_resize_job is not None:
            self.root.after_cancel(self._chart_resize_job)
        self._chart_resize_job = self.root.after(90, lambda: (setattr(self, "_chart_resize_job", None), self._draw_leak_bars(force=True)))

    def _set_leak_filter(self, mode: str):
        self.leak_filter_var.set(mode)
        self._sync_leak_filter_buttons()
        self.refresh_leaks_page()

    def _sync_leak_filter_buttons(self):
        cur = self.leak_filter_var.get()
        for mode, btn in self.leak_filter_btns.items():
            btn.config(bg=THEME["card"] if mode == cur else THEME["panel"], fg=THEME["text"] if mode == cur else THEME["muted"])

    def _draw_leak_bars(self, force: bool = False):
        canvas = getattr(self, "leak_chart", None)
        if canvas is None:
            return
        w, h = max(canvas.winfo_width(), 200), max(canvas.winfo_height(), 120)
        top = [e for e in self._leak_entries if e.leak_rate_mb_min > 0][:8]
        sig = (w, h, tuple((e.pid, e.leak_rate_mb_min, e.is_leaking) for e in top))
        if not force and sig == self._last_chart_sig:
            return
        self._last_chart_sig = sig
        canvas.delete("all")
        if not top:
            canvas.create_text(w // 2, h // 2, text="No steady RAM climbs yet — keep scanning.", fill=THEME["muted"], font=("Segoe UI", 9))
            return
        max_rate = max(1.0, max(e.leak_rate_mb_min for e in top))
        row_h = (h - 20) / len(top)
        label_w = min(160, max(110, int(w * 0.36)))
        bar_max = max(40, w - label_w - 86)
        for i, e in enumerate(top):
            y0 = 10 + i * row_h
            y1 = y0 + max(14, row_h - 8)
            bar_w = int((e.leak_rate_mb_min / max_rate) * bar_max)
            color = THEME["red"] if e.is_leaking else THEME["yellow"]
            canvas.create_text(10, (y0 + y1) / 2, text=f"{e.name} ({e.pid})", anchor="w", fill=THEME["text"], font=("Segoe UI", 8, "bold"))
            canvas.create_rectangle(label_w, y0, label_w + bar_max, y1, fill=THEME["panel"], outline="")
            canvas.create_rectangle(label_w, y0, label_w + bar_w, y1, fill=color, outline="")
            canvas.create_text(label_w + bar_max + 8, (y0 + y1) / 2, text=f"{e.leak_rate_mb_min:+.1f} MB/m", anchor="w", fill=color, font=("Segoe UI", 8, "bold"))

    def refresh_leaks_page(self):
        base = [e for e in self._last_entries if not ((self.engine.stop_detecting_system_apps or self.engine.hide_system_apps) and e.is_system)]
        ranked = sorted(base, key=lambda e: (e.is_leaking or e.is_handle_leaking, e.leak_rate_mb_min, e.ram_mb), reverse=True)
        self._leak_entries = ranked
        active_leaks = [e for e in ranked if e.is_leaking or e.is_handle_leaking]
        climbing = [e for e in ranked if e.leak_rate_mb_min >= 5.0]
        fastest = ranked[0].leak_rate_mb_min if ranked else 0.0
        self.leak_kpi_cards["active"].config(text=str(len(active_leaks)))
        self.leak_kpi_cards["climbing"].config(text=str(len(climbing)))
        self.leak_kpi_cards["peak"].config(text=f"{fastest:+.1f} MB/m")
        self.leak_kpi_cards["footprint"].config(text=f"{sum(e.ram_mb for e in active_leaks):.0f} MB")

        self.leak_tree.delete(*self.leak_tree.get_children())
        self.leak_by_iid.clear()
        mode = self.leak_filter_var.get()
        shown = 0
        for e in ranked:
            if mode == "Likely Leaks" and not (e.is_leaking or e.is_handle_leaking):
                continue
            if mode == "Climbing" and e.leak_rate_mb_min < 5.0:
                continue
            if shown >= MAX_VISIBLE_ROWS:
                break
            if e.is_leaking or e.is_handle_leaking:
                tag, status = "leak", "Handle Leak" if e.is_handle_leaking and not e.is_leaking else "Likely Leak"
            elif e.leak_rate_mb_min >= 5.0:
                tag, status = "climb", "Climbing"
            else:
                tag, status = "steady", "Steady"
            iid = str(e.pid)
            self.leak_by_iid[iid] = e
            self.leak_tree.insert("", "end", iid=iid, image=self.icons.get(e.exe_path, e.name), values=(e.name, "System" if e.is_system else "App", e.pid, self._format_ram_cell(e.ram_mb), f"{e.leak_rate_mb_min:+.1f} ({int(e.leak_r2*100)}%)", e.handles or "—", status), tags=(tag,))
            shown += 1
        self.leak_summary_lbl.config(text=f"{len(active_leaks)} likely leaks  •  {len(climbing)} climbing  •  Showing {shown}")
        self._draw_leak_bars()

    def whitelist_selected_leak(self):
        sel = self.leak_tree.selection()
        if sel and (e := self.leak_by_iid.get(sel[0])):
            self.engine.add_to_whitelist(e.name)
            self.save_config_json()
            self.status_lbl.config(text=f"Always trusting '{e.name}'.")

    def stop_selected_leak(self):
        sel = self.leak_tree.selection()
        if sel and (e := self.leak_by_iid.get(sel[0])) and messagebox.askyesno("Force Close", f"Close {e.name} (PID {e.pid})?"):
            ok, msg = self.engine.terminate_process(e.pid, include_children=False)
            self.status_lbl.config(text=msg)
            if not ok:
                messagebox.showwarning("Process Watchdog", msg)
            self.trigger_scan(schedule=False)

    def _build_network_page(self, parent):
        top = tk.Frame(parent, bg=THEME["panel"], highlightbackground=THEME["border"], highlightthickness=1, padx=16, pady=12)
        top.pack(fill="x", pady=(0, 10))
        title_col = tk.Frame(top, bg=THEME["panel"])
        title_col.pack(side="left")
        tk.Label(title_col, text="WHO IS USING YOUR INTERNET", font=("Segoe UI", 9, "bold"), fg=THEME["accent"], bg=THEME["panel"]).pack(anchor="w")
        self.net_summary_lbl = tk.Label(title_col, text="Checking active apps...", font=("Segoe UI", 9), fg=THEME["muted"], bg=THEME["panel"])
        self.net_summary_lbl.pack(anchor="w", pady=(2, 0))
        tk.Button(top, text="End Selected App", font=("Segoe UI", 9, "bold"), fg="#FFFFFF", bg=THEME["red"], relief="flat", padx=12, pady=6, cursor="hand2", command=self.kill_connection_owner).pack(side="right", padx=(8, 0))
        tk.Button(top, text="Refresh", font=("Segoe UI", 9, "bold"), fg="#061423", bg=THEME["accent"], relief="flat", padx=12, pady=6, cursor="hand2", command=self.refresh_network_table).pack(side="right")

        filter_bar = tk.Frame(parent, bg=THEME["bg"])
        filter_bar.pack(fill="x", pady=(0, 10))
        self.net_filter_var = tk.StringVar(value="All")
        self.net_filter_btns = {}
        for mode in ("All", "External", "Listening", "Apps Only"):
            btn = tk.Button(filter_bar, text=mode, font=("Segoe UI", 9, "bold"), fg=THEME["muted"], bg=THEME["panel"], relief="flat", padx=12, pady=5, cursor="hand2", command=lambda m=mode: self._set_network_filter(m))
            btn.pack(side="left", padx=(0, 6))
            self.net_filter_btns[mode] = btn

        wrap = tk.Frame(parent, bg=THEME["panel"], highlightbackground=THEME["border"], highlightthickness=1)
        wrap.pack(fill="both", expand=True)
        self.net_tree = ttk.Treeview(wrap, columns=("app", "activity", "destination", "port", "pid"), show="headings", style="Watchdog.Treeview", selectmode="browse")
        for col, title, w in [("app", "App", 220), ("activity", "What It's Doing", 210), ("destination", "Connected To", 290), ("port", "Port / Protocol", 130), ("pid", "PID", 80)]:
            self.net_tree.heading(col, text=title)
            self.net_tree.column(col, width=w, anchor="w")
        self.net_tree.tag_configure("external", foreground=THEME["yellow"])
        self.net_tree.tag_configure("listen", foreground=THEME["accent"])
        self.net_tree.tag_configure("local", foreground=THEME["green"])
        sb = ttk.Scrollbar(wrap, orient="vertical", command=self.net_tree.yview)
        self.net_tree.configure(yscrollcommand=sb.set)
        self.net_tree.pack(side="left", fill="both", expand=True)
        sb.pack(side="right", fill="y")
        self._sync_net_filter_buttons()

    def _set_network_filter(self, mode: str):
        self.net_filter_var.set(mode)
        self._sync_net_filter_buttons()
        self._render_network_table()

    def _sync_net_filter_buttons(self):
        cur = self.net_filter_var.get()
        for mode, btn in self.net_filter_btns.items():
            btn.config(bg=THEME["card"] if mode == cur else THEME["panel"], fg=THEME["text"] if mode == cur else THEME["muted"])

    def _describe_connection(self, row: dict):
        proto = (row.get("proto") or "TCP").upper()
        local, remote, status = str(row.get("local") or ""), str(row.get("remote") or ""), (row.get("status") or "").upper()
        proc = (row.get("proc") or "Unknown").lower()
        port = local.rsplit(":", 1)[-1] if ":" in local else ""
        is_sys = proc in {"svchost.exe", "services.exe", "lsass.exe", "spoolsv.exe", "system", "csrss.exe"}
        if status == "LISTEN" or remote in ("", "*", "0.0.0.0:0", "[::]:0", "LISTEN / *"):
            return "listen", "Waiting for local apps", "This PC only", f"{proto} :{port}" if port else proto, is_sys
        if remote.startswith(("127.0.0.1", "[::1]", "localhost")):
            return "local", "Local app traffic", f"This PC ({remote})", f"{proto} :{port}" if port else proto, is_sys
        return "external", "Connected to internet", remote, f"{proto} :{port}" if port else proto, is_sys

    def _render_network_table(self):
        self.net_tree.delete(*self.net_tree.get_children())
        self.conn_by_iid.clear()
        mode = self.net_filter_var.get()
        ext_count = listen_count = shown = 0
        for idx, row in enumerate(self._all_connections):
            kind, activity, destination, port_txt, is_sys = self._describe_connection(row)
            ext_count += kind == "external"
            listen_count += kind == "listen"
            if (mode == "External" and kind != "external") or (mode == "Listening" and kind != "listen") or (mode == "Apps Only" and is_sys):
                continue
            iid = str(idx)
            self.conn_by_iid[iid] = row
            self.net_tree.insert("", "end", iid=iid, values=(row.get("proc") or "Unknown", activity, destination, port_txt, row.get("pid") or ""), tags=(kind,))
            shown += 1
        self.net_summary_lbl.config(text=f"{ext_count} internet  •  {listen_count} listening  •  Showing {shown}")

    def _build_storage_page(self, parent):
        parent.columnconfigure(0, weight=1, minsize=340)
        parent.columnconfigure(1, weight=2)
        parent.rowconfigure(0, weight=1)
        disk_box = tk.Frame(parent, bg=THEME["panel"], highlightbackground=THEME["border"], highlightthickness=1, padx=16, pady=14)
        disk_box.grid(row=0, column=0, sticky="nsew", padx=(0, 10))
        tk.Label(disk_box, text="DRIVES & SPACE", font=("Segoe UI", 10, "bold"), fg=THEME["accent"], bg=THEME["panel"]).pack(anchor="w")
        self.disk_io_lbl = tk.Label(disk_box, text="Total Read: 0 GB  •  Total Write: 0 GB", font=("Segoe UI", 8), fg=THEME["muted"], bg=THEME["panel"])
        self.disk_io_lbl.pack(anchor="w", pady=(2, 10))
        self.drives_host = tk.Frame(disk_box, bg=THEME["panel"])
        self.drives_host.pack(fill="both", expand=True)

        start_box = tk.Frame(parent, bg=THEME["panel"], highlightbackground=THEME["border"], highlightthickness=1, padx=16, pady=14)
        start_box.grid(row=0, column=1, sticky="nsew", padx=(10, 0))
        head = tk.Frame(start_box, bg=THEME["panel"])
        head.pack(fill="x", pady=(0, 8))
        tk.Label(head, text="APPS THAT OPEN AT SIGN-IN", font=("Segoe UI", 10, "bold"), fg=THEME["accent"], bg=THEME["panel"]).pack(side="left")
        tk.Button(head, text="Remove Selected", font=("Segoe UI", 8, "bold"), fg="#FFFFFF", bg=THEME["red"], relief="flat", padx=10, pady=4, cursor="hand2", command=self.remove_selected_startup).pack(side="right", padx=(6, 0))
        tk.Button(head, text="Refresh", font=("Segoe UI", 8, "bold"), fg=THEME["text"], bg=THEME["card"], relief="flat", padx=10, pady=4, cursor="hand2", command=self.refresh_storage_page).pack(side="right")
        tk.Button(
            head, text="Disk Cleanup", font=("Segoe UI", 8, "bold"), fg=THEME["text"],
            bg=THEME["card"], relief="flat", padx=10, pady=4, cursor="hand2",
            command=lambda: self.open_disk_cleanup(self.selected_drive),
        ).pack(side="right", padx=(0, 6))

        st_wrap = tk.Frame(start_box, bg=THEME["panel"])
        st_wrap.pack(fill="both", expand=True)
        self.startup_tree = ttk.Treeview(st_wrap, columns=("scope", "cmd"), show="tree headings", style="Watchdog.Treeview", selectmode="browse")
        self.startup_tree.heading("#0", text="App")
        self.startup_tree.heading("scope", text="When")
        self.startup_tree.heading("cmd", text="Executable Path")
        self.startup_tree.column("#0", width=210, anchor="w")
        self.startup_tree.column("scope", width=110, anchor="w")
        self.startup_tree.column("cmd", width=480, anchor="w")
        st_vsb = ttk.Scrollbar(st_wrap, orient="vertical", command=self.startup_tree.yview)
        st_hsb = ttk.Scrollbar(st_wrap, orient="horizontal", command=self.startup_tree.xview)
        self.startup_tree.configure(yscrollcommand=st_vsb.set, xscrollcommand=st_hsb.set)
        self.startup_tree.grid(row=0, column=0, sticky="nsew")
        st_vsb.grid(row=0, column=1, sticky="ns")
        st_hsb.grid(row=1, column=0, sticky="ew")
        st_wrap.columnconfigure(0, weight=1)
        st_wrap.rowconfigure(0, weight=1)

    def _build_history_page(self, parent):
        top = tk.Frame(parent, bg=THEME["panel"], highlightbackground=THEME["border"], highlightthickness=1, padx=16, pady=12)
        top.pack(fill="x", pady=(0, 10))
        title_col = tk.Frame(top, bg=THEME["panel"])
        title_col.pack(side="left")
        tk.Label(title_col, text="WHAT WATCHDOG CAUGHT", font=("Segoe UI", 9, "bold"), fg=THEME["accent"], bg=THEME["panel"]).pack(anchor="w")
        self.hist_summary_lbl = tk.Label(title_col, text="Loading recent alerts...", font=("Segoe UI", 9), fg=THEME["muted"], bg=THEME["panel"])
        self.hist_summary_lbl.pack(anchor="w", pady=(2, 0))
        tk.Button(top, text="Export CSV", font=("Segoe UI", 9, "bold"), fg="#061423", bg=THEME["accent"], relief="flat", padx=12, pady=6, cursor="hand2", command=self.export_history).pack(side="right", padx=(8, 0))
        tk.Button(top, text="Refresh", font=("Segoe UI", 9), fg=THEME["text"], bg=THEME["card"], relief="flat", padx=10, pady=6, cursor="hand2", command=self.refresh_history_table).pack(side="right")

        filter_bar = tk.Frame(parent, bg=THEME["bg"])
        filter_bar.pack(fill="x", pady=(0, 10))
        self.hist_filter_var = tk.StringVar(value="All")
        self.hist_filter_btns = {}
        for mode in ("All", "Warnings", "Auto-Closed", "Temp"):
            btn = tk.Button(filter_bar, text=mode, font=("Segoe UI", 9, "bold"), fg=THEME["muted"], bg=THEME["panel"], relief="flat", padx=12, pady=5, cursor="hand2", command=lambda m=mode: self._set_history_filter(m))
            btn.pack(side="left", padx=(0, 6))
            self.hist_filter_btns[mode] = btn

        wrap = tk.Frame(parent, bg=THEME["panel"], highlightbackground=THEME["border"], highlightthickness=1)
        wrap.pack(fill="both", expand=True)
        self.hist_tree = ttk.Treeview(wrap, columns=("ts", "app", "what", "why", "action"), show="headings", style="Watchdog.Treeview")
        for col, title, w in [("ts", "Time", 95), ("app", "App", 190), ("what", "Issue", 145), ("why", "What Happened", 410), ("action", "What Watchdog Did", 160)]:
            self.hist_tree.heading(col, text=title)
            self.hist_tree.column(col, width=w, anchor="w")
        for tag, col in [("warn", THEME["yellow"]), ("kill", THEME["red"]), ("temp", "#FB923C"), ("info", THEME["green"])]:
            self.hist_tree.tag_configure(tag, foreground=col)
        sb = ttk.Scrollbar(wrap, orient="vertical", command=self.hist_tree.yview)
        self.hist_tree.configure(yscrollcommand=sb.set)
        self.hist_tree.pack(side="left", fill="both", expand=True)
        sb.pack(side="right", fill="y")
        self._sync_hist_filter_buttons()

    def _set_history_filter(self, mode: str):
        self.hist_filter_var.set(mode)
        self._sync_hist_filter_buttons()
        self._render_history_table()

    def _sync_hist_filter_buttons(self):
        cur = self.hist_filter_var.get()
        for mode, btn in self.hist_filter_btns.items():
            btn.config(bg=THEME["card"] if mode == cur else THEME["panel"], fg=THEME["text"] if mode == cur else THEME["muted"])

    def _describe_alert_row(self, row):
        ts, cat, pid, proc, act, reason = row
        cat_u, act_u, reason_s = str(cat or "").upper(), str(act or "").upper(), str(reason or "")
        issue, tag = ("Overheating", "temp") if cat_u == "TEMP" else (("Memory Climb", "warn") if cat_u == "LEAK" else (("High Usage", "warn") if cat_u == "RESOURCE" else (("Alert Test", "info") if cat_u == "TEST" else (cat_u.title() or "Alert", "info"))))
        if any(k in act_u for k in ("KILL", "TERMINAT", "CLOSE")):
            action_txt, tag = "Auto-closed app", "kill"
        elif "THROTTL" in act_u:
            action_txt, tag = "Slowed down", "warn"
        elif "WARN" in act_u:
            action_txt = "Warned you"
        elif "VERIF" in act_u:
            action_txt = "Test OK"
        else:
            action_txt = act_u.title()
        return ts, (f"{proc} (PID {pid})" if pid else str(proc or "System")), issue, reason_s, action_txt, tag

    def _render_history_table(self):
        self.hist_tree.delete(*self.hist_tree.get_children())
        mode = self.hist_filter_var.get()
        warn_cnt = kill_cnt = temp_cnt = shown = 0
        for idx, r in enumerate(self._all_alerts):
            ts, app_lbl, issue, why, action_txt, tag = self._describe_alert_row(r)
            warn_cnt += tag == "warn"
            kill_cnt += tag == "kill"
            temp_cnt += tag == "temp"
            if (mode == "Warnings" and tag != "warn") or (mode == "Auto-Closed" and tag != "kill") or (mode == "Temp" and tag != "temp"):
                continue
            self.hist_tree.insert("", "end", iid=str(idx), values=(ts, app_lbl, issue, why, action_txt), tags=(tag,))
            shown += 1
        self.hist_summary_lbl.config(text=f"{warn_cnt} warnings  •  {kill_cnt} auto-closed  •  {temp_cnt} heat alerts  •  Showing {shown}")

    def refresh_history_table(self):
        def _bg():
            rows = self.engine.load_recent_db_alerts(limit=150)
            self.root.after(0, lambda: (setattr(self, "_all_alerts", rows), self._render_history_table()))

        threading.Thread(target=_bg, daemon=True).start()

    def _on_group_toggle(self):
        self.group_by_app = bool(self.group_chk.get())
        self.save_config_json()
        self._render_process_table()

    def _on_column_unit_change(self):
        self.ram_unit, self.cpu_unit = self.ram_unit_var.get(), self.cpu_unit_var.get()
        self.save_config_json()
        self._render_process_table()

    def _format_ram_cell(self, ram_mb: float) -> str:
        return f"{ram_mb / 1024.0:.2f} GB" if self.ram_unit == "GB" else (f"{(ram_mb / self._total_ram_mb) * 100.0:.2f}%" if self.ram_unit == "%" else f"{ram_mb:.1f}")

    def _normalize_proc_cpu_pct(self, raw_cpu_pct: float) -> float:
        val = max(0.0, float(raw_cpu_pct or 0.0))
        if self.PROC_CPU_IS_PER_CORE:
            cores = max(1, int(getattr(self, "_cpu_cores", 1) or 1))
            return val / cores
        return val

    def _format_cpu_cell(self, cpu_pct: float) -> str:
        sys_pct = max(0.0, float(cpu_pct or 0.0))
        if self.cpu_unit == "%":
            return f"{sys_pct:.1f}%"
        return f"{(sys_pct / 100.0) * self._cpu_cores:.2f}c"

    def _on_sort_change(self, _event=None):
        sort_by = self.sort_var.get()
        key_fn = {
            "cpu": lambda e: float(e.cpu_pct or 0.0),
            "pid": lambda e: int(e.pid or 0),
            "name": lambda e: (e.name or "").lower(),
        }.get(sort_by, lambda e: float(e.ram_mb or 0.0))
        reverse = sort_by != "name"
        self._last_entries = sorted(self._last_entries, key=key_fn, reverse=reverse)
        self._render_process_table()
        self.trigger_scan(schedule=False)

    def _build_tree_groups(self):
        visible = self._visible_entries()
        by_pid = {e.pid: e for e in visible}
        groups = {}
        for e in visible:
            key = (e.exe_path or e.name).lower()
            g = groups.setdefault(
                key,
                {
                    "name": e.name,
                    "exe_path": e.exe_path,
                    "is_system": e.is_system,
                    "members": [],
                    "ram": 0.0,
                    "cpu": 0.0,
                    "health": "Normal",
                },
            )
            g["members"].append(e)
            g["ram"] += e.ram_mb
            g["cpu"] += self._normalize_proc_cpu_pct(e.cpu_pct)
            if e.health == "Critical" or (e.health == "Heavy" and g["health"] == "Normal"):
                g["health"] = e.health

        sort_by = self.sort_var.get()
        group_key = {
            "cpu": lambda x: float(x["cpu"] or 0.0),
            "pid": lambda x: min((m.pid for m in x["members"]), default=0),
            "name": lambda x: (x["name"] or "").lower(),
        }.get(sort_by, lambda x: float(x["ram"] or 0.0))
        ordered = sorted(groups.values(), key=group_key, reverse=(sort_by != "name"))[:MAX_VISIBLE_ROWS]

        result = []
        for g in ordered:
            members = sorted(g["members"], key=lambda m: m.ram_mb, reverse=True)
            root_proc = next((m for m in members if m.ppid not in by_pid), members[0])
            grp_key = (g["exe_path"] or g["name"]).lower()
            child_rows = [(f"grp_{grp_key}", m) for m in members if m.pid != root_proc.pid]
            result.append((grp_key, g, root_proc, child_rows))
        return result

    def _render_process_table(self):
        self.proc_tree.heading("ram", text=f"RAM ({self.ram_unit})")
        self.proc_tree.heading("cpu", text=f"CPU ({self.cpu_unit})")
        prev_sel = self.proc_tree.selection()
        selected_iid = prev_sel[0] if prev_sel else None
        expanded_iids = {iid for iid in self.proc_tree.get_children() if self.proc_tree.item(iid, "open")}
        desired = {}
        if not self.group_by_app:
            for idx, e in enumerate(self._visible_entries()[:MAX_VISIBLE_ROWS]):
                iid = str(e.pid)
                desired[iid] = ("", idx, f" {e.name}", self.icons.get(e.exe_path, e.name), ("System" if e.is_system else "App", str(e.pid), self._format_ram_cell(e.ram_mb), self._format_cpu_cell(e.cpu_pct), e.health), e.health, False)
        else:
            for g_idx, (key, g, root_proc, child_rows) in enumerate(self._build_tree_groups()):
                grp_iid = f"grp_{key}"
                cnt = len(g["members"])
                label = f" {g['name'].removesuffix('.exe')} ({cnt})" if cnt > 1 else f" {g['name']}"
                pid_col = str(root_proc.pid) if cnt == 1 else f"{cnt} PIDs"
                desired[grp_iid] = ("", g_idx, label, self.icons.get(g["exe_path"], g["name"]), ("System" if g["is_system"] else "App", pid_col, self._format_ram_cell(g["ram"]), self._format_cpu_cell(g["cpu"]), g["health"]), g["health"], (grp_iid in expanded_iids) or (selected_iid == grp_iid))
                for c_idx, (parent_iid, m) in enumerate(child_rows):
                    c_iid = str(m.pid)
                    desired[c_iid] = (parent_iid, c_idx, f" {m.name}" if m.name.lower() != g["name"].lower() else f" {m.name} (worker)", self.icons.get(m.exe_path, m.name), ("System" if m.is_system else "App", str(m.pid), self._format_ram_cell(m.ram_mb), self._format_cpu_cell(m.cpu_pct), m.health), m.health, False)

        def _prune(parent=""):
            for iid in list(self.proc_tree.get_children(parent)):
                if iid not in desired or desired[iid][0] != parent:
                    self.proc_tree.delete(iid)
                else:
                    _prune(iid)

        _prune("")

        existing_all = set()

        def _collect(parent=""):
            for iid in self.proc_tree.get_children(parent):
                existing_all.add(iid)
                _collect(iid)

        _collect("")

        for iid, (parent_iid, idx, label, icon, vals, health, is_open) in desired.items():
            if iid in existing_all:
                self.proc_tree.item(iid, text=label, values=vals, tags=(health,), open=is_open)
            else:
                self.proc_tree.insert(parent_iid, idx, iid=iid, text=label, image=icon, values=vals, tags=(health,), open=is_open)
            if self.proc_tree.index(iid) != idx:
                self.proc_tree.move(iid, parent_iid, idx)
        if selected_iid and self.proc_tree.exists(selected_iid):
            self.proc_tree.selection_set(selected_iid)

    def load_config_json(self):
        cfg_path = _app_base_dir() / CONFIG_FILE
        if not cfg_path.exists():
            return
        try:
            with cfg_path.open("r", encoding="utf-8") as f:
                data = json.load(f)
            self.engine.max_ram_mb = float(data.get("max_ram_mb", 1500.0))
            self.engine.max_cpu_pct = float(data.get("max_cpu_pct", 85.0))
            self.engine.max_temp_c = float(data.get("max_temp_c", 85.0))
            sim_val = data.get("simulated_temp_c", None)
            self.engine.simulated_temp_c = float(sim_val) if sim_val is not None else None
            self.engine.target_filter = str(data.get("target_filter", ""))
            self.engine.auto_kill = bool(data.get("auto_kill", False))
            self.engine.hide_system_apps = bool(data.get("hide_system_apps", False))
            self.engine.stop_detecting_system_apps = bool(data.get("stop_detecting_system_apps", False))
            if isinstance(data.get("whitelist"), list):
                self.engine.whitelist.update(str(x).lower() for x in data["whitelist"] if x)
            if isinstance(data.get("app_rules"), dict):
                for k, v in data["app_rules"].items():
                    if isinstance(v, dict):
                        self.engine.app_rules[str(k).lower()] = AppRule(v.get("max_ram_mb"), v.get("max_cpu_pct"), bool(v.get("auto_throttle", False)), bool(v.get("never_kill", False)), bool(v.get("always_notify", False)))
            self.notifier.sound_enabled = bool(data.get("sound_enabled", True))
            self.notifier.visual_enabled = bool(data.get("visual_enabled", True))
            self.ram_unit = data.get("ram_unit", "MB") if data.get("ram_unit") in ("MB", "GB", "%") else "MB"
            self.cpu_unit = data.get("cpu_unit", "cores") if data.get("cpu_unit") in ("cores", "%") else "cores"
            self.group_by_app = bool(data.get("group_by_app", False))
            scope = data.get("proc_scope", "All")
            self.proc_scope = scope if scope in ("All", "Apps Only", "System Only") else "All"
            preset_name = str(data.get("active_preset") or "Custom")
            self.active_preset = preset_name if (preset_name == "Custom" or preset_name in self.list_preset_names()) else "Custom"
            self.ram_unit_var.set(self.ram_unit)
            self.cpu_unit_var.set(self.cpu_unit)
            self.group_chk.set(self.group_by_app)
            self.hide_sys_chk.set(self.engine.hide_system_apps)
            self.stop_sys_chk.set(self.engine.stop_detecting_system_apps)
            self._sync_scope_buttons()
            self.ram_entry_var.set(str(int(self.engine.max_ram_mb)) if self.engine.max_ram_mb.is_integer() else str(self.engine.max_ram_mb))
            self.cpu_entry_var.set(str(int(self.engine.max_cpu_pct)) if self.engine.max_cpu_pct.is_integer() else str(self.engine.max_cpu_pct))
            self.temp_entry_var.set(str(int(self.engine.max_temp_c)) if self.engine.max_temp_c.is_integer() else str(self.engine.max_temp_c))
            self.sim_temp_var.set("" if self.engine.simulated_temp_c is None else str(self.engine.simulated_temp_c))
            self.target_entry_var.set(self.engine.target_filter)
            self.autokill_chk.set(self.engine.auto_kill)
            self.sync_preset_dropdown()
            self.sound_chk.set(self.notifier.sound_enabled)
            self.vis_chk.set(self.notifier.visual_enabled)
            self._render_process_table()
        except Exception:
            pass

    def save_config_json(self):
        cfg_path = _app_base_dir() / CONFIG_FILE
        data = {
            "active_preset": self.active_preset,
            "max_ram_mb": self.engine.max_ram_mb, "max_cpu_pct": self.engine.max_cpu_pct, "max_temp_c": self.engine.max_temp_c,
            "simulated_temp_c": self.engine.simulated_temp_c, "target_filter": self.engine.target_filter, "auto_kill": self.engine.auto_kill,
            "hide_system_apps": self.engine.hide_system_apps, "stop_detecting_system_apps": self.engine.stop_detecting_system_apps,
            "sound_enabled": self.notifier.sound_enabled, "visual_enabled": self.notifier.visual_enabled,
            "ram_unit": self.ram_unit, "cpu_unit": self.cpu_unit, "group_by_app": self.group_by_app, "proc_scope": self.proc_scope,
            "whitelist": sorted(self.engine.whitelist),
            "app_rules": {k: {"max_ram_mb": r.max_ram_mb, "max_cpu_pct": r.max_cpu_pct, "auto_throttle": r.auto_throttle, "never_kill": r.never_kill, "always_notify": r.always_notify} for k, r in self.engine.app_rules.items()},
        }
        try:
            with cfg_path.open("w", encoding="utf-8") as f:
                json.dump(data, f, indent=2)
        except Exception:
            pass

    def _commit_policy_values(self, quiet_invalid: bool = False) -> bool:
        try:
            ram_val = float(self.ram_entry_var.get().strip())
            cpu_val = float(self.cpu_entry_var.get().strip())
            temp_val = float(self.temp_entry_var.get().strip())
            sim_raw = self.sim_temp_var.get().strip()
            sim_val = None if sim_raw == "" else float(sim_raw)
        except Exception:
            if not quiet_invalid:
                self.status_lbl.config(text="Invalid threshold input; numeric values required.")
            return False

        if ram_val <= 0 or cpu_val <= 0 or temp_val <= 0:
            if not quiet_invalid:
                self.status_lbl.config(text="Thresholds must be greater than 0.")
            return False

        self.engine.max_ram_mb = ram_val
        self.engine.max_cpu_pct = cpu_val
        self.engine.max_temp_c = temp_val
        self.engine.simulated_temp_c = sim_val
        self.engine.target_filter = self.target_entry_var.get().strip()
        self.engine.auto_kill = bool(self.autokill_chk.get())
        self.engine.hide_system_apps = bool(self.hide_sys_chk.get())
        self.engine.stop_detecting_system_apps = bool(self.stop_sys_chk.get())
        self.notifier.sound_enabled = bool(self.sound_chk.get())
        self.notifier.visual_enabled = bool(self.vis_chk.get())
        self.active_preset = "Custom"
        if hasattr(self, "preset_var"):
            self.preset_var.set("Custom")
        self.save_config_json()
        return True

    def _on_param_change(self, _event=None):
        if self._save_after_id is not None:
            self.root.after_cancel(self._save_after_id)
        self._save_after_id = self.root.after(250, lambda: self._commit_policy_values(quiet_invalid=True))

    def toggle_pause(self):
        self.paused = not self.paused
        self.pause_btn.config(text="Resume" if self.paused else "Pause")
        self.live_dot.config(fg=THEME["yellow"] if self.paused else THEME["green"])
        self.live_txt.config(text="PAUSED" if self.paused else "GUARD ACTIVE")
        if self.tray_menu is not None:
            self.tray_menu.refresh_menu()

    def apply_policy(self):
        if self._commit_policy_values(quiet_invalid=False):
            self.trigger_scan(schedule=False)

    def test_alert(self):
        self._commit_policy_values(quiet_invalid=True)
        rec = self.engine._log_alert(
            f"manual_{len(self.engine.alerts)}",
            0,
            "Watchdog Test",
            "TEST",
            "VERIFIED",
            "Sound and banner check.",
            cooldown_sec=0.0,
        )
        if rec:
            self.notifier.trigger(rec.category, f"{rec.name}: {rec.reason}", urgent=True, show_dialog=bool(self.vis_chk.get()))
            if not self.banner.winfo_manager():
                self.banner.pack(fill="x", padx=24, pady=(8, 0))
            self._banner_mode = "alert"
            self._apply_banner_palette()

    def boost_ram(self):
        if not self.hidden_to_tray and not messagebox.askyesno("Free RAM", "Close non-system, non-trusted apps using 250 MB RAM or more?"):
            return

        def _bg():
            cnt, freed = self.engine.boost_memory(min_ram_mb=250.0)
            msg = f"Closed {cnt} heavy app(s), freed ~{freed:.0f} MB."

            def _done():
                self.status_lbl.config(text=msg)
                if not self.hidden_to_tray:
                    messagebox.showinfo("Memory Boost", msg)
                self.trigger_scan(schedule=False)

            self.root.after(0, _done)

        threading.Thread(target=_bg, daemon=True).start()

    def on_proc_select(self, _event=None):
        sel = self.proc_tree.selection()
        if not sel:
            return
        iid = sel[0]
        if iid.isdigit():
            entry = self.procs_by_pid.get(int(iid))
        else:
            grp_key = iid.removeprefix("grp_")
            entry = next((rp for gk, _g, rp, _cr in self._build_tree_groups() if gk == grp_key), None)
        if not entry:
            return
        entry = self.engine.enrich_process_details(entry)
        self.selected_proc = entry
        conf = int(entry.leak_r2 * 100)
        trend = f"{entry.leak_rate_mb_min:+.1f} MB/min ({conf}% steady)" + (" — Likely leak" if entry.is_leaking else "")
        handles = f"{entry.handles}" + (f" ({entry.handle_rate_min:+.0f}/min)" if entry.handle_rate_min else "")
        self.insp_title.config(text=entry.name)
        self.insp_meta.config(
            text=(
                f"{'System' if entry.is_system else 'App'}  •  PID {entry.pid} (parent {entry.ppid})\n"
                f"Group RAM: {entry.tree_ram_mb:.0f} MB  •  {entry.child_count} child app(s)\n"
                f"Running: {entry.uptime_str}  •  {entry.status}\n"
                f"RAM: {entry.ram_mb:.1f} MB  •  Trend: {trend}\n"
                f"Handles: {handles}  •  Threads: {entry.threads}\n"
                f"{entry.io_str}\n{entry.cmdline_str}"
            )
        )
        if self.current_page == "Control":
            self.refresh_control_page()

    def toggle_suspend_selected(self):
        if self.selected_proc:
            ok, msg = self.engine.suspend_or_resume(self.selected_proc.pid)
            self.status_lbl.config(text=msg)
            if not ok:
                messagebox.showwarning("Process Watchdog", msg)
            self.trigger_scan(schedule=False)

    def toggle_suspend_tree_selected(self):
        if self.selected_proc:
            ok, msg = self.engine.suspend_tree(self.selected_proc.pid)
            self.status_lbl.config(text=msg)
            if not ok:
                messagebox.showwarning("Process Watchdog", msg)
            self.trigger_scan(schedule=False)

    def set_selected_priority(self, level: str):
        if self.selected_proc:
            ok, msg = self.engine.set_priority(self.selected_proc.pid, level)
            self.status_lbl.config(text=msg)
            self._sync_speed_menus()

    def set_tree_priority(self, level: str):
        if self.selected_proc:
            ok, msg = self.engine.set_tree_priority(self.selected_proc.pid, level)
            self.status_lbl.config(text=msg)
            self._sync_speed_menus()

    def open_selected_folder(self):
        if self.selected_proc:
            ok, msg = open_file_folder(self.selected_proc.exe_path)
            self.status_lbl.config(text=msg)

    def whitelist_selected(self):
        if self.selected_proc:
            self.engine.add_to_whitelist(self.selected_proc.name)
            self.save_config_json()
            self.status_lbl.config(text=f"Always trusting '{self.selected_proc.name}'.")

    def stop_selected(self, include_children: bool):
        if not self.selected_proc:
            return
        p = self.selected_proc
        if not messagebox.askyesno("Force Close", f"Close {p.name} (PID {p.pid})?"):
            return
        ok, msg = self.engine.terminate_process(p.pid, include_children=include_children)
        self.status_lbl.config(text=msg)
        if not ok:
            messagebox.showwarning("Process Watchdog", msg)
        self.trigger_scan(schedule=False)

    def refresh_network_table(self):
        def _bg():
            rows = get_active_connections(limit=100)
            self.root.after(0, lambda: (setattr(self, "_all_connections", rows), self._render_network_table()))

        threading.Thread(target=_bg, daemon=True).start()

    def kill_connection_owner(self):
        sel = self.net_tree.selection()
        if sel and (row := self.conn_by_iid.get(sel[0])) and row.get("pid") and messagebox.askyesno("End App", f"Close {row.get('proc') or 'Unknown'} (PID {row['pid']})?"):
            _, msg = self.engine.terminate_process(row["pid"], include_children=False)
            self.status_lbl.config(text=msg)
            self.refresh_network_table()

    def refresh_storage_page(self):
        def _bg():
            info = get_disk_summary()
            startup = get_startup_entries()
            self.root.after(0, lambda: self._render_storage_page(info, startup))

        threading.Thread(target=_bg, daemon=True).start()

    def _render_storage_page(self, info, startup):
        self.disk_io_lbl.config(text=f"Total Read: {info['read_bytes']/(1024**3):.1f} GB  •  Total Write: {info['write_bytes']/(1024**3):.1f} GB")
        for w in self.drives_host.winfo_children():
            w.destroy()
        for d in info["drives"]:
            pct = float(d.get("pct") or 0.0)
            bar_color = THEME["red"] if pct >= 85 else (THEME["yellow"] if pct >= 70 else THEME["green"])
            card = tk.Frame(self.drives_host, bg=THEME["card"], highlightbackground=THEME["border"], highlightthickness=1, padx=12, pady=10)
            card.pack(fill="x", pady=(0, 8))
            top = tk.Frame(card, bg=THEME["card"])
            top.pack(fill="x")
            tk.Label(top, text=f"{d['mount']}  ({d['fstype']})", font=("Segoe UI", 9, "bold"), fg=THEME["text"], bg=THEME["card"]).pack(side="left")
            tk.Label(top, text=f"{pct:.0f}% used", font=("Segoe UI", 9, "bold"), fg=bar_color, bg=THEME["card"]).pack(side="right")
            track = tk.Canvas(card, bg=THEME["panel"], height=8, highlightthickness=0, bd=0)
            track.pack(fill="x", pady=(6, 6))
            track._last_w = 0
            mount = str(d["mount"])
            self._drive_cards[mount] = card
            self._bind_drive_click(card, mount)
            if mount.rstrip("\\/").upper() == self.selected_drive.upper():
                card.configure(highlightbackground=THEME["accent"], highlightthickness=2)

            def _redraw_track(ev, p=pct, c=bar_color, cv=track):
                if ev.width == cv._last_w:
                    return
                cv._last_w = ev.width
                cv.delete("all")
                cv.create_rectangle(0, 0, int(max(1, ev.width) * min(1.0, max(0.0, p / 100.0))), ev.height, fill=c, outline="")

            track.bind("<Configure>", _redraw_track)
            tk.Label(card, text=f"{d['free_gb']} GB free of {d['total_gb']} GB", font=("Segoe UI", 8), fg=THEME["muted"], bg=THEME["card"]).pack(anchor="w")
        self.startup_tree.delete(*self.startup_tree.get_children())
        self.startup_by_iid.clear()
        for idx, item in enumerate(startup):
            iid = str(idx)
            self.startup_by_iid[iid] = item
            self.startup_tree.insert("", "end", iid=iid, text=f" {item.get('name', 'Startup App')}", values=("Every User" if "HKLM" in str(item.get("scope", "")) else "This Account", item.get("command", "")))

    def remove_selected_startup(self):
        sel = self.startup_tree.selection()
        if sel and (item := self.startup_by_iid.get(sel[0])) and messagebox.askyesno("Remove Startup Entry", f"Stop '{item['name']}' from opening at sign-in?"):
            ok, msg = remove_startup_entry(item["hive"], item["subkey"], item["name"])
            self.status_lbl.config(text=msg)
            if not ok:
                messagebox.showwarning("Startup Manager", msg)
            self.refresh_storage_page()

    def _select_drive_card(self, mount: str):
        self.selected_drive = mount.rstrip("\\/")
        for m, card in self._drive_cards.items():
            active = m == mount
            try:
                card.configure(
                    highlightbackground=THEME["accent"] if active else THEME["border"],
                    highlightthickness=2 if active else 1,
                )
            except tk.TclError:
                pass
        self.status_lbl.config(text=f"Selected drive: {self.selected_drive}")

    def _bind_drive_click(self, widget, mount: str):
        widget.configure(cursor="hand2")
        widget.bind("<Button-1>", lambda _e, m=mount: self._select_drive_card(m), add="+")
        for child in widget.winfo_children():
            self._bind_drive_click(child, mount)

    def open_disk_cleanup(self, drive: str | None = None):
        target = (drive or self.selected_drive or "C:").strip().rstrip("\\/")
        if len(target) == 1 and target.isalpha():
            target = f"{target.upper()}:"
        try:
            subprocess.Popen(["cleanmgr.exe", "/d", target])
        except Exception as exc:
            self.status_lbl.config(text=f"Could not open Disk Cleanup: {exc}")

    def export_history(self):
        path = filedialog.asksaveasfilename(defaultextension=".csv", filetypes=[("CSV files", "*.csv")], initialfile="watchdog_alerts.csv")
        if not path:
            return

        def _bg():
            _, msg = self.engine.export_csv(path)
            self.root.after(0, lambda: self.status_lbl.config(text=msg))

        threading.Thread(target=_bg, daemon=True).start()

    def trigger_scan(self, schedule: bool = True):
        if schedule:
            if self._scan_job is not None:
                self.root.after_cancel(self._scan_job)
            self._scan_job = self.root.after(REFRESH_MS, self.trigger_scan)
        if self.paused or self.scanning:
            return
        self.scanning = True
        self._scan_seq += 1
        seq = self._scan_seq
        q, sort_by = self.search_var.get(), self.sort_var.get()
        inspect_pid = self.selected_proc.pid if self.selected_proc else None
        prev_io = self._prev_disk_io
        interval_sec = REFRESH_MS / 1000.0

        def _bg():
            raw_cpu = psutil.cpu_percent(interval=0.35)
            ram = psutil.virtual_memory().percent
            cur_io = psutil.disk_io_counters(perdisk=False)
            disk_mbs = (
                round(
                    max(0, (cur_io.read_bytes - prev_io.read_bytes) + (cur_io.write_bytes - prev_io.write_bytes))
                    / (1024 * 1024)
                    / max(interval_sec, 0.5),
                    2,
                )
                if cur_io and prev_io
                else 0.0
            )
            entries = self.engine.scan_processes(search=q, sort_by=sort_by, inspect_pid=inspect_pid)
            temp, temp_src = self.engine.read_temperature_c(cpu_pct=raw_cpu)
            fired = self.engine.enforce_policies(entries, temp_c=temp)
            self.root.after(0, lambda: self._on_scan_done(seq, raw_cpu, ram, disk_mbs, cur_io, temp, temp_src, entries, fired))

        threading.Thread(target=_bg, daemon=True).start()

    def _on_scan_done(self, seq, cpu, ram, disk_mbs, cur_io, temp, temp_src, entries, fired):
        if seq != self._scan_seq:
            return
        self.scanning = False
        payload = (cpu, ram, disk_mbs, cur_io, temp, temp_src, entries, fired)
        now = time.monotonic()
        if now < self._resizing_until or now < self._scrolling_until or self._switching_page:
            self._pending_scan_done = payload
            self.root.after(160, self._flush_after_resize)
            return
        self._apply_scan_done(*payload)

    def _apply_scan_done(self, cpu, ram, disk_mbs, cur_io, temp, temp_src, entries, fired):
        if cur_io is not None:
            self._prev_disk_io = cur_io
        self._cpu_hist.append(max(0.0, min(100.0, float(cpu))))
        smooth_cpu = sum(self._cpu_hist) / len(self._cpu_hist)
        if temp_src.startswith("Estimated"):
            temp = round(38.0 + (smooth_cpu * 0.47), 1)

        self._last_metrics = (smooth_cpu, ram, disk_mbs, temp, temp_src)
        self._last_entries = entries
        self.procs_by_pid = {e.pid: e for e in entries}

        self.m_cpu.set_value(f"{smooth_cpu:.1f}%", color=THEME["red"] if smooth_cpu > self.engine.max_cpu_pct else THEME["accent"], spark_val=smooth_cpu)
        self.m_ram.set_value(f"{ram:.1f}%", color=THEME["red"] if ram > 85 else THEME["yellow"], spark_val=ram)
        self.m_disk.set_value(f"{disk_mbs:.1f} MB/s", color=THEME["accent"], spark_val=disk_mbs)
        self.m_temp.set_value(f"{temp:.1f}°C", subtitle=temp_src, color=THEME["red"] if temp >= self.engine.max_temp_c else THEME["green"], spark_val=temp)
        self.m_freed.set_value(f"{self.engine.freed_ram_mb:.0f} MB", color=THEME["green"], spark_val=self.engine.freed_ram_mb)
        if self.tray_menu is not None:
            self.tray_menu.update_tooltip(f"Watchdog: CPU {smooth_cpu:.0f}% | RAM {ram:.0f}% | {temp:.0f}C")

        now = time.time()
        if not hasattr(self, "_ram_group_cooldowns"):
            self._ram_group_cooldowns = {}

        if fired:
            self._tray_alerts_since_hide += len(fired)
            latest = fired[0]
            is_tray = str(latest.category).upper() == "TRAY"
            self.status_lbl.config(text=f"[{latest.category}] {latest.name}: {latest.reason}")
            try:
                self.notifier.trigger(
                    latest.category,
                    f"{latest.name} — {latest.reason}",
                    urgent=not is_tray,
                    show_dialog=False,
                )
            except Exception as exc:
                _append_error_log("snapshot_error.log", "notifier.trigger", exc)
            if not self.banner.winfo_manager():
                self.banner.pack(fill="x", padx=24, pady=(8, 0))
            self._banner_mode = "background" if is_tray else "alert"
            self._apply_banner_palette()
            self.root.after_idle(self._apply_banner_palette)

            if latest.category == "LEAK" and (now - self._last_bundle_ts) >= 120.0:
                self._last_bundle_ts = now
                snap_entries, snap_temp, snap_src = list(entries), temp, temp_src
                threading.Thread(
                    target=lambda: export_diagnostic_bundle(self.engine, snap_entries, snap_temp, snap_src),
                    daemon=True,
                ).start()
        else:
            limit_mb = float(getattr(self.engine, "max_ram_mb", 0.0) or 0.0)
            wl = {str(x).lower() for x in getattr(self.engine, "whitelist", set())}
            rules = getattr(self.engine, "app_rules", {}) or {}
            target_q = str(getattr(self.engine, "target_filter", "") or "").strip().lower()
            ignore_sys = bool(getattr(self.engine, "stop_detecting_system_apps", False))

            groups = {}
            for e in (entries or []):
                raw_name = str(getattr(e, "name", "") or "").strip()
                name_l = raw_name.lower()
                if not name_l or name_l in wl:
                    continue
                if ignore_sys and bool(getattr(e, "is_system", False)):
                    continue
                if target_q and target_q not in name_l:
                    continue
                key = str(getattr(e, "exe_path", "") or raw_name).strip().lower()
                g = groups.setdefault(key, {"name": raw_name, "name_l": name_l, "ram": 0.0, "pids": 0})
                g["ram"] += float(getattr(e, "ram_mb", 0.0) or 0.0)
                g["pids"] += 1

            hit = None
            for key, g in sorted(groups.items(), key=lambda kv: kv[1]["ram"], reverse=True):
                rule = rules.get(g["name_l"])
                eff_limit = float(rule.max_ram_mb) if (rule is not None and getattr(rule, "max_ram_mb", None) is not None) else limit_mb
                if eff_limit > 0 and g["ram"] >= eff_limit:
                    if (now - self._ram_group_cooldowns.get(key, 0.0)) >= 60.0:
                        self._ram_group_cooldowns[key] = now
                        hit = (g, eff_limit)
                        break

            if hit:
                g, eff_limit = hit
                label = f"{g['name']} ({g['pids']} procs)" if g["pids"] > 1 else g["name"]
                reason = f"Group RAM {g['ram']:.0f} MB >= {eff_limit:.0f} MB limit"
                self.status_lbl.config(text=f"[RESOURCE] {label}: {reason}")
                try:
                    self.notifier.trigger("RESOURCE", f"{label} — {reason}", urgent=True, show_dialog=False)
                except Exception as exc:
                    _append_error_log("snapshot_error.log", "notifier.trigger.group_ram", exc)
                if not self.banner.winfo_manager():
                    self.banner.pack(fill="x", padx=24, pady=(8, 0))
                self._banner_mode = "alert"
                self._apply_banner_palette()
                self.root.after_idle(self._apply_banner_palette)
            elif getattr(self, "_banner_mode", "alert") == "background":
                self._apply_banner_palette()

        if self.engine.baseline_procs and not fired:
            new_apps, drifted = self.engine.baseline_drift(entries)
            if new_apps or drifted:
                self.status_lbl.config(text=f"Since baseline ({self.engine.baseline_ts}): +{len(new_apps)} new app(s), {len(drifted)} spiked.")

        if self.current_page == "Watchdog":
            self._render_process_table()
        elif self.current_page == "Leaks":
            self.refresh_leaks_page()
        elif self.current_page == "Control":
            self._reload_control_proc_list()

def run_headless(interval_sec: float = 5.0, cycles: int = 0):
    engine = WatchdogEngine()
    i = 0
    while True:
        cpu = psutil.cpu_percent(interval=0.35)
        temp, _ = engine.read_temperature_c(cpu_pct=cpu)
        entries = engine.scan_processes()
        fired = engine.enforce_policies(entries, temp_c=temp)
        print(f"[headless] cpu={cpu:.1f}% temp={temp:.1f}C procs={len(entries)} alerts={len(fired)}", flush=True)
        i += 1
        if cycles and i >= cycles:
            break
        time.sleep(max(0.5, interval_sec))


if __name__ == "__main__":
    parser = argparse.ArgumentParser(add_help=False)
    parser.add_argument("--headless", action="store_true")
    parser.add_argument("--interval", type=float, default=5.0)
    parser.add_argument("--cycles", type=int, default=0)
    args, _ = parser.parse_known_args()
    if args.headless:
        run_headless(interval_sec=args.interval, cycles=args.cycles)
    else:
        root = tk.Tk()
        ProcessWatchdogWorkbench(root)
        root.mainloop()