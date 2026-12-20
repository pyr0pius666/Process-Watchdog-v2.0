import ctypes
import io
import math
import os
import struct
import tempfile
import threading
import tkinter as tk
from tkinter import ttk
import wave
from PIL import Image, ImageTk, ImageDraw

try:
    import winsound
    _WINSOUND = True
except Exception:
    _WINSOUND = False

try:
    import win32gui
    import win32ui
    import win32con
    _WIN32 = True
except Exception:
    _WIN32 = False

THEME = {
    "bg": "#0B0E14",
    "sidebar": "#111622",
    "panel": "#161C2B",
    "card": "#1E2638",
    "border": "#2B364E",
    "text": "#F8FAFC",
    "muted": "#94A3B8",
    "accent": "#38BDF8",
    "accent_hover": "#0284C7",
    "accent_soft": "#172E47",
    "green": "#22C55E",
    "yellow": "#FACC15",
    "red": "#F43F5E",
    "banner_bg": "#7F1D1D",
    "banner_fg": "#FEF2F2",
}


def _hex_to_colorref(hex_color: str) -> int:
    h = hex_color.lstrip("#")
    r = int(h[0:2], 16)
    g = int(h[2:4], 16)
    b = int(h[4:6], 16)
    return (b << 16) | (g << 8) | r


def render_watchdog_dog_image(size: int = 64) -> Image.Image:
    img = Image.new("RGBA", (size, size), (0, 0, 0, 0))
    draw = ImageDraw.Draw(img)
    s = size / 64.0

    def p(x, y):
        return (x * s, y * s)

    draw.rounded_rectangle(
        (2 * s, 2 * s, 62 * s, 62 * s),
        radius=14 * s,
        fill="#111622",
        outline="#38BDF8",
        width=max(1, int(2 * s)),
    )
    draw.polygon([p(15, 29), p(21, 10), p(30, 23)], fill="#38BDF8")
    draw.polygon([p(49, 29), p(43, 10), p(34, 23)], fill="#38BDF8")
    draw.polygon([p(18, 26), p(22, 15), p(27, 23)], fill="#0EA5E9")
    draw.polygon([p(46, 26), p(42, 15), p(37, 23)], fill="#0EA5E9")
    draw.polygon([p(14, 28), p(32, 19), p(50, 28), p(46, 44), p(32, 54), p(18, 44)], fill="#F8FAFC")
    draw.polygon([p(22, 33), p(29, 35), p(25, 39)], fill="#0B0E14")
    draw.polygon([p(42, 33), p(35, 35), p(39, 39)], fill="#0B0E14")
    draw.ellipse((23 * s, 34 * s, 27 * s, 38 * s), fill="#38BDF8")
    draw.ellipse((37 * s, 34 * s, 41 * s, 38 * s), fill="#38BDF8")
    draw.polygon([p(28, 43), p(36, 43), p(32, 49)], fill="#0B0E14")
    draw.rounded_rectangle((20 * s, 49 * s, 44 * s, 55 * s), radius=3 * s, fill="#38BDF8")
    draw.ellipse((30 * s, 50 * s, 34 * s, 54 * s), fill="#FACC15")
    return img


def apply_dark_titlebar_and_logo(root: tk.Tk):
    icon_path = None
    try:
        sizes = [16, 24, 32, 48, 64]
        frames = [render_watchdog_dog_image(sz) for sz in sizes]
        fd, icon_path = tempfile.mkstemp(prefix="watchdog_dog_", suffix=".ico")
        os.close(fd)
        frames[0].save(icon_path, format="ICO", sizes=[(sz, sz) for sz in sizes], append_images=frames[1:])
        root.iconbitmap(default=icon_path)
    except Exception:
        pass
    finally:
        if icon_path and os.path.exists(icon_path):
            def _cleanup():
                try:
                    os.remove(icon_path)
                except Exception:
                    pass
            root.after(2500, _cleanup)

    if os.name == "nt":
        try:
            hwnd = ctypes.windll.user32.GetParent(root.winfo_id()) or root.winfo_id()
            dwmapi = ctypes.windll.dwmapi
            dark_on = ctypes.c_int(1)
            caption_col = ctypes.c_int(_hex_to_colorref(THEME["sidebar"]))
            text_col = ctypes.c_int(_hex_to_colorref(THEME["text"]))
            border_col = ctypes.c_int(_hex_to_colorref(THEME["border"]))
            for attr, val in ((20, dark_on), (19, dark_on), (35, caption_col), (36, text_col), (34, border_col)):
                dwmapi.DwmSetWindowAttribute(ctypes.c_void_p(hwnd), ctypes.c_uint(attr), ctypes.byref(val), ctypes.sizeof(val))
        except Exception:
            pass


def apply_dark_style(root: tk.Tk):
    root.configure(bg=THEME["bg"])
    root.option_add("*TCombobox*Listbox.background", THEME["card"])
    root.option_add("*TCombobox*Listbox.foreground", THEME["text"])
    root.option_add("*TCombobox*Listbox.selectBackground", THEME["accent_soft"])
    root.option_add("*TCombobox*Listbox.selectForeground", "#FFFFFF")

    style = ttk.Style(root)
    style.theme_use("clam")

    style.configure("Watchdog.Treeview", background=THEME["panel"], foreground=THEME["text"], fieldbackground=THEME["panel"], rowheight=32, borderwidth=0, relief="flat", font=("Segoe UI", 10))
    style.configure("Watchdog.Treeview.Heading", background=THEME["card"], foreground=THEME["text"], borderwidth=0, relief="flat", font=("Segoe UI", 9, "bold"), padding=(12, 8))
    style.map("Watchdog.Treeview", background=[("selected", THEME["accent_soft"])], foreground=[("selected", "#FFFFFF")])
    style.configure("TCombobox", fieldbackground=THEME["card"], background=THEME["card"], foreground=THEME["text"], arrowcolor=THEME["text"], bordercolor=THEME["border"], lightcolor=THEME["card"], darkcolor=THEME["card"], borderwidth=1, relief="flat", padding=(6, 4))
    style.map(
        "TCombobox",
        fieldbackground=[("readonly", THEME["card"]), ("disabled", THEME["panel"]), ("focus", THEME["card"])],
        background=[("readonly", THEME["card"]), ("active", THEME["border"]), ("pressed", THEME["accent_soft"])],
        foreground=[("readonly", THEME["text"]), ("disabled", THEME["muted"])],
        selectbackground=[("readonly", THEME["card"])],
        selectforeground=[("readonly", THEME["text"])],
        bordercolor=[("focus", THEME["accent"]), ("!focus", THEME["border"])],
    )
    style.configure("Vertical.TScrollbar", background=THEME["card"], troughcolor=THEME["panel"], borderwidth=0, arrowcolor=THEME["muted"])
    style.configure("Horizontal.TScrollbar", background=THEME["card"], troughcolor=THEME["panel"], borderwidth=0, arrowcolor=THEME["muted"])


class SparklineChart(tk.Canvas):
    def __init__(self, parent, line_color: str, max_val: float = 100.0, height: int = 34):
        super().__init__(parent, bg=THEME["panel"], highlightthickness=0, bd=0, height=height)
        self.line_color = line_color
        self.max_val = max(1.0, float(max_val))
        self.history = [0.0] * 30
        self._last_size = (0, 0)
        self._line_id = None
        self.bind("<Configure>", self._on_configure)

    def _on_configure(self, event):
        sz = (event.width, event.height)
        if sz != self._last_size:
            self._last_size = sz
            self.redraw()

    def push(self, val: float):
        clamped = max(0.0, float(val))
        if clamped > self.max_val:
            self.max_val = clamped * 1.25
        self.history.append(clamped)
        self.history = self.history[-30:]
        self.redraw()

    def redraw(self):
        w = max(self.winfo_width(), 30)
        h = max(self.winfo_height(), 18)
        pad_y = 3
        usable_h = max(1, h - pad_y * 2)
        n = len(self.history)
        if n < 2:
            return
        step_x = w / (n - 1)
        denom = max(1.0, self.max_val)
        coords = []
        for idx, v in enumerate(self.history):
            coords.append(idx * step_x)
            coords.append(pad_y + usable_h - (min(1.0, max(0.0, v / denom)) * usable_h))
        if self._line_id is None:
            self._line_id = self.create_line(coords, fill=self.line_color, width=2, smooth=False)
        else:
            self.coords(self._line_id, *coords)


class MetricCard(tk.Frame):
    def __init__(self, parent, title: str, value: str, subtitle: str, accent_color: str, spark_max: float = 100.0):
        super().__init__(parent, bg=THEME["panel"], highlightbackground=THEME["border"], highlightthickness=1, padx=12, pady=10)
        self.accent_color = accent_color
        self._last_value = value
        self._last_sub = subtitle
        self._last_color = accent_color
        top = tk.Frame(self, bg=THEME["panel"])
        top.pack(fill="x")
        tk.Frame(top, bg=accent_color, width=4, height=13).pack(side="left", padx=(0, 7))
        tk.Label(top, text=title.upper(), font=("Segoe UI", 8, "bold"), fg=THEME["muted"], bg=THEME["panel"]).pack(side="left")
        self.value_lbl = tk.Label(self, text=value, font=("Segoe UI", 18, "bold"), fg=accent_color, bg=THEME["panel"])
        self.value_lbl.pack(anchor="w", pady=(4, 1))
        self.sub_lbl = tk.Label(self, text=subtitle, font=("Segoe UI", 8), fg=THEME["muted"], bg=THEME["panel"])
        self.sub_lbl.pack(anchor="w")
        self.spark = SparklineChart(self, line_color=accent_color, max_val=spark_max, height=32)
        self.spark.pack(fill="x", pady=(6, 0))

    def set_value(self, value: str, subtitle: str = None, color: str = None, spark_val: float = None):
        fg = color or self.accent_color
        if value != self._last_value or fg != self._last_color:
            self.value_lbl.config(text=value, fg=fg)
            self._last_value = value
            self._last_color = fg
        if subtitle is not None and subtitle != self._last_sub:
            self.sub_lbl.config(text=subtitle)
            self._last_sub = subtitle
        if spark_val is not None:
            self.spark.push(spark_val)


class IconCache:
    def __init__(self):
        self._cache = {}
        self._badges = {
            "sys": self._make_badge((100, 116, 139, 255), "S"),
            "py": self._make_badge((56, 189, 248, 255), "P"),
            "app": self._make_badge((34, 197, 94, 255), "A"),
        }

    def _make_badge(self, rgba, letter: str) -> ImageTk.PhotoImage:
        img = Image.new("RGBA", (18, 18), (0, 0, 0, 0))
        draw = ImageDraw.Draw(img)
        draw.rounded_rectangle((1, 1, 17, 17), radius=4, fill=rgba)
        draw.text((6, 2), letter, fill=(255, 255, 255, 255))
        return ImageTk.PhotoImage(img)

    def get(self, exe_path: str, proc_name: str = "") -> ImageTk.PhotoImage:
        low_name = (proc_name or "").lower()
        if not exe_path or not _WIN32 or exe_path.startswith("\\\\"):
            if "python" in low_name:
                return self._badges["py"]
            if low_name in ("svchost.exe", "system", "csrss.exe", "services.exe", "lsass.exe", "wininit.exe"):
                return self._badges["sys"]
            return self._badges["app"]
        key = exe_path.lower()
        if key in self._cache:
            return self._cache[key]
        try:
            large, small = win32gui.ExtractIconEx(exe_path, 0)
            hicon = small[0] if small else (large[0] if large else None)
            for h in (large + small):
                if h and h != hicon:
                    win32gui.DestroyIcon(h)
            if not hicon:
                self._cache[key] = self._badges["app"]
                return self._badges["app"]
            hdc = win32gui.GetDC(0)
            mem_dc = win32ui.CreateDCFromHandle(hdc)
            bmp = win32ui.CreateBitmap()
            bmp.CreateCompatibleBitmap(mem_dc, 16, 16)
            draw_dc = mem_dc.CreateCompatibleDC()
            draw_dc.SelectObject(bmp)
            draw_dc.FillSolidRect((0, 0, 16, 16), 0x2B1C16)
            win32gui.DrawIconEx(draw_dc.GetSafeHdc(), 0, 0, hicon, 16, 16, 0, None, win32con.DI_NORMAL)
            info = bmp.GetInfo()
            bits = bmp.GetBitmapBits(True)
            img = Image.frombuffer("RGBA", (info["bmWidth"], info["bmHeight"]), bits, "raw", "BGRA", 0, 1)
            photo = ImageTk.PhotoImage(img)
            draw_dc.DeleteDC()
            mem_dc.DeleteDC()
            win32gui.ReleaseDC(0, hdc)
            win32gui.DestroyIcon(hicon)
            self._cache[key] = photo
            return photo
        except Exception:
            self._cache[key] = self._badges["app"]
            return self._badges["app"]


def _build_wav_chime_bytes(urgent: bool = False) -> bytes:
    sample_rate = 22050
    notes = [(1046.5, 0.14), (1318.5, 0.18)] if not urgent else [(1174.66, 0.14), (1567.98, 0.16), (1567.98, 0.22)]
    buf = io.BytesIO()
    with wave.open(buf, "wb") as wav_file:
        wav_file.setnchannels(1)
        wav_file.setsampwidth(2)
        wav_file.setframerate(sample_rate)
        frames = bytearray()
        for freq, duration in notes:
            total_samples = int(sample_rate * duration)
            for i in range(total_samples):
                t = i / sample_rate
                env = min(1.0, i / 120.0, (total_samples - i) / 120.0)
                sample = int(0.45 * 32767 * env * math.sin(2.0 * math.pi * freq * t))
                frames.extend(struct.pack("<h", sample))
        wav_file.writeframes(bytes(frames))
    return buf.getvalue()


class AlertNotifier:
    def __init__(self, root: tk.Tk, banner_frame: tk.Frame, banner_label: tk.Label, dismiss_btn: tk.Widget = None):
        self.root = root
        self.banner_frame = banner_frame
        self.banner_label = banner_label
        self.dismiss_btn = dismiss_btn
        self.sound_enabled = True
        self.visual_enabled = True
        self._visible = False
        self._anim_job = None
        self._normal_wav = _build_wav_chime_bytes(urgent=False)
        self._urgent_wav = _build_wav_chime_bytes(urgent=True)

    def _cancel_anim(self):
        if self._anim_job is not None:
            try:
                self.root.after_cancel(self._anim_job)
            except Exception:
                pass
            self._anim_job = None

    def _step_slide(self, y_pos: int, target_y: int):
        self._anim_job = None
        if not self._visible:
            return
        if y_pos >= target_y:
            self.banner_frame.place_configure(y=target_y)
            return
        next_y = min(target_y, y_pos + 14)
        self.banner_frame.place_configure(y=next_y)
        self._anim_job = self.root.after(12, lambda: self._step_slide(next_y, target_y))

    def hide(self):
        self._cancel_anim()
        self._visible = False
        self.banner_label.config(text="")
        if self.dismiss_btn is not None:
            self.dismiss_btn.place_forget()
        self.banner_frame.place_forget()

    def play_sound(self, urgent: bool = False):
        if not self.sound_enabled:
            return
        wav_bytes = self._urgent_wav if urgent else self._normal_wav

        def _worker():
            played = False
            if _WINSOUND:
                try:
                    winsound.PlaySound(wav_bytes, winsound.SND_MEMORY | winsound.SND_ASYNC)
                    played = True
                except Exception:
                    try:
                        winsound.MessageBeep(winsound.MB_ICONEXCLAMATION)
                        played = True
                    except Exception:
                        played = False
            if not played:
                try:
                    self.root.after(0, self.root.bell)
                except Exception:
                    pass

        threading.Thread(target=_worker, daemon=True).start()

    def trigger(self, title: str, message: str, urgent: bool = False, show_dialog: bool = False):
        self.play_sound(urgent=urgent)
        if self.visual_enabled:
            text = f"  ALERT [{title.upper()}]: {message}"
            if self.banner_label.cget("text") != text:
                self.banner_label.config(text=text)
            if not self._visible:
                self._cancel_anim()
                self._visible = True
                self.banner_frame.place(
                    x=24,
                    y=-38,
                    relwidth=1.0,
                    width=-48,
                    height=38,
                    bordermode="inside",
                )
                self.banner_frame.tkraise()
                self.root.after_idle(self.banner_frame.tkraise)
                if self.dismiss_btn is not None:
                    self.dismiss_btn.place(relx=1.0, rely=0.5, x=-10, anchor="e")
                    self.dismiss_btn.tkraise()
                self._anim_job = self.root.after(12, lambda: self._step_slide(-38, 6))
            if show_dialog:
                from tkinter import messagebox
                messagebox.showwarning(f"Process Watchdog — {title}", message)

class TrayController:
    def __init__(self, on_show, on_boost, on_quit):
        self.on_show = on_show
        self.on_boost = on_boost
        self.on_quit = on_quit
        self._icon = None
        self._thread = None
        self.available = False
        try:
            import pystray  # type: ignore
            self._pystray = pystray
            self.available = True
        except Exception:
            self._pystray = None

    def start(self, title: str = "Process Watchdog"):
        if not self.available or self._icon is not None:
            return
        img = render_watchdog_dog_image(64)
        menu = self._pystray.Menu(
            self._pystray.MenuItem("Open Watchdog", lambda _i, _m: self.on_show(), default=True),
            self._pystray.MenuItem("Boost RAM Now", lambda _i, _m: self.on_boost()),
            self._pystray.Menu.SEPARATOR,
            self._pystray.MenuItem("Exit", lambda _i, _m: self.on_quit()),
        )
        self._icon = self._pystray.Icon("ProcessWatchdog", img, title, menu)
        self._thread = threading.Thread(target=self._icon.run, daemon=True)
        self._thread.start()

    def update_tooltip(self, text: str):
        if self._icon is not None:
            try:
                self._icon.title = text[:127]
            except Exception:
                pass

    def stop(self):
        if self._icon is not None:
            try:
                self._icon.stop()
            except Exception:
                pass
            self._icon = None