import ctypes
from ctypes import wintypes
import os
import sys
import threading
import traceback
from pathlib import Path
from typing import Any, Callable, Optional
from PIL import Image

IS_WIN = sys.platform == "win32"

if IS_WIN:
    user32 = ctypes.windll.user32
    shell32 = ctypes.windll.shell32
    gdi32 = ctypes.windll.gdi32
    kernel32 = ctypes.windll.kernel32

    WM_USER = 0x0400
    WM_TRAYICON = WM_USER + 20
    WM_DESTROY = 0x0002
    WM_COMMAND = 0x0111
    WM_LBUTTONDBLCLK = 0x0203
    WM_RBUTTONUP = 0x0205
    WM_CONTEXTMENU = 0x007B

    NIM_ADD = 0x00000000
    NIM_MODIFY = 0x00000001
    NIM_DELETE = 0x00000002
    NIM_SETVERSION = 0x00000004

    NIF_MESSAGE = 0x00000001
    NIF_ICON = 0x00000002
    NIF_TIP = 0x00000004

    MF_STRING = 0x00000000
    MF_SEPARATOR = 0x00000800
    MF_CHECKED = 0x00000008
    MF_POPUP = 0x00000010

    TPM_LEFTALIGN = 0x0000
    TPM_BOTTOMALIGN = 0x0020
    TPM_RETURNCMD = 0x0100
    TPM_RIGHTBUTTON = 0x0002

    IMAGE_ICON = 1
    LR_LOADFROMFILE = 0x0010
    CW_USEDEFAULT = 0x80000000

    WNDPROC = ctypes.WINFUNCTYPE(wintypes.LPARAM, wintypes.HWND, wintypes.UINT, wintypes.WPARAM, wintypes.LPARAM)

    class NOTIFYICONDATAW(ctypes.Structure):
        _fields_ = [
            ("cbSize", wintypes.DWORD),
            ("hWnd", wintypes.HWND),
            ("uID", wintypes.UINT),
            ("uFlags", wintypes.UINT),
            ("uCallbackMessage", wintypes.UINT),
            ("hIcon", wintypes.HICON),
            ("szTip", wintypes.WCHAR * 128),
            ("dwState", wintypes.DWORD),
            ("dwStateMask", wintypes.DWORD),
            ("szInfo", wintypes.WCHAR * 256),
            ("uTimeoutOrVersion", wintypes.UINT),
            ("szInfoTitle", wintypes.WCHAR * 64),
            ("dwInfoFlags", wintypes.DWORD),
            ("guidItem", ctypes.c_byte * 16),
            ("hBalloonIcon", wintypes.HICON),
        ]

    class POINT(ctypes.Structure):
        _fields_ = [("x", ctypes.c_long), ("y", ctypes.c_long)]

    class WNDCLASSW(ctypes.Structure):
        _fields_ = [
            ("style", wintypes.UINT),
            ("lpfnWndProc", WNDPROC),
            ("cbClsExtra", ctypes.c_int),
            ("cbWndExtra", ctypes.c_int),
            ("hInstance", wintypes.HINSTANCE),
            ("hIcon", wintypes.HICON),
            ("hCursor", wintypes.HCURSOR),
            ("hbrBackground", wintypes.HBRUSH),
            ("lpszMenuName", wintypes.LPCWSTR),
            ("lpszClassName", wintypes.LPCWSTR),
        ]

    class ICONINFO(ctypes.Structure):
        _fields_ = [
            ("fIcon", wintypes.BOOL),
            ("xHotspot", wintypes.DWORD),
            ("yHotspot", wintypes.DWORD),
            ("hbmMask", wintypes.HBITMAP),
            ("hbmColor", wintypes.HBITMAP),
        ]

    class BITMAPINFOHEADER(ctypes.Structure):
        _fields_ = [
            ("biSize", wintypes.DWORD),
            ("biWidth", ctypes.c_long),
            ("biHeight", ctypes.c_long),
            ("biPlanes", wintypes.WORD),
            ("biBitCount", wintypes.WORD),
            ("biCompression", wintypes.DWORD),
            ("biSizeImage", wintypes.DWORD),
            ("biXPelsPerMeter", ctypes.c_long),
            ("biYPelsPerMeter", ctypes.c_long),
            ("biClrUsed", wintypes.DWORD),
            ("biClrImportant", wintypes.DWORD),
        ]

    class BITMAPINFO(ctypes.Structure):
        _fields_ = [("bmiHeader", BITMAPINFOHEADER), ("bmiColors", wintypes.DWORD * 3)]

    shell32.Shell_NotifyIconW.argtypes = [wintypes.DWORD, ctypes.POINTER(NOTIFYICONDATAW)]
    shell32.Shell_NotifyIconW.restype = wintypes.BOOL
    user32.DefWindowProcW.argtypes = [wintypes.HWND, wintypes.UINT, wintypes.WPARAM, wintypes.LPARAM]
    user32.DefWindowProcW.restype = wintypes.LPARAM


def _pil_to_hicon(image: Image.Image) -> Optional[Any]:
    if not IS_WIN or image is None:
        return None
    try:
        rgba = image.convert("RGBA").resize((32, 32), Image.Resampling.LANCZOS)
        w, h = rgba.size
        # Convert RGBA -> BGRA bottom-up for DIB
        raw = bytearray()
        for y in range(h - 1, -1, -1):
            for x in range(w):
                r, g, b, a = rgba.getpixel((x, y))
                raw.extend((b, g, r, a))

        hdc = user32.GetDC(None)
        bmi = BITMAPINFO()
        bmi.bmiHeader.biSize = ctypes.sizeof(BITMAPINFOHEADER)
        bmi.bmiHeader.biWidth = w
        bmi.bmiHeader.biHeight = h
        bmi.bmiHeader.biPlanes = 1
        bmi.bmiHeader.biBitCount = 32
        bmi.bmiHeader.biCompression = 0

        bits = ctypes.c_void_p()
        hbm_color = gdi32.CreateDIBSection(hdc, ctypes.byref(bmi), 0, ctypes.byref(bits), None, 0)
        if not hbm_color or not bits.value:
            user32.ReleaseDC(None, hdc)
            return None
        ctypes.memmove(bits.value, bytes(raw), len(raw))

        hbm_mask = gdi32.CreateBitmap(w, h, 1, 1, None)
        user32.ReleaseDC(None, hdc)

        info = ICONINFO(True, 0, 0, hbm_mask, hbm_color)
        hicon = user32.CreateIconIndirect(ctypes.byref(info))
        gdi32.DeleteObject(hbm_color)
        gdi32.DeleteObject(hbm_mask)
        return hicon or None
    except Exception:
        return None


class WatchdogTrayMenu:
    def __init__(
        self,
        icon_image: Image.Image,
        on_open: Callable[[], None],
        on_toggle_guard: Callable[[], None],
        on_apply_preset: Callable[[str], None],
        on_open_tab: Callable[[str], None],
        on_boost_ram: Callable[[], None],
        on_toggle_topmost: Callable[[], None],
        on_save_report: Callable[[], None],
        on_exit: Callable[[], None],
        is_paused: Callable[[], bool],
        is_topmost: Callable[[], bool],
        get_preset: Callable[[], str],
    ):
        self._icon_image = icon_image
        self._on_open = on_open
        self._on_toggle_guard = on_toggle_guard
        self._on_apply_preset = on_apply_preset
        self._on_open_tab = on_open_tab
        self._on_boost_ram = on_boost_ram
        self._on_toggle_topmost = on_toggle_topmost
        self._on_save_report = on_save_report
        self._on_exit = on_exit
        self._is_paused = is_paused
        self._is_topmost = is_topmost
        self._get_preset = get_preset

        self._lock = threading.Lock()
        self._thread: Optional[threading.Thread] = None
        self._running = False
        self._stopping = False
        self._hwnd: Optional[int] = None
        self._hicon: Optional[int] = None
        self._wndproc_ref: Optional[Any] = None
        self._tooltip = "Process Watchdog"
        self._ready_event = threading.Event()

    @property
    def available(self) -> bool:
        return bool(IS_WIN and self._running and self._hwnd)

    def start(self, title: str = "Process Watchdog") -> None:
        if not IS_WIN:
            return
        with self._lock:
            if self._thread is not None and self._thread.is_alive():
                return
            self._stopping = False
            self._tooltip = str(title)[:127]
            self._ready_event.clear()
            self._thread = threading.Thread(target=self._msg_loop, daemon=True)
            self._thread.start()
        self._ready_event.wait(timeout=1.5)

    def _make_nid(self, hwnd: int, flags: int) -> NOTIFYICONDATAW:
        nid = NOTIFYICONDATAW()
        nid.cbSize = ctypes.sizeof(NOTIFYICONDATAW)
        nid.hWnd = hwnd
        nid.uID = 1
        nid.uFlags = flags
        nid.uCallbackMessage = WM_TRAYICON
        if self._hicon:
            nid.hIcon = self._hicon
        nid.szTip = self._tooltip[:127]
        return nid

    def _show_context_menu(self, hwnd: int) -> None:
        hmenu = user32.CreatePopupMenu()
        if not hmenu:
            return
        cmd_map: dict[int, Callable[[], None]] = {}
        next_id = 100

        def add_cmd(label: str, cb: Callable[[], None], checked: bool = False):
            nonlocal next_id
            cmd_id = next_id
            next_id += 1
            flags = MF_STRING | (MF_CHECKED if checked else 0)
            user32.AppendMenuW(hmenu, flags, cmd_id, label)
            cmd_map[cmd_id] = cb

        add_cmd("Open", self._on_open)
        add_cmd("Resume Guard" if self._is_paused() else "Pause Guard", self._on_toggle_guard)
        user32.AppendMenuW(hmenu, MF_SEPARATOR, 0, None)

        preset_menu = user32.CreatePopupMenu()
        cur_preset = self._get_preset()
        for preset in ("Balanced", "Strict Guard", "Gaming Mode", "Low Overhead"):
            cmd_id = next_id
            next_id += 1
            user32.AppendMenuW(preset_menu, MF_STRING | (MF_CHECKED if preset == cur_preset else 0), cmd_id, preset)
            cmd_map[cmd_id] = lambda p=preset: self._on_apply_preset(p)
        user32.AppendMenuW(hmenu, MF_POPUP, preset_menu, "Guard Preset")

        tab_menu = user32.CreatePopupMenu()
        for key, label in (
            ("Watchdog", "Processes & Guard"),
            ("Control", "Process Control"),
            ("Leaks", "Memory Growth"),
            ("Network", "Network & Ports"),
            ("Storage", "Disk & Startup"),
            ("History", "Alert Log & Export"),
        ):
            cmd_id = next_id
            next_id += 1
            user32.AppendMenuW(tab_menu, MF_STRING, cmd_id, label)
            cmd_map[cmd_id] = lambda k=key: self._on_open_tab(k)
        user32.AppendMenuW(hmenu, MF_POPUP, tab_menu, "Quick View")

        add_cmd("Free RAM Now", self._on_boost_ram)
        add_cmd("Save Report ZIP", self._on_save_report)
        user32.AppendMenuW(hmenu, MF_SEPARATOR, 0, None)
        add_cmd("Always On Top", self._on_toggle_topmost, checked=bool(self._is_topmost()))
        user32.AppendMenuW(hmenu, MF_SEPARATOR, 0, None)
        add_cmd("Exit", self._on_exit)

        pt = POINT()
        user32.GetCursorPos(ctypes.byref(pt))
        user32.SetForegroundWindow(hwnd)
        chosen = user32.TrackPopupMenu(
            hmenu,
            TPM_LEFTALIGN | TPM_BOTTOMALIGN | TPM_RIGHTBUTTON | TPM_RETURNCMD,
            pt.x,
            pt.y,
            0,
            hwnd,
            None,
        )
        user32.PostMessageW(hwnd, 0, 0, 0)
        user32.DestroyMenu(hmenu)

        if chosen in cmd_map:
            cmd_map[chosen]()

    def _msg_loop(self) -> None:
        try:
            hinst = kernel32.GetModuleHandleW(None)
            cls_name = f"ProcessWatchdogTray_{os.getpid()}"

            def wnd_proc(hwnd, msg, wparam, lparam):
                if msg == WM_TRAYICON:
                    if lparam in (WM_RBUTTONUP, WM_CONTEXTMENU):
                        self._show_context_menu(hwnd)
                        return 0
                    if lparam == WM_LBUTTONDBLCLK:
                        self._on_open()
                        return 0
                elif msg == WM_DESTROY:
                    user32.PostQuitMessage(0)
                    return 0
                return user32.DefWindowProcW(hwnd, msg, wparam, lparam)

            self._wndproc_ref = WNDPROC(wnd_proc)
            wc = WNDCLASSW()
            wc.lpfnWndProc = self._wndproc_ref
            wc.hInstance = hinst
            wc.lpszClassName = cls_name
            user32.RegisterClassW(ctypes.byref(wc))

            hwnd = user32.CreateWindowExW(
                0, cls_name, "ProcessWatchdogTray", 0,
                CW_USEDEFAULT, CW_USEDEFAULT, 0, 0,
                None, None, hinst, None,
            )
            if not hwnd:
                raise OSError(f"CreateWindowExW failed: {ctypes.GetLastError()}")

            self._hwnd = hwnd
            self._hicon = _pil_to_hicon(self._icon_image) or user32.LoadIconW(None, 32512)
            nid = self._make_nid(hwnd, NIF_MESSAGE | NIF_ICON | NIF_TIP)
            if not shell32.Shell_NotifyIconW(NIM_ADD, ctypes.byref(nid)):
                raise OSError(f"Shell_NotifyIconW(NIM_ADD) failed: {ctypes.GetLastError()}")

            with self._lock:
                self._running = True
            self._ready_event.set()

            msg = wintypes.MSG()
            while user32.GetMessageW(ctypes.byref(msg), None, 0, 0) > 0:
                user32.TranslateMessage(ctypes.byref(msg))
                user32.DispatchMessageW(ctypes.byref(msg))
        except Exception:
            try:
                Path("tray_error.log").write_text(traceback.format_exc(), encoding="utf-8")
            except Exception:
                pass
            self._ready_event.set()
        finally:
            with self._lock:
                self._running = False
                hwnd = self._hwnd
                hicon = self._hicon
                self._hwnd = None
                self._hicon = None
            if hwnd:
                try:
                    nid = self._make_nid(hwnd, NIF_MESSAGE)
                    shell32.Shell_NotifyIconW(NIM_DELETE, ctypes.byref(nid))
                    user32.DestroyWindow(hwnd)
                except Exception:
                    pass
            if hicon:
                try:
                    user32.DestroyIcon(hicon)
                except Exception:
                    pass

    def update_tooltip(self, text: str) -> None:
        self._tooltip = str(text)[:127]
        hwnd = self._hwnd
        if IS_WIN and hwnd and self._running:
            try:
                nid = self._make_nid(hwnd, NIF_TIP)
                shell32.Shell_NotifyIconW(NIM_MODIFY, ctypes.byref(nid))
            except Exception:
                pass

    def refresh_menu(self) -> None:
        return

    def stop(self) -> None:
        with self._lock:
            self._stopping = True
            hwnd = self._hwnd
            self._running = False
        if IS_WIN and hwnd:
            try:
                user32.PostMessageW(hwnd, WM_DESTROY, 0, 0)
            except Exception:
                pass