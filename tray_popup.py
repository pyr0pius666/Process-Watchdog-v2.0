import ctypes
import tkinter as tk


def _set_dark_title_bar(window: tk.Toplevel) -> None:
    try:
        window.update_idletasks()
        hwnd = ctypes.windll.user32.GetParent(window.winfo_id()) or window.winfo_id()
        dark = ctypes.c_int(1)
        for attr in (20, 19):
            if ctypes.windll.dwmapi.DwmSetWindowAttribute(
                hwnd, attr, ctypes.byref(dark), ctypes.sizeof(dark)
            ) == 0:
                break
    except Exception:
        pass


def show_hide_to_tray_popup(
    parent: tk.Tk,
    theme: dict,
    on_okay,
    on_exit,
    icon_image=None,
) -> tk.Toplevel:
    existing = getattr(parent, "_tray_popup_win", None)
    if existing is not None and existing.winfo_exists():
        existing.lift()
        existing.focus_force()
        return existing

    win = tk.Toplevel(parent)
    parent._tray_popup_win = win
    win.title("Process Watchdog")
    win.configure(bg=theme["panel"])
    win.resizable(False, False)
    win.transient(parent)
    win.attributes("-topmost", True)

    width, height = 380, 175
    parent.update_idletasks()
    _set_dark_title_bar(win)
    px = parent.winfo_rootx() + max(0, (parent.winfo_width() - width) // 2)
    py = parent.winfo_rooty() + max(0, (parent.winfo_height() - height) // 2)
    win.geometry(f"{width}x{height}+{px}+{py}")

    def _cleanup():
        if getattr(parent, "_tray_popup_win", None) is win:
            parent._tray_popup_win = None
        if win.winfo_exists():
            try:
                win.grab_release()
            except Exception:
                pass
            win.destroy()

    def _handle_okay():
        _cleanup()
        if callable(on_okay):
            parent.after_idle(on_okay)

    def _handle_exit():
        _cleanup()
        if callable(on_exit):
            parent.after_idle(on_exit)

    win.protocol("WM_DELETE_WINDOW", _handle_okay)

    body = tk.Frame(
        win,
        bg=theme["panel"],
        highlightbackground=theme["border"],
        highlightthickness=1,
        padx=20,
        pady=18,
    )
    body.pack(fill="both", expand=True)

    header = tk.Frame(body, bg=theme["panel"])
    header.pack(fill="x")
    if icon_image is not None:
        tk.Label(header, image=icon_image, bg=theme["panel"]).pack(side="left", padx=(0, 10))
    tk.Label(
        header,
        text="Hiding in tray",
        font=("Segoe UI", 13, "bold"),
        fg=theme["text"],
        bg=theme["panel"],
    ).pack(side="left", anchor="w")

    tk.Label(
        body,
        text="Process Watchdog is still running in the background.",
        font=("Segoe UI", 9),
        fg=theme["muted"],
        bg=theme["panel"],
        wraplength=330,
        justify="left",
    ).pack(anchor="w", pady=(10, 18))

    btns = tk.Frame(body, bg=theme["panel"])
    btns.pack(fill="x")

    tk.Button(
        btns,
        text="Exit",
        font=("Segoe UI", 9, "bold"),
        fg="#FFFFFF",
        bg=theme["red"],
        relief="flat",
        padx=18,
        pady=7,
        cursor="hand2",
        command=_handle_exit,
    ).pack(side="right")

    tk.Button(
        btns,
        text="Okay",
        font=("Segoe UI", 9, "bold"),
        fg="#061423",
        bg=theme["accent"],
        relief="flat",
        padx=18,
        pady=7,
        cursor="hand2",
        command=_handle_okay,
    ).pack(side="right", padx=(0, 8))

    win.grab_set()
    win.focus_force()
    return win