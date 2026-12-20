from pathlib import Path
import re

p = Path("main.py")
src = p.read_text(encoding="utf-8")

pattern = re.compile(r"\n    def hide_to_tray\(self\):.*?(?=\n    def |\nclass |\Z)", re.S)
src_clean, count = pattern.subn("\n", src)

replacement = """
    def hide_to_tray(self):
        self.hidden_to_tray = True
        self._tray_alerts_since_hide = 0
        self._tray_freed_start = getattr(self.engine, "freed_ram_mb", 0.0)
        if self.tray_menu is None or not getattr(self.tray_menu, "available", False):
            try:
                from tray_menu import WatchdogTrayMenu
                menu = WatchdogTrayMenu(
                    icon_image=render_watchdog_dog_image(64),
                    on_open=lambda: self.root.after(0, self.show_from_tray),
                    on_toggle_guard=lambda: self.root.after(0, self.toggle_pause),
                    on_apply_preset=lambda preset: self.root.after(0, lambda p=preset: self.apply_tray_preset(p)),
                    on_open_tab=lambda key: self.root.after(0, lambda k=key: (self.show_from_tray(), self.switch_page(k))),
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
            except Exception as exc:
                Path("tray_error.log").write_text(repr(exc), encoding="utf-8")
                self.root.iconify()
                return
        self.root.withdraw()
"""

anchor = "\n    def show_from_tray(self):"
if anchor not in src_clean:
    anchor = "\n    def quit_app(self):"
src_final = src_clean.replace(anchor, replacement + anchor, 1)
p.write_text(src_final, encoding="utf-8")
print(f"Removed {count} duplicate(s) and wrote single hide_to_tray.")
