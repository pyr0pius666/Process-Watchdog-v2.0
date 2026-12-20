from pathlib import Path
import re

p = Path("main.py")
text = p.read_text(encoding="utf-8-sig")
replacement = 'self.root.bind("", lambda _e: self.root.after(60, lambda: (self._apply_window_icon(), _force_dark_windows_bar(self.root))), add="+")'
new_text, count = re.subn(r'self\.root\.bind\("",[^\r\n]*', replacement, text)
if count == 0:
raise SystemExit("No self.root.bind(\"\", ...) match found")
p.write_text(new_text, encoding="utf-8")
print(f"Patched {count} line(s)")
