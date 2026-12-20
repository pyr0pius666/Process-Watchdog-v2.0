p = "main.py"
s = open(p, encoding="utf-8-sig").read()
old = 'self.root.bind("",'
new = 'self.root.bind("",'
assert old in s, "target not found"
open(p, "w", encoding="utf-8").write(s.replace(old, new, 1))
print("OK")
