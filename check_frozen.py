import hashlib, json, os

def pairs(o):
    if isinstance(o, dict):
        if "path" in o and any(isinstance(v, str) and len(v) == 64 for v in o.values()):
            yield o["path"], next(v for v in o.values() if isinstance(v, str) and len(v) == 64)
        else:
            for k, v in o.items():
                if isinstance(v, str) and len(v) == 64:
                    yield k, v
                else:
                    yield from pairs(v)
    elif isinstance(o, list):
        for v in o:
            yield from pairs(v)

sha = lambda b: hashlib.sha256(b).hexdigest()
bad = 0
for path, want in pairs(json.load(open("docs/hashes_v1.json", encoding="utf-8"))):
    if not os.path.exists(path):
        print("MISSING     ", path); bad += 1; continue
    data = open(path, "rb").read()
    if sha(data) == want:
        print("OK          ", path)
    elif sha(data.replace(b"\r\n", b"\n")) == want or sha(data.replace(b"\n", b"\r\n")) == want:
        print("LINE-ENDINGS", path, "(content identical)")
    else:
        print("CHANGED     ", path); bad += 1
print("DONE:", "all frozen files intact" if not bad else f"{bad} problem(s)")