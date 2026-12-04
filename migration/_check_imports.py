import importlib, os, sys, traceback
PKG="crossforge"
mods=[]
for dirpath,_,files in os.walk(PKG):
    if "__pycache__" in dirpath: continue
    for f in files:
        if f.endswith(".py"):
            rel=os.path.relpath(os.path.join(dirpath,f), ".")
            mod=rel[:-3].replace("/", ".")
            mods.append(mod)
mods.sort()
fails=[]
for m in mods:
    try:
        importlib.import_module(m)
    except Exception as e:
        fails.append((m, f"{type(e).__name__}: {e}"))
print(f"{len(mods)-len(fails)}/{len(mods)} imported cleanly")
for m,e in fails:
    print(f"FAIL {m}: {e}")
