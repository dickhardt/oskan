"""Usage: python -I run.py <adapter> <fixtures.json>"""
import json, sys, copy, importlib.util, os, traceback, logging
logging.disable(logging.CRITICAL)
here = os.path.dirname(os.path.abspath(__file__))
name = sys.argv[1]
spec = importlib.util.spec_from_file_location("adapter_" + name, os.path.join(here, f"ad_{name}.py"))
mod = importlib.util.module_from_spec(spec); spec.loader.exec_module(mod)
fx = json.load(open(sys.argv[2]))
only = sys.argv[3:] or None
res = {}
for cname, c in fx["cases"].items():
    if only and cname not in only: continue
    tok = fx["tokens"][c["token"]]
    jwks = {"keys": copy.deepcopy(c["keys"])}
    try:
        out = mod.verify(tok, jwks, fx)
        ok = isinstance(out, dict) and out.get("sub") == "user-1"
        res[cname] = ("PASS", "ok") if ok else ("FAIL", f"returned {out!r}"[:200])
    except BaseException as e:
        tb = traceback.extract_tb(e.__traceback__)
        # deepest frame inside site-packages = where it failed in library code
        lib = [f for f in tb if "site-packages" in f.filename]
        where = ""
        if lib:
            f = lib[-1]; where = f"{f.filename.split('site-packages/')[1]}:{f.lineno} {f.name}"
        res[cname] = ("FAIL", f"{type(e).__module__}.{type(e).__name__}: {str(e)[:160]} @ {where}")
for k, (s, d) in res.items():
    print(f"{s:4} {k:40} {d}")
