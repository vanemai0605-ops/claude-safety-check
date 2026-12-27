"""Windows opt-in integration test. Uses no login, account state, or remote browser controls.
User disconnects the proxy manually. Test uses a disposable profile. No firewall edits.
"""
import ctypes as C
from ctypes import wintypes as W
import http.server
import importlib.util
import json
import os
from pathlib import Path
import re
import secrets
import subprocess
import sys
import tempfile
import threading
import time

LOCAL = "127.0.0.1"
ROOT = Path(sys.argv[1]).resolve(strict=True)
if ROOT.parent != Path(tempfile.gettempdir()).resolve() or not re.fullmatch("ClaudeSafeProbe-[a-f0-9]{32}", ROOT.name):
    raise ValueError("Expected a fresh private temp directory")
settings = json.loads((ROOT/"settings.json").read_text(encoding="utf-8-sig"))
FIREFOX = Path(settings["firefox"])
PORT = settings["port"]
if (not FIREFOX.is_absolute() or FIREFOX.name.lower() != "firefox.exe" or
    not FIREFOX.is_file() or type(PORT) is not int or not 1 <= PORT <= 65535):
    raise ValueError("Invalid binding")
template = Path(__file__).resolve().parents[2]/"assets/firefox/user.js"
# The guide runs with -I. Load only the adjacent, bundled probe helper.
spec = importlib.util.spec_from_file_location("browser_network", Path(__file__).resolve().with_name("browser_network.py"))
network = importlib.util.module_from_spec(spec)
spec.loader.exec_module(network)
PREF = network.disposable_prefs(template.read_text(encoding="utf-8-sig"), PORT)
tag = secrets.token_hex(10)
test_names = [f"cache-{tag}.example.com",f"down-{tag}.example.org",f"fail-{tag}.example.org",
              "www.example.org", "www.example.com", "example.com"]
scope = {"names": test_names, "pids":[]}
result = {"steps":{}, "pids":{}, "trace":(ROOT/"trace.ready").exists()}
before_step=None
after_step=None
kernel = C.WinDLL("kernel32", use_last_error=True)
class ProcEntry(C.Structure):
    _fields_ = [("dwSize",W.DWORD),("cntUsage",W.DWORD),("pid",W.DWORD),
                ("heap",C.c_size_t),("module",W.DWORD),("threads",W.DWORD),
                ("parent",W.DWORD),("priority",W.LONG),("flags",W.DWORD),("exe",W.WCHAR*260)]
kernel.CreateToolhelp32Snapshot.restype = W.HANDLE
kernel.CloseHandle.argtypes = [W.HANDLE]
for fn in (kernel.Process32FirstW,kernel.Process32NextW):
    fn.argtypes = [W.HANDLE,C.POINTER(ProcEntry)]
def children(root):
    snap=kernel.CreateToolhelp32Snapshot(2,0)
    if snap is None or snap==C.c_void_p(-1).value:
        raise C.WinError(C.get_last_error())
    rows=[]
    try:
        pe=ProcEntry()
        pe.dwSize=C.sizeof(pe)
        ok=kernel.Process32FirstW(snap,C.byref(pe))
        while ok:
            if pe.exe.lower()=="firefox.exe":
                rows.append((int(pe.parent),int(pe.pid)))
            ok=kernel.Process32NextW(snap,C.byref(pe))
    finally:
        kernel.CloseHandle(snap)
    ids={root}
    while True:
        fresh={child for parent,child in rows if parent in ids}-ids
        if not fresh:
            return ids
        ids.update(fresh)

def dns_control():
    # Local cache-only positive control, never send this fresh name to a resolver.
    api=C.WinDLL("dnsapi")
    data=C.c_void_p()
    result["cacheControlCode"]=api.DnsQuery_W(C.c_wchar_p(test_names[0]),1,0x10,None,C.byref(data),None)
    if data.value:
        api.DnsRecordListFree(data,1)

class Page(http.server.BaseHTTPRequestHandler):
    def log_message(self,*args):
        pass
    def do_GET(self):
        if self.headers.get("Host")!=f"127.0.0.1:{self.server.server_port}" or not self.path.startswith("/"+tag+"/"):
            self.send_error(404)
            return
        part=self.path.split("/")[2]
        if part in ("start","ready","result"):
            with self.server.sequence_lock:
                index=self.server.sequence
                expected=self.server.requests
                path=self.path.split("/")[2:]
                if (index >= len(expected) or path[:2] != expected[index] or
                    (part == "result" and (len(path) != 3 or path[2] not in ("response","failed","timeout","unexpected"))) or
                    (part != "result" and len(path) != len(expected[index]))):
                    result["cancel"]="invalid-step-order"
                    self.send_error(409)
                    return
                self.server.sequence+=1
        if part=="start":
            content=b"""<!doctype html><meta charset=utf-8><title>Firefox connection check</title>
<script>
async function run(){
 let steps=STEPS;
 for (let [id,host] of steps){
   let permission=await fetch('ready/'+id,{cache:'no-store'});
   if(!permission.ok){window.close();return}
   let ac=new AbortController(), timer=setTimeout(()=>ac.abort(),8500),ok='failed';
   try {
     let r=await fetch('https://'+host+'/?t='+id+'-'+Date.now(),
       {cache:'no-store',credentials:'omit',mode:'no-cors',redirect:'follow',referrerPolicy:'no-referrer',signal:ac.signal});
     ok=r.type==='opaque'?'response':'unexpected';
   }catch(e){if(e.name==='AbortError')ok='timeout'}
   clearTimeout(timer);
   await fetch('result/'+id+'/'+ok,{cache:'no-store'});
 }
 window.close()
}
run()
</script>""".replace(b"STEPS",json.dumps(self.server.steps).encode())
        elif part in ("ready","result"):
            parts=self.path.split("/")[3:]
            if len(parts)<1 or parts[0] not in dict(self.server.steps):
                self.send_error(404)
                return
            step=parts[0]
            if part=="ready":
                if before_step is not None and not before_step(step):
                    self.send_error(409)
                    return
            elif len(parts)==2 and parts[1] in ("response","failed","timeout","unexpected"):
                result["steps"][step]=parts[1]

                if after_step is not None: after_step(step,parts[1])
            content=b"OK"
        else:
            self.send_error(404)
            return
        self.send_response(200)
        self.send_header("Content-Type","text/html; charset=utf-8")
        self.send_header("Cache-Control","no-store")
        self.send_header("Content-Length",str(len(content)))
        self.end_headers()
        self.wfile.write(content)

def run(label, steps):
    known=set()
    with tempfile.TemporaryDirectory(dir=ROOT,prefix="ephemeral-",ignore_cleanup_errors=True) as tmp, \
         http.server.ThreadingHTTPServer((LOCAL,0),Page) as srv:
        srv.steps=steps
        srv.sequence_lock=threading.Lock()
        srv.sequence=0
        srv.requests=[["start"]]+[[phase,name] for name,_ in steps for phase in ("ready","result")]
        prefs=PREF+"""
user_pref("browser.startup.homepage_override.mstone", "ignore");
user_pref("browser.newtabpage.enabled", false);
user_pref("network.captive-portal-service.enabled", false);
user_pref("network.connectivity-service.enabled", false);
user_pref("app.normandy.enabled", false);
user_pref("extensions.update.enabled", false);
user_pref("media.gmp-manager.updateEnabled", false);
user_pref("services.settings.server", "data:,");
user_pref("dom.allow_scripts_to_close_windows", true);
"""
        Path(tmp,"user.js").write_text(prefs,encoding="utf-8")
        threading.Thread(target=srv.serve_forever,args=(.07,),daemon=True).start()
        p=subprocess.Popen([str(FIREFOX),"-wait-for-browser","-no-remote","-profile",tmp,
                            f"http://{LOCAL}:{srv.server_port}/{tag}/start"],
                           env={**os.environ,"MOZ_HEADLESS":"1","MOZ_NO_REMOTE":"1","MOZ_LAUNCHER_PROCESS":"0"},
                           creationflags=subprocess.CREATE_NO_WINDOW,stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL)
        start=time.monotonic()
        finished=None
        try:
            while time.monotonic()-start < (100 if before_step else 12+9*len(steps)):
                if result.get("cancel"): break
                if p.poll() is not None and (finished or time.monotonic()-start>15): break
                known.update(children(p.pid))
                if steps[-1][0] in result["steps"]:
                    if not finished: finished=time.monotonic()
                    if time.monotonic()-finished>3: break
                time.sleep(.08)
        finally:
            if p.poll() is None:
                p.terminate()
                p.wait(timeout=5)
            time.sleep(.5)
            srv.shutdown()
            scope["pids"].extend(sorted(known))
            result["pids"][label]=sorted(known)
        if steps[-1][0] not in result["steps"]: raise RuntimeError("Browser probe incomplete: "+label)

def finish():
    (ROOT/"scope.json").write_text(json.dumps(scope),encoding="ascii")
    (ROOT/"probe.json").write_text(json.dumps(result),encoding="ascii")
    (ROOT/"trace.done").touch()
