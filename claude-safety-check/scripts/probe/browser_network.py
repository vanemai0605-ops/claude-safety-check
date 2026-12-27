"""Isolated Windows Firefox self-test. Only ever connect to numeric loopback.
The local HTTP proxy rejects ALL other targets, including browser background
traffic. Firefox validates end-to-end HTTPS. No account or active profile.
"""
import hashlib
import http.client
import http.server
import ipaddress
import json
import os
from pathlib import Path
import re
import secrets
import select
import socket
import ssl
import subprocess
import sys
import tempfile
import threading
import time

LOCAL = "127.0.0.1"
SITES = {"api.ip.sb", "api-ipv4.ip.sb", "api-ipv6.ip.sb"}
ID = re.compile(r"[A-Za-z0-9][A-Za-z0-9-]{0,61}[A-Za-z0-9]")
REGION = re.compile(r"[A-Z]{2}")


def disposable_prefs(template, port):
    """Build probe settings without copying the user's startup destination."""
    if type(port) is not int or not 1 <= port <= 65535:
        raise ValueError("invalid probe port")
    # Only the simple, one-setting-per-line syntax of the bundled template.
    # Reject duplicates, escaped keys and extra statements rather than letting a
    # later preference override the isolated startup or local proxy.
    pref = re.compile(r'user_pref\s*\(\s*"([A-Za-z0-9_.-]+)"\s*,\s*'
                      r'("[^"\\]*"|true|false|-?[0-9]+|__PROXY_PORT__)\s*\)\s*;')
    settings = {}
    for line in template.splitlines():
        line = line.strip()
        if not line or line.startswith("//"):
            continue
        match = pref.fullmatch(line)
        if not match or match[1] in settings:
            raise ValueError("ambiguous Firefox probe template")
        settings[match[1]] = match[2]
    if (not settings.get("browser.startup.homepage", "").startswith('"') or
            settings.get("browser.startup.page") not in {"0", "1"}):
        raise ValueError("missing or invalid Firefox startup settings")
    settings["browser.startup.homepage"] = '"about:blank"'
    settings["browser.startup.page"] = "0"
    for key in ("network.proxy.http_port", "network.proxy.ssl_port"):
        if settings.get(key) != "__PROXY_PORT__":
            raise ValueError("unexpected Firefox proxy port")
        settings[key] = str(port)
    prefs = "".join(f'user_pref("{key}", {value});\n' for key, value in settings.items())
    if "://" in prefs or "__PROXY_PORT__" in prefs:
        raise ValueError("unexpected destination in Firefox probe template")
    return prefs


def allowed_host(host, test_id):
    return host in SITES or bool(test_id and ID.fullmatch(test_id) and
                                 host in {f"{n}.{test_id}.bash.ws" for n in (1, 2, 3)})


def parse_ip(value, family=0):
    obj = value if isinstance(value, dict) else {"ip": value}
    raw = obj.get("ip")
    if not isinstance(raw, str) or len(raw) > 45 or "%" in raw:
        return None
    try:
        address = ipaddress.ip_address(raw)
    except ValueError:
        return None
    if (not address.is_global or address.is_multicast or address.is_reserved
            or (family and address.version != family)
            or (address.version == 6 and (address.ipv4_mapped or address.sixtofour
                or address not in ipaddress.ip_network("2000::/3")))):
        return None
    country = obj.get("country_code", "")
    if not isinstance(country, str) or (country and
            (not REGION.fullmatch(country) or country in {"XX", "ZZ", "EU", "UN"})):
        return None
    return {"family": address.version, "country": country,
            "fingerprint": hashlib.sha256(address.packed).hexdigest()}


def parse_resolvers(rows):
    if not isinstance(rows, list) or not 1 <= len(rows) <= 256:
        return None
    seen, countries, unlocated = {}, set(), 0
    for row in rows:
        if not isinstance(row, dict) or row.get("type") not in ("ip", "dns", "conclusion"):
            return None
        if row["type"] != "dns":
            continue
        cc = row.get("country_code") or row.get("country") or ""
        if not cc and isinstance(row.get("country_name"), str):
            # Some responses only supply a country name. Use exact, unambiguous
            # English names and keep all other names unclassified.
            cc = {"United States": "US", "United States of America": "US",
                  "China": "CN", "Japan": "JP", "Canada": "CA", "Singapore": "SG",
                  "Germany": "DE", "France": "FR", "United Kingdom": "GB",
                  "Netherlands": "NL", "Australia": "AU", "Hong Kong": "HK",
                  "Taiwan": "TW"}.get(row["country_name"], "")
        if not isinstance(cc, str) or not cc.isascii() or not REGION.fullmatch(cc.upper()) or cc.upper() in {"XX","ZZ","EU","UN"}:
            cc = ""
        addr = parse_ip(row.get("ip")) if isinstance(row.get("ip"), str) else None
        if not addr:
            return None
        if addr["fingerprint"] in seen:
            if seen[addr["fingerprint"]] != cc.upper():
                return None
            continue
        seen[addr["fingerprint"]] = cc.upper()
        if cc:
            countries.add(cc.upper())
        else:
            unlocated += 1
    if seen:
        return {"count": len(seen), "countries": sorted(countries), "unlocated": unlocated}
    return None


def dns_service(port, test_id=None):
    """Only bash.ws test-ID issuance and lookup, always through the configured proxy."""
    if test_id is not None and not ID.fullmatch(test_id):
        return None
    path = f"/dnsleak/test/{test_id}?json=2" if test_id else "/id"
    with_ssl = ssl.create_default_context()
    con = http.client.HTTPSConnection(LOCAL, port, context=with_ssl, timeout=6)
    try:
        con.set_tunnel("bash.ws", 443, headers={"Host": "bash.ws:443"})
        con.request("GET", path, headers={"Host": "bash.ws", "Cache-Control": "no-store",
                                         "Accept": "*/*", "Connection": "close"})
        response = con.getresponse()
        if response.status != 200:
            return None
        raw = response.read(65537)
        if len(raw) > 65536:
            return None
        if test_id:
            return parse_resolvers(json.loads(raw))
        value = raw.decode("ascii").strip()
        return value if ID.fullmatch(value) else None
    except (OSError, http.client.HTTPException, ValueError, RecursionError):
        return None
    finally:
        con.close()


PAGE = b"""<!doctype html><meta charset=utf-8><link rel=icon href="data:,">
<script>
(async()=>{
const online=ONLINE, ticket=TICKET;
const result={rtc:typeof window.RTCPeerConnection!=='undefined' ||
                  typeof window.mozRTCPeerConnection!=='undefined'};
async function get(url, opaque=false){
    const ac=new AbortController(), t=setTimeout(()=>ac.abort(),5200);
    try{
        const r=await fetch(url,{credentials:'omit',mode:opaque?'no-cors':'cors',
          cache:'no-store',redirect:opaque?'follow':'error',referrerPolicy:'no-referrer',signal:ac.signal});
        if(opaque || !r.ok) return null;
        const rd=r.body.getReader(), decoder=new TextDecoder('utf-8',{fatal:true});
        let data='';
        for(;;){
            const {value,done}=await rd.read();
            if(done)break;
            data+=decoder.decode(value,{stream:true});
            if(data.length>8192){await rd.cancel();return null;}
        }
        return (data+decoder.decode()).trim();
    }catch{ return null }finally{clearTimeout(t)}
}
async function check(name, host){
    let obj;
    try{obj=JSON.parse(await get('https://'+host+'/geoip'))}catch{}
    if(obj && typeof obj.ip==='string' && obj.ip.length<=45){
        result[name]={ip:obj.ip,country_code:String(obj.country_code||'').slice(0,8)};
    }else{
        const ip=await get('https://'+host+'/ip');
        if(ip && ip.length<=45) result[name]=ip;
    }
}
if(online && !result.rtc){
    const tasks=[check('browser','api.ip.sb'),check('v4','api-ipv4.ip.sb'),check('v6','api-ipv6.ip.sb')];
    if(ticket)for(const n of [1,2,3])tasks.push(get('https://'+n+'.'+ticket+'.bash.ws/',true));
    await Promise.allSettled(tasks);
}
await fetch('done',{method:'POST',credentials:'omit',body:JSON.stringify(result)});
window.close();
})();
</script>"""


class Handler(http.server.BaseHTTPRequestHandler):
    def setup(self):
        super().setup()
        self.connection.settimeout(4)

    def log_message(self, *args):
        pass

    def valid(self, name):
        return (self.headers.get("Host") == f"{LOCAL}:{self.server.server_port}"
                and self.path == self.server.prefix + name)

    def do_GET(self):
        s = self.server
        if not self.valid("start"):
            self.send_error(404)
            return
        body = PAGE.replace(b"ONLINE", json.dumps(s.online).encode()).replace(
            b"TICKET", json.dumps(s.ticket).encode())
        self.send_response(200)
        self.send_header("Content-Type", "text/html; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store")
        self.send_header("Referrer-Policy", "no-referrer")
        allow = " ".join("https://"+site for site in sorted(SITES)) if s.online else ""
        if s.ticket:
            allow += " " + " ".join(f"https://{n}.{s.ticket}.bash.ws" for n in (1, 2, 3))
        self.send_header("Content-Security-Policy",
                         "default-src 'none'; script-src 'unsafe-inline'; img-src data:; connect-src 'self' " + allow)
        self.end_headers()
        self.wfile.write(body)

    def do_POST(self):
        s = self.server
        if (not self.valid("done") or self.headers.get("Origin") != f"http://{LOCAL}:{s.server_port}"
                or s.done.is_set()):
            self.send_error(403)
            return
        n = int(self.headers.get("Content-Length", "0"))
        if not 0 < n < 2048:
            self.send_error(400)
            return
        raw = json.loads(self.rfile.read(n))
        if not isinstance(raw, dict) or type(raw.get("rtc")) is not bool:
            self.send_error(400)
            return
        result = {"rtc": raw["rtc"]}
        if s.online and not raw["rtc"]:
            for name, family, site in (("browser",0,"api.ip.sb"),("v4",4,"api-ipv4.ip.sb"),("v6",6,"api-ipv6.ip.sb")):
                if site in s.connected:
                    result[name] = parse_ip(raw.get(name), family)
        s.result = result
        self.send_response(204)
        self.end_headers()
        s.done.set()

    def do_CONNECT(self):
        # Narrow allowlist. Only localhost to the selected numeric HTTP proxy.
        # Never resolve these names through this test process's system DNS.
        s = self.server
        site, _, port = self.path.partition(":")
        if not s.online or port != "443" or not allowed_host(site, s.ticket) or s.done.is_set():
            self.send_error(403)
            return
        with s.mutex:
            if s.attempts.get(site, 0) >= 4:
                self.send_error(429)
                return
            s.attempts[site] = s.attempts.get(site, 0) + 1
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as upstream:
            upstream.settimeout(5)
            upstream.connect((LOCAL, s.port))
            upstream.sendall(f"CONNECT {site}:443 HTTP/1.1\r\nHost: {site}:443\r\n\r\n".encode("ascii"))
            buf = b""
            while b"\r\n\r\n" not in buf:
                part = upstream.recv(1024)
                if not part or len(buf)+len(part)>8192:
                    return
                buf += part
            if not re.match(rb"^HTTP/1\.[01] 200[ \r]", buf):
                self.send_error(502)
                return
            s.connected.add(site)
            self.connection.sendall(b"HTTP/1.1 200 Connection established\r\n\r\n")
            stop = time.monotonic()+14
            while not s.done.is_set() and time.monotonic()<stop:
                for stream in select.select([upstream,self.connection],[],[],0.25)[0]:
                    block = stream.recv(32768)
                    if not block:
                        return
                    (upstream if stream is self.connection else self.connection).sendall(block)


class ProbeServer(http.server.ThreadingHTTPServer):
    def handle_error(self, request, client_address):
        pass  # Never write browser traffic, request URLs or errors to logs.


def run(binary, online, port):
    if (not binary.is_absolute() or binary.name.lower() != "firefox.exe" or not binary.is_file()
            or type(port) is not int or not 0 < port < 65536):
        raise ValueError("invalid test inputs")
    base = Path(tempfile.gettempdir()).resolve()
    if not re.fullmatch(r"[A-Za-z]:\\.+",str(base)):
        raise ValueError("expected local temporary folder")
    source = Path(__file__).resolve().parents[2]/"assets/firefox/user.js"
    with tempfile.TemporaryDirectory(dir=base,prefix="ClaudeProbe-",ignore_cleanup_errors=True) as tmp, \
         ProbeServer((LOCAL,0),Handler) as srv:
        prefs = disposable_prefs(source.read_text(encoding="utf-8-sig"), srv.server_port)
        srv.prefix = "/" + secrets.token_hex(24) + "/"
        srv.online, srv.port = online, port
        srv.ticket = dns_service(port) if online else None
        srv.done, srv.mutex = threading.Event(), threading.Lock()
        srv.connected, srv.attempts, srv.result = set(), {}, {}
        # Offline: every non-loopback request is rejected. Online: the guard
        # only accepts the specified sites; the actual upstream stays numeric.
        prefs += """
user_pref("browser.startup.homepage_override.mstone", "ignore");
user_pref("browser.newtabpage.enabled", false);
user_pref("network.captive-portal-service.enabled", false);
user_pref("network.connectivity-service.enabled", false);
user_pref("app.normandy.enabled", false);
user_pref("extensions.update.enabled", false);
user_pref("media.gmp-manager.updateEnabled", false);
user_pref("services.settings.server", "data:,");
user_pref("dom.allow_scripts_to_close_windows", true);
user_pref("browser.cache.disk.enable", false);
user_pref("browser.privatebrowsing.autostart", true);
user_pref("network.http.http3.enable", false);
"""
        Path(tmp,"user.js").write_text(prefs,encoding="utf-8")
        threading.Thread(target=srv.serve_forever,args=(.1,),daemon=True).start()
        proc=subprocess.Popen([str(binary),"-wait-for-browser","-no-remote","-headless","-profile",tmp,
                               f"http://{LOCAL}:{srv.server_port}{srv.prefix}start"],
            env={**os.environ,"MOZ_HEADLESS":"1","MOZ_NO_REMOTE":"1","MOZ_LAUNCHER_PROCESS":"0"},
            creationflags=subprocess.CREATE_NO_WINDOW,stdin=subprocess.DEVNULL,
            stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL)
        try:
            end=time.monotonic()+(29 if online else 16)
            while not srv.done.wait(.1) and time.monotonic()<end and proc.poll() is None:
                pass
            if srv.done.is_set():
                try:
                    proc.wait(timeout=3)
                except subprocess.TimeoutExpired:
                    pass
        finally:
            srv.done.set()
            if proc.poll() is None:
                proc.terminate()
                proc.wait(timeout=4)
            srv.shutdown()
        if online and srv.ticket and any(h.endswith(".bash.ws") for h in srv.attempts):
            srv.result["dns"] = dns_service(port,srv.ticket)
        return srv.result


if __name__ == "__main__":
    try:
        if len(sys.argv)!=4 or sys.argv[3] not in {"offline","deep"}:
            raise ValueError("expected mode")
        data=run(Path(sys.argv[1]),sys.argv[3]=="deep",int(sys.argv[2]))
    except Exception:
        data={}
    print(json.dumps(data,ensure_ascii=True,separators=(",",":")))
