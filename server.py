#!/usr/bin/env python3
"""Local web GUI for Dahua-based Lorex IP cameras (LNB8111, LNB9252B and similar), multi-camera.

Serves a single-page app that shows live snapshots from every camera, lets you paint motion-detection
zones over the picture (with zoom), and adjusts image settings per camera. All camera traffic goes
through this process using the cameras' own HTTP CGI API with digest authentication, so the browser
never needs the old plugin.

Standard library only (Python 3.9+). Run:  python3 server.py [--port 8787] [--lan]
"""
import argparse, base64, hashlib, http.server, json, math, os, re, shutil, socket, struct, subprocess, sys, threading, time
import urllib.parse, urllib.request, urllib.error
from http import HTTPStatus
try:
    import yaml                      # py3-yaml in the add-on image; only needed to rewire Frigate's streams
except ImportError:                  # pragma: no cover
    yaml = None

HERE = os.path.dirname(os.path.abspath(__file__))
CONF_DIR = os.path.join(os.path.expanduser("~"), ".config", "lorex-camera-tool")
CONF_FILE = os.path.join(CONF_DIR, "cameras.json")
ZONES_FILE = os.path.join(CONF_DIR, "zones.json")        # per-camera zone designs (shapes, rounding, Frigate link)
SETTINGS_FILE = os.path.join(CONF_DIR, "settings.json")  # Frigate address and login


# ----------------------------------------------------------------------------- digest auth client
class DigestClient:
    """Minimal RFC 2617 digest client (MD5, qop=auth) that reuses the nonce between requests."""

    def __init__(self, host, user, password, timeout=8):
        self.base = f"http://{host}"
        self.user, self.password, self.timeout = user, password, timeout
        self.lock = threading.Lock()
        self.chal, self.nc = None, 0

    @staticmethod
    def _parse_challenge(header):
        body = header[len("Digest "):] if header.lower().startswith("digest ") else header
        return {m.group(1).lower(): (m.group(2) if m.group(2) is not None else m.group(3))
                for m in re.finditer(r'(\w+)=(?:"([^"]*)"|([^,\s]*))', body)}

    def _auth_header(self, method, uri):
        c = self.chal
        self.nc += 1
        nc = f"{self.nc:08x}"
        cnonce = hashlib.md5(os.urandom(8)).hexdigest()[:16]
        md5 = lambda s: hashlib.md5(s.encode()).hexdigest()
        ha1 = md5(f"{self.user}:{c['realm']}:{self.password}")
        ha2 = md5(f"{method}:{uri}")
        if c.get("qop"):
            resp = md5(f"{ha1}:{c['nonce']}:{nc}:{cnonce}:auth:{ha2}")
            extra = f', qop=auth, nc={nc}, cnonce="{cnonce}"'
        else:
            resp = md5(f"{ha1}:{c['nonce']}:{ha2}")
            extra = ""
        opaque = f', opaque="{c["opaque"]}"' if c.get("opaque") else ""
        return (f'Digest username="{self.user}", realm="{c["realm"]}", nonce="{c["nonce"]}", uri="{uri}", '
                f'response="{resp}", algorithm=MD5{opaque}{extra}')

    def open(self, path, method="GET", timeout=None):
        url = self.base + path
        tmo = timeout or self.timeout
        for attempt in range(2):
            req = urllib.request.Request(url, method=method)
            with self.lock:
                if self.chal == "basic":   # older firmware (2017 Lorex) uses HTTP Basic auth
                    import base64
                    req.add_header("Authorization", "Basic " + base64.b64encode(f"{self.user}:{self.password}".encode()).decode())
                elif self.chal:
                    req.add_header("Authorization", self._auth_header(method, path))
            try:
                return urllib.request.urlopen(req, timeout=tmo)
            except urllib.error.HTTPError as e:
                if e.code == 401 and attempt == 0:
                    hdr = e.headers.get("WWW-Authenticate", "")
                    with self.lock:
                        if hdr.lower().startswith("digest"):
                            self.chal, self.nc = self._parse_challenge(hdr), 0
                        elif hdr.lower().startswith("basic"):
                            self.chal = "basic"
                        else:
                            raise
                    continue
                raise
        raise urllib.error.HTTPError(url, 401, "Unauthorized", None, None)

    def get(self, path, timeout=None):
        r = self.open(path, timeout=timeout)
        try:
            return r.status, r.headers.get("Content-Type", ""), r.read()
        finally:
            r.close()


# ----------------------------------------------------------------------------- helpers
def parse_table(text):
    out = {}
    for line in text.splitlines():
        line = line.strip()
        if "=" not in line:
            continue
        k, v = line.split("=", 1)
        if k.startswith("table."):
            k = k[6:]
        out[k] = v
    return out


def _local_subnet():
    """(interface, ip, prefix) of the default route, or None. Works on macOS and Linux."""
    try:   # macOS
        iface = subprocess.run(["route", "-n", "get", "default"], capture_output=True, text=True, timeout=3).stdout
        iface = re.search(r"interface:\s*(\S+)", iface).group(1)
        out = subprocess.run(["ifconfig", iface], capture_output=True, text=True, timeout=3).stdout
        m = re.search(r"inet (\d+\.\d+\.\d+\.\d+) netmask 0x([0-9a-f]{8})", out)
        return iface, m.group(1), bin(int(m.group(2), 16)).count("1")
    except Exception:
        pass
    try:   # Linux (incl. the Home Assistant add-on container with host networking)
        out = subprocess.run(["ip", "-4", "route", "show", "default"], capture_output=True, text=True, timeout=3).stdout
        iface = re.search(r"\bdev\s+(\S+)", out).group(1)
        out = subprocess.run(["ip", "-4", "-o", "addr", "show", "dev", iface], capture_output=True, text=True, timeout=3).stdout
        m = re.search(r"inet (\d+\.\d+\.\d+\.\d+)/(\d+)", out)
        return iface, m.group(1), int(m.group(2))
    except Exception:
        pass
    try:   # last resort: the address used to reach the internet, assume a /24
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM); s.connect(("1.1.1.1", 80)); ip = s.getsockname()[0]; s.close()
        return "?", ip, 24
    except Exception:
        return None


def _dhip_query(dst, timeout, broadcast=False):
    body = json.dumps({"method": "DHDiscover.search", "params": {"mac": "", "uni": 1}, "id": 1}).encode()
    hdr = b"\x20\x00\x00\x00\x44\x48\x49\x50" + b"\x00" * 16 + struct.pack("<I", len(body)) + b"\x00\x00\x00\x00"
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    if broadcast:
        s.setsockopt(socket.SOL_SOCKET, socket.SO_BROADCAST, 1)
    s.settimeout(0.5)
    for d in dst:
        try:
            s.sendto(hdr + body, (d, 37810))
        except OSError:
            pass
    found, end = {}, time.time() + timeout
    while time.time() < end:
        try:
            data, addr = s.recvfrom(65535)
        except socket.timeout:
            continue
        try:
            p = json.loads(data[32:].decode(errors="ignore").rstrip("\x00")).get("params", {}).get("deviceInfo", {})
            found[addr[0]] = {"type": p.get("DeviceType"), "version": p.get("Version"), "vendor": p.get("Vendor"),
                              "serial": p.get("SerialNo"), "http_port": p.get("HttpPort", 80)}
        except Exception:
            pass
    s.close()
    return found


def _onvif_probe(timeout=3.0):
    import uuid
    xml = (f'<?xml version="1.0" encoding="UTF-8"?><e:Envelope xmlns:e="http://www.w3.org/2003/05/soap-envelope" '
           f'xmlns:w="http://schemas.xmlsoap.org/ws/2004/08/addressing" xmlns:d="http://schemas.xmlsoap.org/ws/2005/04/discovery" '
           f'xmlns:dn="http://www.onvif.org/ver10/network/wsdl"><e:Header><w:MessageID>uuid:{uuid.uuid4()}</w:MessageID>'
           f'<w:To e:mustUnderstand="true">urn:schemas-xmlsoap-org:ws:2005:04:discovery</w:To>'
           f'<w:Action e:mustUnderstand="true">http://schemas.xmlsoap.org/ws/2005/04/discovery/Probe</w:Action></e:Header>'
           f'<e:Body><d:Probe><d:Types>dn:NetworkVideoTransmitter</d:Types></d:Probe></e:Body></e:Envelope>')
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    s.setsockopt(socket.IPPROTO_IP, socket.IP_MULTICAST_TTL, 2)
    s.settimeout(0.5)
    found = {}
    try:
        s.sendto(xml.encode(), ("239.255.255.250", 3702))
    except OSError:
        return found
    end = time.time() + timeout
    while time.time() < end:
        try:
            data, addr = s.recvfrom(65535)
        except socket.timeout:
            continue
        t = data.decode(errors="ignore")
        sc = dict((k, urllib.parse.unquote(v)) for k, v in re.findall(r"onvif://www\.onvif\.org/(hardware|name)/([^ <\"]+)", t))
        found[addr[0]] = {"type": sc.get("hardware"), "vendor": sc.get("name")}
    s.close()
    return found


def _http_identify(ip, timeout=2.0):
    """What kind of camera API answers on port 80? Returns (api, realm)."""
    try:
        urllib.request.urlopen(f"http://{ip}/cgi-bin/magicBox.cgi?action=getDeviceType", timeout=timeout)
        return "dahua", ""
    except urllib.error.HTTPError as e:
        auth = e.headers.get("WWW-Authenticate", "")
        if e.code == 401 and ("Login to" in auth or "Device_CGI" in auth):
            return "dahua", auth
        if e.code == 401:
            return "maybe", f"HTTP 401 {auth[:60]}".strip()
        return "other", f"HTTP {e.code} {auth[:60]}".strip()
    except Exception as e:
        return "none", e.__class__.__name__


def discover(timeout=3.0):
    """Find cameras three ways: Dahua DHIP broadcast, ONVIF WS-Discovery, and a sweep of the local /24 for
    hosts with HTTP + RTSP open. Nothing here logs in. Returns a merged list sorted by IP."""
    import concurrent.futures
    devices = {}
    def dev(ip):
        return devices.setdefault(ip, {"ip": ip, "type": None, "version": None, "vendor": None, "serial": None,
                                       "http_port": 80, "via": [], "api": None, "ports": []})
    with concurrent.futures.ThreadPoolExecutor(3) as ex:
        f_dhip = ex.submit(_dhip_query, ("255.255.255.255", "239.255.255.251"), timeout, True)
        f_onvif = ex.submit(_onvif_probe, timeout)
        for ip, d in f_dhip.result().items():
            x = dev(ip); x.update({k: v for k, v in d.items() if v}); x["via"].append("dahua")
        for ip, d in f_onvif.result().items():
            x = dev(ip); x["via"].append("onvif")
            for k, v in d.items():
                if v and not x.get(k):
                    x[k] = v
    sub = _local_subnet()
    if sub and sub[2] >= 22:
        base = ".".join(sub[1].split(".")[:3]) if sub[2] == 24 else None
        hosts = [f"{base}.{i}" for i in range(1, 255)] if base else []
        def ports_open(ip):
            open_ = []
            for port in (80, 554):
                s = socket.socket(); s.settimeout(0.4)
                try:
                    s.connect((ip, port)); open_.append(port)
                except Exception:
                    pass
                finally:
                    s.close()
            return ip, open_
        with concurrent.futures.ThreadPoolExecutor(96) as ex:
            for ip, open_ in ex.map(ports_open, hosts):
                if 80 in open_ and 554 in open_:
                    x = dev(ip); x["ports"] = open_
                    if "sweep" not in x["via"]:
                        x["via"].append("sweep")
    with concurrent.futures.ThreadPoolExecutor(16) as ex:
        ids = list(ex.map(lambda ip: (ip, _http_identify(ip)), list(devices)))
    for ip, (api, realm) in ids:
        devices[ip]["api"], devices[ip]["realm"] = api, realm
    # Devices that only answered ONVIF/sweep: ask them directly (unicast) for model and firmware.
    # Older Lorex/Dahua firmware ignores the broadcast but answers unicast.
    need = [ip for ip, x in devices.items() if x["api"] in ("dahua", "maybe") and not x.get("version")]
    with concurrent.futures.ThreadPoolExecutor(16) as ex:
        for ip, d in zip(need, ex.map(lambda ip: _dhip_query((ip,), 1.2).get(ip), need)):
            if d:
                devices[ip].update({k: v for k, v in d.items() if v})
                devices[ip]["api"] = "dahua"
                if "dahua" not in devices[ip]["via"]:
                    devices[ip]["via"].append("dahua")
    def ipkey(x):
        try:
            return tuple(int(n) for n in x["ip"].split("."))
        except Exception:
            return (999,)
    return sorted(devices.values(), key=ipkey)


# ----------------------------------------------------------------------------- frame source
class FrameSource:
    """Keeps ONE video connection to the camera and hands the latest JPEG to any number of viewers.

    Prefers an MJPEG substream (real video, cheap); falls back to polling snapshot.cgi one request at
    a time. Dahua cameras drop snapshot connections when several arrive at once, so viewers never
    talk to the camera directly.
    """

    IDLE_STOP_SECONDS = 90   # decoders stop when nobody has asked for a frame for this long

    def __init__(self, cam):
        self.cam = cam
        self.frame, self.frame_no, self.ts = None, 0, 0.0
        self.cond = threading.Condition()
        self.mode, self.detail = "idle", ""
        self._stop = threading.Event()
        self.snap_lock = threading.Lock()
        self.running = False
        self.last_request = 0.0
        self._lock = threading.Lock()

    def start(self):
        with self._lock:
            if self.running:
                return
            self.running = True
            self._stop = threading.Event()
            self.mode = "starting"
            threading.Thread(target=self._run, args=(self._stop,), daemon=True).start()

    def stop(self):
        with self._lock:
            self._stop.set()
            self.running = False
            self.mode = "idle"

    def touch(self):
        """A viewer wants frames: note the time and make sure a decoder is running."""
        self.last_request = time.time()
        if not self.running:
            self.start()

    def idle_check(self):
        if self.running and time.time() - self.last_request > self.IDLE_STOP_SECONDS:
            self.stop()
            self.detail = "stopped (no viewers)"

    def _publish(self, jpeg):
        with self.cond:
            self.frame, self.frame_no, self.ts = jpeg, self.frame_no + 1, time.time()
            self.cond.notify_all()

    def wait_frame(self, after_no, timeout=5.0):
        with self.cond:
            if self.frame_no <= after_no:
                self.cond.wait(timeout)
            return self.frame, self.frame_no

    def hd_snapshot(self):
        """A full-resolution still. Best source first:
        1. the latest frame of a running full-resolution decoder (instant);
        2. one frame grabbed from the main RTSP stream with ffmpeg (some cameras' snapshot.cgi is only 704x480);
        3. snapshot.cgi, retried, because Dahua cameras occasionally drop that request."""
        if self.running and self.mode == "full" and self.frame and time.time() - self.ts < 3:
            return self.frame
        if shutil.which("ffmpeg"):
            host = self.cam.host.split(":")[0]
            url = (f"rtsp://{urllib.parse.quote(self.cam.user, safe='')}:{urllib.parse.quote(self.cam.password, safe='')}"
                   f"@{host}:554/cam/realmonitor?channel=1&subtype=0")
            cmd = [shutil.which("ffmpeg"), "-nostdin", "-loglevel", "error", "-rtsp_transport", "tcp", "-i", url,
                   "-an", "-frames:v", "1", "-q:v", "2", "-f", "image2", "pipe:1"]
            try:
                p = subprocess.run(cmd, capture_output=True, timeout=15)
                if p.returncode == 0 and p.stdout[:2] == b"\xff\xd8":
                    return p.stdout
            except Exception:
                pass
        with self.snap_lock:
            last = None
            for attempt in range(3):
                try:
                    st, ctype, body = self.cam.client.get("/cgi-bin/snapshot.cgi?channel=1", timeout=12)
                    if body[:2] == b"\xff\xd8":
                        return body
                    last = RuntimeError("camera returned something that is not a JPEG")
                except Exception as e:
                    last = e
                time.sleep(0.7)
            raise last

    def _find_mjpeg_subtype(self):
        try:
            cfg = self.cam.get_config("Encode")
        except Exception:
            return None
        for i in range(3):
            if cfg.get(f"Encode[0].ExtraFormat[{i}].Video.Compression") == "MJPG" and cfg.get(f"Encode[0].ExtraFormat[{i}].VideoEnable") == "true":
                res = cfg.get(f"Encode[0].ExtraFormat[{i}].Video.resolution", "")
                self.detail = f"substream {i + 1}{' ' + res if res else ''}"
                return i + 1
        return None

    def _run(self, stop):
        mjpeg_failures = rtsp_failures = 0
        while not stop.is_set():
            if self.cam.quality == "full" and shutil.which("ffmpeg") and rtsp_failures < 3:
                if self._run_rtsp(stop, subtype=0, fps=6, q=4, label="main stream (full resolution) via ffmpeg"):
                    rtsp_failures = 0
                else:
                    rtsp_failures += 1
                    stop.wait(2)
                continue
            sub = self._find_mjpeg_subtype()
            if sub is not None and mjpeg_failures < 3:
                if self._run_mjpeg(stop, sub):
                    mjpeg_failures = 0
                else:
                    mjpeg_failures += 1
                    stop.wait(2)
                continue
            if shutil.which("ffmpeg") and rtsp_failures < 3:
                if self._run_rtsp(stop):
                    rtsp_failures = 0
                else:
                    rtsp_failures += 1
                    stop.wait(2)
                continue
            # last resort: poll stills for a while, then look again (ffmpeg may have been installed meanwhile)
            self._run_snapshots(stop, max_seconds=60)
            mjpeg_failures = rtsp_failures = 0
        with self._lock:
            if self._stop is stop:
                self.running = False
                self.mode = "idle"

    def _run_rtsp(self, stop, subtype=1, fps=8, q=5, label="substream via ffmpeg"):
        """Decode one of the camera's H.264/H.265 streams with ffmpeg and re-encode to JPEG frames."""
        host = self.cam.host.split(":")[0]
        url = (f"rtsp://{urllib.parse.quote(self.cam.user, safe='')}:{urllib.parse.quote(self.cam.password, safe='')}"
               f"@{host}:554/cam/realmonitor?channel=1&subtype={subtype}")
        cmd = [shutil.which("ffmpeg"), "-nostdin", "-loglevel", "error", "-rtsp_transport", "tcp", "-fflags", "nobuffer",
               "-flags", "low_delay", "-threads", "2", "-i", url, "-an", "-vf", f"fps={fps}", "-q:v", str(q), "-f", "mjpeg", "pipe:1"]
        got = 0
        try:
            p = subprocess.Popen(cmd, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL)
        except Exception as ex:
            self.detail = f"ffmpeg failed to start: {ex.__class__.__name__}"
            return False
        self.mode, self.detail = ("full" if subtype == 0 else "rtsp"), label
        buf = b""
        try:
            while not stop.is_set():
                chunk = p.stdout.read1(65536) if hasattr(p.stdout, "read1") else p.stdout.read(65536)
                if not chunk:
                    break
                buf += chunk
                while True:
                    s = buf.find(b"\xff\xd8")
                    if s < 0:
                        buf = buf[-2:]
                        break
                    e = buf.find(b"\xff\xd9", s + 2)
                    if e < 0:
                        if s > 0:
                            buf = buf[s:]
                        break
                    self._publish(buf[s:e + 2]); got += 1
                    buf = buf[e + 2:]
        finally:
            try:
                p.terminate(); p.wait(timeout=3)
            except Exception:
                try:
                    p.kill()
                except Exception:
                    pass
        if got == 0:
            self.detail = "rtsp stream produced no frames"
        return got > 10

    def _run_mjpeg(self, stop, sub):
        """Returns True if the stream ran for a while (so a reconnect is normal), False if it never produced frames."""
        got = 0
        try:
            r = self.cam.client.open(f"/cgi-bin/mjpg/video.cgi?channel=1&subtype={sub}", timeout=15)
            self.mode = "mjpeg"
            buf = b""
            while not stop.is_set():
                chunk = r.read1(65536) if hasattr(r, "read1") else r.read(65536)
                if not chunk:
                    break
                buf += chunk
                while True:
                    s = buf.find(b"\xff\xd8")
                    if s < 0:
                        buf = buf[-2:]
                        break
                    e = buf.find(b"\xff\xd9", s + 2)
                    if e < 0:
                        if s > 0:
                            buf = buf[s:]
                        break
                    self._publish(buf[s:e + 2]); got += 1
                    buf = buf[e + 2:]
            r.close()
        except Exception as ex:
            self.detail = f"mjpeg error: {ex.__class__.__name__}"
        return got > 10

    def _run_snapshots(self, stop, max_seconds=None):
        self.mode = "snapshots"
        self.detail = "snapshot polling"
        started = time.time()
        while not stop.is_set() and (max_seconds is None or time.time() - started < max_seconds):
            t0 = time.time()
            try:
                self._publish(self.hd_snapshot())
            except Exception as ex:
                self.detail = f"snapshot error: {ex.__class__.__name__}"
                stop.wait(1.5)
                continue
            stop.wait(max(0.05, 0.25 - (time.time() - t0)))


# ----------------------------------------------------------------------------- camera
class Camera:
    def __init__(self, host, user, password, name=None, quality="full"):
        self.host, self.user, self.password = host, user, password
        self.name = name or host
        self.quality = quality if quality in ("full", "fast") else "full"
        self.client = DigestClient(host, user, password)
        self.info, self.error = {}, None
        self.motion = {"active": False, "last_start": None, "last_stop": None, "stream": "stopped", "events": 0}
        self._stop = threading.Event()
        self._ev_thread = None
        self.frames = FrameSource(self)

    def connect(self):
        try:
            info = {}
            for action in ("getSystemInfo", "getDeviceType", "getSoftwareVersion"):
                st, _, body = self.client.get(f"/cgi-bin/magicBox.cgi?action={action}")
                info.update(parse_table(body.decode(errors="replace")))
            self.info, self.error = info, None
            if self.name == self.host and info.get("deviceType"):
                self.name = f"{info['deviceType']} ({self.host})"
            self.start_events()
            return True
        except urllib.error.HTTPError as e:
            self.error = "wrong username or password" if e.code == 401 else f"camera HTTP {e.code}"
        except Exception as e:
            self.error = f"unreachable: {e.__class__.__name__}"
        return False

    def summary(self):
        return {"id": self.host, "host": self.host, "name": self.name, "user": self.user,
                "type": self.info.get("deviceType"), "version": self.info.get("version"),
                "connected": self.error is None and bool(self.info), "error": self.error, "motion": self.motion, "quality": self.quality,
                "video": {"mode": self.frames.mode, "detail": self.frames.detail, "age": round(time.time() - self.frames.ts, 1) if self.frames.ts else None}}

    def set_quality(self, quality):
        if quality not in ("full", "fast") or quality == self.quality:
            return
        self.quality = quality
        was_running = self.frames.running
        self.frames.stop()
        self.frames = FrameSource(self)
        if was_running:
            self.frames.touch()

    def get_config(self, name):
        st, _, body = self.client.get(f"/cgi-bin/configManager.cgi?action=getConfig&name={urllib.parse.quote(name)}")
        return parse_table(body.decode(errors="replace"))

    def set_config(self, params):
        q = "&".join(f"{urllib.parse.quote(k, safe='[].')}={urllib.parse.quote(str(v), safe='')}" for k, v in params.items())
        return self.set_config_raw(q)

    def set_config_raw(self, query):
        st, _, body = self.client.get(f"/cgi-bin/configManager.cgi?action=setConfig&{query}")
        return body.decode(errors="replace").strip()

    def stop(self):
        self._stop.set()
        self.frames.stop()

    def start_events(self):
        self._stop.set()
        self._stop = threading.Event()
        self._ev_thread = threading.Thread(target=self._event_loop, args=(self._stop,), daemon=True)
        self._ev_thread.start()

    def _event_loop(self, stop):
        while not stop.is_set():
            try:
                self.motion["stream"] = "connecting"
                r = self.client.open("/cgi-bin/eventManager.cgi?action=attach&codes=[VideoMotion,SmartMotionHuman,SmartMotionVehicle]&heartbeat=5", timeout=90)
                self.motion["stream"] = "connected"
                buf = b""
                while not stop.is_set():
                    chunk = r.read1(4096) if hasattr(r, "read1") else r.read(4096)
                    if not chunk:
                        break
                    buf += chunk
                    while b"\n" in buf:
                        line, buf = buf.split(b"\n", 1)
                        m = re.match(r"Code=(VideoMotion|SmartMotion\w*);action=(\w+)", line.decode(errors="replace").strip())
                        if m:
                            now = time.time()
                            self.motion["events"] += 1
                            if m.group(2) == "Start":
                                self.motion.update(active=True, last_start=now, code=m.group(1))
                            elif m.group(2) == "Stop":
                                self.motion.update(active=False, last_stop=now)
                r.close()
            except socket.timeout:
                # older firmware sends no heartbeat; a quiet stream simply times out and we reconnect
                self.motion["stream"] = "reconnecting"
                stop.wait(1)
            except Exception as e:
                self.motion["stream"] = f"error: {e.__class__.__name__}"
                stop.wait(5)
        self.motion["stream"] = "stopped"


class Registry:
    def __init__(self):
        self.cams, self.lock = {}, threading.Lock()

    def add(self, host, user, password, name=None, quality=None):
        """Connect a camera; on success it replaces any existing entry, on failure a working entry is kept."""
        old = self.cams.get(host)
        cam = Camera(host, user, password, name or (old.name if old and old.name != host else None),
                     quality or (old.quality if old else "full"))
        ok = cam.connect()
        with self.lock:
            old = self.cams.get(host)
            if ok or old is None or old.error:
                if old:
                    old.stop()
                self.cams[host] = cam
        return cam

    def remove(self, host):
        with self.lock:
            cam = self.cams.pop(host, None)
        if cam:
            cam.stop()

    def get(self, host):
        return self.cams.get(host)

    def save(self):
        os.makedirs(CONF_DIR, exist_ok=True)
        data = [{"host": c.host, "user": c.user, "password": c.password, "name": c.name, "quality": c.quality} for c in self.cams.values()]
        with open(CONF_FILE, "w") as f:
            json.dump(data, f, indent=1)
        os.chmod(CONF_FILE, 0o600)

    def start_janitor(self):
        def loop():
            while True:
                time.sleep(10)
                for cam in list(self.cams.values()):
                    try:
                        cam.frames.idle_check()
                    except Exception:
                        pass
        threading.Thread(target=loop, daemon=True).start()

    def load(self):
        old = os.path.join(CONF_DIR, "camera.json")   # single-camera file from the first version of this tool
        if os.path.exists(old) and not os.path.exists(CONF_FILE):
            try:
                with open(old) as f:
                    d = json.load(f)
                os.makedirs(CONF_DIR, exist_ok=True)
                with open(CONF_FILE, "w") as f:
                    json.dump([{"host": d["host"], "user": d["user"], "password": d["password"], "name": None}], f, indent=1)
                os.chmod(CONF_FILE, 0o600)
                os.remove(old)
                print("[info] migrated saved login from camera.json", flush=True)
            except Exception as e:
                print(f"[info] could not migrate camera.json: {e}", flush=True)
        try:
            with open(CONF_FILE) as f:
                data = json.load(f)
        except Exception:
            return
        for d in data:
            threading.Thread(target=self.add, args=(d["host"], d["user"], d["password"], d.get("name"), d.get("quality")), daemon=True).start()


REG = Registry()


# ----------------------------------------------------------------------------- motion zones: geometry
# The cameras detect motion on a 22 x 18 grid. A zone is designed as free shapes (rectangles, polygons,
# painted cells) in picture-relative coordinates (0..1), then snapped to that grid. Rounding "out" arms
# every cell a shape touches, "in" only cells the shape covers completely.
COLS, ROWS = 22, 18
CAM_MAX = 8191                      # camera window coordinates run 0..8191 in both directions
FULL_ROW = (1 << COLS) - 1
MAX_WINDOWS = 4
RECT_MODELS = ("LNB8111",)          # 2017/2018 Lorex firmware: a window is one rectangle, cell masks are ignored


def _clamp01(v):
    try:
        return min(1.0, max(0.0, float(v)))
    except (TypeError, ValueError):
        return 0.0


def _point_in_poly(x, y, pts):
    inside = False
    n = len(pts)
    for i in range(n):
        x1, y1 = pts[i]
        x2, y2 = pts[(i + 1) % n]
        if (y1 > y) != (y2 > y):
            xi = x1 + (y - y1) * (x2 - x1) / (y2 - y1)
            if x < xi:
                inside = not inside
    return inside


def _rect_cells(x1, y1, x2, y2, rounding):
    x1, x2 = sorted((_clamp01(x1), _clamp01(x2)))
    y1, y2 = sorted((_clamp01(y1), _clamp01(y2)))
    eps = 1e-3   # in cells: shapes stored with 5 decimals land within 0.0002 cell of a grid line
    if rounding == "in":
        c1, c2 = math.ceil(x1 * COLS - eps), math.floor(x2 * COLS + eps) - 1
        r1, r2 = math.ceil(y1 * ROWS - eps), math.floor(y2 * ROWS + eps) - 1
    else:
        c1, c2 = math.floor(x1 * COLS + eps), math.ceil(x2 * COLS - eps) - 1
        r1, r2 = math.floor(y1 * ROWS + eps), math.ceil(y2 * ROWS - eps) - 1
    c1, c2, r1, r2 = max(0, c1), min(COLS - 1, c2), max(0, r1), min(ROWS - 1, r2)
    cells = [0] * ROWS
    if c2 < c1 or r2 < r1:
        return cells
    mask = ((1 << (c2 - c1 + 1)) - 1) << c1
    for r in range(r1, r2 + 1):
        cells[r] = mask
    return cells


def _poly_cells(pts, rounding, n=7):
    pts = [(_clamp01(p[0]), _clamp01(p[1])) for p in pts if isinstance(p, (list, tuple)) and len(p) >= 2]
    cells = [0] * ROWS
    if len(pts) < 3:
        return cells
    xs, ys = [p[0] for p in pts], [p[1] for p in pts]
    c_lo, c_hi = max(0, math.floor(min(xs) * COLS)), min(COLS - 1, math.ceil(max(xs) * COLS) - 1)
    r_lo, r_hi = max(0, math.floor(min(ys) * ROWS)), min(ROWS - 1, math.ceil(max(ys) * ROWS) - 1)
    e = 1e-3
    samples = [e + i * (1 - 2 * e) / (n - 1) for i in range(n)] if rounding == "in" else [(i + 0.5) / n for i in range(n)]
    w, h = 1 / COLS, 1 / ROWS
    for r in range(r_lo, r_hi + 1):
        for c in range(c_lo, c_hi + 1):
            x0, y0 = c * w, r * h
            hits = sum(1 for sy in samples for sx in samples if _point_in_poly(x0 + sx * w, y0 + sy * h, pts))
            if rounding == "in":
                ok = hits == n * n
            else:
                ok = hits > 0 or any(x0 <= px <= x0 + w and y0 <= py <= y0 + h for px, py in pts)
            if ok:
                cells[r] |= 1 << c
    return cells


def rasterize(shapes, rounding):
    """Cells (18 row masks, bit c = column c counted from the LEFT) covered by a list of shapes."""
    cells = [0] * ROWS
    for s in shapes or []:
        t = s.get("type")
        if t == "rect":
            sc = _rect_cells(s.get("x1"), s.get("y1"), s.get("x2"), s.get("y2"), rounding)
        elif t == "poly":
            sc = _poly_cells(s.get("pts") or [], rounding)
        elif t == "cells":
            rows = [int(v) & FULL_ROW for v in (s.get("rows") or [])][:ROWS]
            sc = rows + [0] * (ROWS - len(rows))
        else:
            continue
        cells = [a | b for a, b in zip(cells, sc)]
    return cells


def cells_to_rects(cells):
    """Cover a cell set with few rectangles: each step takes the rectangle inside the set that covers the most
    still-uncovered cells (rectangles may overlap). Returns (c1, r1, c2, r2), inclusive."""
    inside = [[(cells[r] >> c) & 1 for c in range(COLS)] for r in range(ROWS)]
    left = [row[:] for row in inside]
    rects = []
    while any(any(row) for row in left):
        pre = [[0] * (COLS + 1) for _ in range(ROWS)]          # prefix sums of still-uncovered cells per row
        for r in range(ROWS):
            for c in range(COLS):
                pre[r][c + 1] = pre[r][c] + left[r][c]
        best = None
        for r1 in range(ROWS):
            for c1 in range(COLS):
                if not inside[r1][c1]:
                    continue
                maxc = COLS - 1
                for r2 in range(r1, ROWS):
                    if not inside[r2][c1]:
                        break
                    c = c1
                    while c < maxc and inside[r2][c + 1]:
                        c += 1
                    maxc = c
                    gain = sum(pre[r][maxc + 1] - pre[r][c1] for r in range(r1, r2 + 1))
                    area = (maxc - c1 + 1) * (r2 - r1 + 1)
                    key = (gain, area)
                    if gain and (best is None or key > best[0]):
                        best = (key, c1, r1, maxc, r2)
        if not best:
            break
        _, c1, r1, c2, r2 = best
        rects.append((c1, r1, c2, r2))
        for r in range(r1, r2 + 1):
            for c in range(c1, c2 + 1):
                left[r][c] = 0
    return rects


def rect_to_window(c1, r1, c2, r2):
    """Grid rectangle -> camera Window [x1, y1, x2, y2] on the 0..8191 scale (as the cameras' own UI writes it)."""
    x1 = math.floor(c1 * CAM_MAX / COLS)
    x2 = min(CAM_MAX, math.ceil((c2 + 1) * CAM_MAX / COLS))
    y1 = math.floor(r1 * CAM_MAX / ROWS)
    y2 = min(CAM_MAX, math.ceil((r2 + 1) * CAM_MAX / ROWS))
    return [x1, y1, x2, y2]


def window_to_cells(win):
    try:
        x1, y1, x2, y2 = [int(v) for v in win]
    except (TypeError, ValueError):
        return [0] * ROWS
    if x2 <= x1 or y2 <= y1:
        return [0] * ROWS
    c1, c2 = round(x1 * COLS / CAM_MAX), round(x2 * COLS / CAM_MAX) - 1
    r1, r2 = round(y1 * ROWS / CAM_MAX), round(y2 * ROWS / CAM_MAX) - 1
    c1, c2, r1, r2 = max(0, c1), min(COLS - 1, max(c1, c2)), max(0, r1), min(ROWS - 1, max(r1, r2))
    mask = ((1 << (c2 - c1 + 1)) - 1) << c1
    return [mask if r1 <= r <= r2 else 0 for r in range(ROWS)]


def cells_bbox_window(cells):
    rows = [r for r in range(ROWS) if cells[r]]
    if not rows:
        return [0, 0, 0, 0]
    union = 0
    for v in cells:
        union |= v
    cols = [c for c in range(COLS) if (union >> c) & 1]
    return rect_to_window(cols[0], rows[0], cols[-1], rows[-1])


def mirror_cells(cells):
    """The cameras store a row with bit 21 = LEFTMOST column; this tool keeps bit 0 = leftmost. Self-inverse."""
    return [sum(((v >> c) & 1) << (COLS - 1 - c) for c in range(COLS)) for v in cells]


def rect_rel(c1, r1, c2, r2):
    return [c1 / COLS, r1 / ROWS, (c2 + 1) / COLS, (r2 + 1) / ROWS]


def fmt_rel(v):
    """Frigate decides relative-vs-pixel coordinates by string comparison with '1.0', so never emit '1.000'."""
    s = f"{v:.3f}".rstrip("0")
    return s + "0" if s.endswith(".") else s


def rel_rect_polygon(x1, y1, x2, y2):
    return ",".join(fmt_rel(v) for v in (x1, y1, x2, y1, x2, y2, x1, y2))


def poly_coords(pts):
    """A Frigate coordinate string for a list of relative points."""
    return ",".join(fmt_rel(v) for p in pts for v in p)


def shape_polygons(shapes):
    """The exact outlines of shapes as lists of relative points (painted cells become their rectangles)."""
    out = []
    for s in shapes or []:
        t = s.get("type")
        if t == "rect":
            x1, x2 = sorted((_clamp01(s.get("x1")), _clamp01(s.get("x2"))))
            y1, y2 = sorted((_clamp01(s.get("y1")), _clamp01(s.get("y2"))))
            if x2 - x1 > 1e-4 and y2 - y1 > 1e-4:
                out.append([[x1, y1], [x2, y1], [x2, y2], [x1, y2]])
        elif t == "poly":
            pts = [[_clamp01(p[0]), _clamp01(p[1])] for p in (s.get("pts") or []) if isinstance(p, (list, tuple)) and len(p) >= 2]
            if len(pts) >= 3:
                out.append(pts)
        elif t == "cells":
            rows = [int(v) & FULL_ROW for v in (s.get("rows") or [])][:ROWS]
            for r in cells_to_rects(rows + [0] * (ROWS - len(rows))):
                x1, y1, x2, y2 = rect_rel(*r)
                out.append([[x1, y1], [x2, y1], [x2, y2], [x1, y2]])
    return out


def cell_count(cells):
    return sum(bin(v).count("1") for v in cells)


# ----------------------------------------------------------------------------- motion zones: camera side
def camera_encoding(cam, design=None):
    forced = (design or {}).get("encoding")
    if forced in ("rect", "cells"):
        return forced
    t = (cam.info.get("deviceType") or "").upper()
    return "rect" if any(t.startswith(m) for m in RECT_MODELS) else "cells"


def read_zones(cam):
    """The camera's motion windows, normalised: per window its cells (bit 0 = left) both ways the firmware can mean them."""
    cfg = cam.get_config("MotionDetect")
    if "MotionDetect[0].Enable" not in cfg:
        err = next((v for k, v in cfg.items() if k.startswith("__error__")), None)
        raise ValueError("camera returned no motion config" + (f" ({err})" if err else ""))
    wins = {}
    for k, v in cfg.items():
        m = re.match(r"MotionDetect\[0\]\.MotionDetectWindow\[(\d+)\]\.(.+)$", k)
        if not m:
            continue
        i, f = int(m.group(1)), m.group(2)
        if i >= MAX_WINDOWS:
            continue
        w = wins.setdefault(i, {"slot": i, "name": f"Region{i + 1}", "sens": 60, "thr": 5, "region": [0] * ROWS, "window": [0, 0, 0, 0]})
        r = re.match(r"Region\[(\d+)\]$", f)
        wm = re.match(r"Window\[(\d+)\]$", f)
        try:
            if r and int(r.group(1)) < ROWS:
                w["region"][int(r.group(1))] = int(v) & FULL_ROW
            elif wm and int(wm.group(1)) < 4:
                w["window"][int(wm.group(1))] = int(v)
            elif f == "Name":
                w["name"] = v
            elif f == "Sensitive":
                w["sens"] = int(v)
            elif f == "Threshold":
                w["thr"] = int(v)
        except ValueError:
            pass
    legacy = not wins
    if legacy:   # single-region firmware
        region = [0] * ROWS
        for k, v in cfg.items():
            r = re.match(r"MotionDetect\[0\]\.Region\[(\d+)\]$", k)
            if r and int(r.group(1)) < ROWS:
                region[int(r.group(1))] = int(v) & FULL_ROW
        wins[0] = {"slot": 0, "name": "Region", "sens": int(cfg.get("MotionDetect[0].Sensitive", 60) or 60),
                   "thr": int(cfg.get("MotionDetect[0].Level", 3) or 3), "region": region, "window": [0, 0, 0, 0]}
    out = []
    for i in sorted(wins):
        w = wins[i]
        w["cells_region"] = mirror_cells(w["region"])
        w["cells_window"] = window_to_cells(w["window"])
        out.append(w)
    return {"enable": cfg.get("MotionDetect[0].Enable") == "true", "windows": out, "legacy": legacy}


def effective_cells(window, encoding):
    return window["cells_window"] if encoding == "rect" else window["cells_region"]


def design_from_camera(state, encoding):
    """Turn what the camera holds into an editable design: one rectangle shape per window on the older
    cameras (consecutive windows named 'X', 'X 2', 'X 3' with the same settings fold into one zone), painted cells otherwise."""
    zones = []
    for w in state["windows"]:
        cells = effective_cells(w, encoding)
        if not any(cells):
            continue
        if encoding == "rect":   # the window as a grid-aligned rectangle (the camera's 0..8191 numbers are rounded cell edges)
            cols = [c for c in range(COLS) if (cells[[r for r in range(ROWS) if cells[r]][0]] >> c) & 1]
            rows = [r for r in range(ROWS) if cells[r]]
            shape = {"type": "rect", "x1": round(cols[0] / COLS, 5), "y1": round(rows[0] / ROWS, 5), "x2": round((cols[-1] + 1) / COLS, 5), "y2": round((rows[-1] + 1) / ROWS, 5)}
        else:
            shape = {"type": "cells", "rows": cells}
        m = re.match(r"^(.*) (\d+)$", w["name"])
        if m and zones and zones[-1]["name"] == m.group(1) and zones[-1]["sens"] == w["sens"] and zones[-1]["thr"] == w["thr"]:
            zones[-1]["shapes"].append(shape)
        else:
            zones.append({"name": w["name"], "sens": w["sens"], "thr": w["thr"], "shapes": [shape]})
    if not zones:
        first = state["windows"][0] if state["windows"] else {"name": "Region1", "sens": 45, "thr": 15}
        zones.append({"name": first["name"], "sens": first["sens"], "thr": first["thr"], "shapes": []})
    return {"rounding": "out", "zones": zones, "encoding": "auto", "frigate": {"name": "", "enabled": True, "objects": True}}


def plan_zones(design, encoding, legacy=False):
    """mode "watch": the shapes are the armed area. mode "ignore": the shapes are what to leave out (like Frigate's
    own mask editor); the camera is armed everywhere else and Frigate gets the shapes themselves, exactly as drawn."""
    rounding = "in" if (design.get("rounding") == "in") else "out"
    mode = "ignore" if design.get("mode") == "ignore" else "watch"
    zones, warnings = [], []
    for z in (design.get("zones") or [])[:MAX_WINDOWS]:
        cells = rasterize(z.get("shapes"), rounding)
        if mode == "ignore":
            cells = [FULL_ROW & ~v for v in cells]
        name = re.sub(r"[&=%\r\n]", "", str(z.get("name") or "Region")).strip()[:31] or "Region"
        try:
            sens, thr = int(z.get("sens", 45)), int(z.get("thr", 15))
        except (TypeError, ValueError):
            sens, thr = 45, 15
        zones.append({"name": name, "sens": max(0, min(100, sens)), "thr": max(0, min(100, thr)), "cells": cells,
                      "rects": cells_to_rects(cells), "count": cell_count(cells)})
    windows = []
    if encoding == "rect":
        for zi, z in enumerate(zones):
            for j, (c1, r1, c2, r2) in enumerate(z["rects"]):
                windows.append({"zone": zi, "name": z["name"] if j == 0 else f"{z['name']} {j + 1}", "sens": z["sens"], "thr": z["thr"],
                                "window": rect_to_window(c1, r1, c2, r2), "cells": _rect_cells(c1 / COLS, r1 / ROWS, (c2 + 1) / COLS, (r2 + 1) / ROWS, "out")})
        if len(windows) > MAX_WINDOWS:
            warnings.append(f"These shapes need {len(windows)} rectangles but this camera takes {MAX_WINDOWS}. Simplify a shape, merge zones or change the rounding.")
    else:
        for zi, z in enumerate(zones):
            windows.append({"zone": zi, "name": z["name"], "sens": z["sens"], "thr": z["thr"], "window": cells_bbox_window(z["cells"]), "cells": z["cells"]})
    if legacy and len(zones) > 1:
        warnings.append("This camera has a single motion region; only the first zone is sent.")
    union = [0] * ROWS
    for z in zones:
        union = [a | b for a, b in zip(union, z["cells"])]
    outside = [rect_rel(*r) for r in cells_to_rects([FULL_ROW & ~v for v in union])]
    if mode == "ignore":
        masks = []
        for z in (design.get("zones") or [])[:MAX_WINDOWS]:
            masks.extend(shape_polygons(z.get("shapes")))
        if len(zones) > 1:
            warnings.append("With shapes marking areas to ignore, keep a single zone: each zone is armed everywhere outside its own shapes.")
    else:
        masks = [[[x1, y1], [x2, y1], [x2, y2], [x1, y2]] for x1, y1, x2, y2 in outside]
    return {"encoding": encoding, "rounding": rounding, "mode": mode, "zones": zones, "windows": windows, "union": union,
            "outside": outside, "masks": masks, "warnings": warnings, "fits": len(windows) <= MAX_WINDOWS,
            "armed": cell_count(union), "total": COLS * ROWS}


def camera_params(plan, enable, legacy=False):
    """The configManager parameters that put this plan on the camera (unused window slots are cleared)."""
    p = {"MotionDetect[0].Enable": "true" if enable else "false"}
    if legacy:
        z = plan["zones"][0] if plan["zones"] else {"cells": [0] * ROWS, "sens": 45, "thr": 15}
        for r, v in enumerate(mirror_cells(z["cells"])):
            p[f"MotionDetect[0].Region[{r}]"] = v
        p["MotionDetect[0].Sensitive"] = z["sens"]
        p["MotionDetect[0].Level"] = z["thr"]
        return p
    for slot in range(MAX_WINDOWS):
        b = f"MotionDetect[0].MotionDetectWindow[{slot}]"
        w = plan["windows"][slot] if slot < len(plan["windows"]) else None
        if w:
            p[f"{b}.Name"], p[f"{b}.Sensitive"], p[f"{b}.Threshold"] = w["name"], w["sens"], w["thr"]
            for k in range(4):
                p[f"{b}.Window[{k}]"] = w["window"][k]
            if plan["encoding"] != "rect":
                for r, v in enumerate(mirror_cells(w["cells"])):
                    p[f"{b}.Region[{r}]"] = v
        else:
            p[f"{b}.Name"] = f"Region{slot + 1}"
            for k in range(4):
                p[f"{b}.Window[{k}]"] = 0
            if plan["encoding"] != "rect":
                for r in range(ROWS):
                    p[f"{b}.Region[{r}]"] = 0
    return p


def verify_camera(cam, plan, enable, legacy=False):
    """Read the camera back and compare slot by slot with what was sent."""
    state = read_zones(cam)
    problems = []
    if state["enable"] != enable:
        problems.append(f"Enable is {'on' if state['enable'] else 'off'} on the camera")
    if legacy:
        want = plan["zones"][0]["cells"] if plan["zones"] else [0] * ROWS
        got = state["windows"][0]["cells_region"] if state["windows"] else [0] * ROWS
        if want != got:
            problems.append("the region on the camera differs from the design")
        return {"ok": not problems, "problems": problems, "state": state}
    by_slot = {w["slot"]: w for w in state["windows"]}
    for slot in range(MAX_WINDOWS):
        want = plan["windows"][slot] if slot < len(plan["windows"]) else None
        got = by_slot.get(slot)
        if got is None:
            if want:
                problems.append(f"window {slot + 1} missing on the camera")
            continue
        if plan["encoding"] == "rect":
            gw, ww = got["window"], (want["window"] if want else [0, 0, 0, 0])
            if any(abs(a - b) > 4 for a, b in zip(gw, ww)):
                problems.append(f"window {slot + 1}: camera holds {gw}, sent {ww}")
        else:
            if got["cells_region"] != (want["cells"] if want else [0] * ROWS):
                problems.append(f"window {slot + 1}: cells on the camera differ from the design")
        if want and got["name"] != want["name"]:
            problems.append(f"window {slot + 1}: name is {got['name']!r}, sent {want['name']!r}")
        if want and (got["sens"], got["thr"]) != (want["sens"], want["thr"]):
            problems.append(f"window {slot + 1}: sensitivity/threshold {got['sens']}/{got['thr']}, sent {want['sens']}/{want['thr']}")
    return {"ok": not problems, "problems": problems, "state": state}


def camera_matches(state, plan, enable, encoding):
    if state["enable"] != enable:
        return False
    union = [0] * ROWS
    for w in state["windows"]:
        union = [a | b for a, b in zip(union, effective_cells(w, encoding))]
    return union == plan["union"]


def set_config_chunked(cam, params, budget=600):
    """Send configManager parameters in requests of at most `budget` characters: the 2017 firmware silently
    drops everything past roughly 1000 characters of a request. Returns the list of camera replies."""
    pairs = [f"{urllib.parse.quote(k, safe='[].')}={urllib.parse.quote(str(v), safe='')}" for k, v in params.items()]
    results, chunk, size = [], [], 0
    for p in pairs:
        if chunk and size + len(p) + 1 > budget:
            results.append(cam.set_config_raw("&".join(chunk)))
            chunk, size = [], 0
        chunk.append(p)
        size += len(p) + 1
    if chunk:
        results.append(cam.set_config_raw("&".join(chunk)))
    return results


# ----------------------------------------------------------------------------- saved zone designs + settings
class Store:
    """Per-camera zone designs and the tool's settings, kept beside the camera logins."""
    def __init__(self):
        self.designs, self.settings, self.lock = {}, {}, threading.Lock()

    def load(self):
        for attr, path in (("designs", ZONES_FILE), ("settings", SETTINGS_FILE)):
            try:
                with open(path) as f:
                    setattr(self, attr, json.load(f) or {})
            except Exception:
                setattr(self, attr, {})

    def _write(self, path, data):
        os.makedirs(CONF_DIR, exist_ok=True)
        tmp = path + ".tmp"
        with open(tmp, "w") as f:
            json.dump(data, f, indent=1)
        os.chmod(tmp, 0o600)
        os.replace(tmp, path)

    def design(self, host):
        return self.designs.get(host)

    def set_design(self, host, design):
        with self.lock:
            self.designs[host] = design
            self._write(ZONES_FILE, self.designs)

    def set_settings(self, **kw):
        with self.lock:
            for k, v in kw.items():
                if v is None:
                    continue
                self.settings[k] = v
            self._write(SETTINGS_FILE, self.settings)

    def public_settings(self):
        return {"frigate_url": self.settings.get("frigate_url", ""), "frigate_user": self.settings.get("frigate_user", ""),
                "frigate_password_set": bool(self.settings.get("frigate_password"))}


STORE = Store()


def clean_design(d):
    """Only the fields we know, with sane types; shapes are kept as sent (validated by rasterize)."""
    out = {"rounding": "in" if d.get("rounding") == "in" else "out", "mode": "ignore" if d.get("mode") == "ignore" else "watch",
           "encoding": d.get("encoding") if d.get("encoding") in ("rect", "cells") else "auto", "zones": []}
    for z in (d.get("zones") or [])[:MAX_WINDOWS]:
        shapes = []
        for s in (z.get("shapes") or [])[:64]:
            if not isinstance(s, dict):
                continue
            t = s.get("type")
            if t == "rect":
                shapes.append({"type": "rect", **{k: round(_clamp01(s.get(k)), 5) for k in ("x1", "y1", "x2", "y2")}})
            elif t == "poly":
                pts = [[round(_clamp01(p[0]), 5), round(_clamp01(p[1]), 5)] for p in (s.get("pts") or []) if isinstance(p, (list, tuple)) and len(p) >= 2][:200]
                if len(pts) >= 3:
                    shapes.append({"type": "poly", "pts": pts})
            elif t == "cells":
                rows = [int(v) & FULL_ROW for v in (s.get("rows") or [])][:ROWS]
                shapes.append({"type": "cells", "rows": rows + [0] * (ROWS - len(rows))})
        try:
            sens, thr = int(z.get("sens", 45)), int(z.get("thr", 15))
        except (TypeError, ValueError):
            sens, thr = 45, 15
        out["zones"].append({"name": str(z.get("name") or "Region")[:31], "sens": sens, "thr": thr, "shapes": shapes})
    fr = d.get("frigate") or {}
    out["frigate"] = {"name": re.sub(r"[^A-Za-z0-9_-]", "", str(fr.get("name") or ""))[:64], "enabled": bool(fr.get("enabled", True)), "objects": bool(fr.get("objects", True))}
    return out


# ----------------------------------------------------------------------------- Frigate
def _supervisor_addon_ip(slug):
    tok = os.environ.get("SUPERVISOR_TOKEN")
    if not tok:
        return None
    for base in ("http://supervisor", "http://172.30.32.2"):
        try:
            req = urllib.request.Request(f"{base}/addons/{slug}/info", headers={"Authorization": f"Bearer {tok}"})
            with urllib.request.urlopen(req, timeout=3) as r:
                return ((json.load(r) or {}).get("data") or {}).get("ip_address")
        except Exception:
            continue
    return None


def _dns_a(name, server="172.30.32.3", timeout=1.5):
    """Tiny DNS A lookup against a chosen server (the standard library cannot pick one). The Supervisor's DNS at
    172.30.32.3 knows the other add-ons' container names; the host's resolver, which a host-network add-on uses, does not."""
    tid = os.urandom(2)
    q = tid + b"\x01\x00\x00\x01\x00\x00\x00\x00\x00\x00"
    for part in name.strip(".").split("."):
        q += bytes([len(part)]) + part.encode()
    q += b"\x00\x00\x01\x00\x01"
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    sock.settimeout(timeout)
    try:
        sock.sendto(q, (server, 53))
        data, _ = sock.recvfrom(512)
    except OSError:
        return None
    finally:
        sock.close()
    if len(data) < 12 or data[:2] != tid or (data[3] & 0x0F) != 0:
        return None

    def skip_name(i):
        while i < len(data):
            n = data[i]
            if n == 0:
                return i + 1
            if n & 0xC0 == 0xC0:
                return i + 2
            i += n + 1
        return i
    try:
        qd, an = struct.unpack(">HH", data[4:8])
        i = 12
        for _ in range(qd):
            i = skip_name(i) + 4
        for _ in range(an):
            i = skip_name(i)
            typ, _cls, _ttl, rdl = struct.unpack(">HHIH", data[i:i + 10])
            i += 10
            if typ == 1 and rdl == 4:
                return ".".join(str(b) for b in data[i:i + 4])
            i += rdl
    except (struct.error, IndexError):
        pass
    return None


class Frigate:
    """Minimal client for Frigate's HTTP API: camera lookup by stream address and mask updates through /api/config/set."""
    DEFAULT_URLS = ("http://ccab4aaf-frigate:5000", "http://127.0.0.1:5000")
    MASK_RE = re.compile(r"outside_zone(_\d+)?")
    _cache = {"url": None, "ts": 0, "miss": 0}

    def __init__(self, url, user="", password="", timeout=6):
        self.url, self.user, self.password, self.timeout = url.rstrip("/"), user or "", password or "", timeout
        self.cookie, self._config = None, None

    @classmethod
    def from_settings(cls):
        s = STORE.settings
        url = (s.get("frigate_url") or "").strip()
        if url:
            if not re.match(r"^https?://", url):
                url = "http://" + url
            return cls(url, s.get("frigate_user"), s.get("frigate_password"))
        if cls._cache["url"] and time.time() - cls._cache["ts"] < 300:
            return cls(cls._cache["url"])
        if time.time() - cls._cache["miss"] < 60:     # nothing answered a minute ago; do not stall every request on DNS again
            raise urllib.error.URLError("no Frigate found at the usual addresses; set its address in the Frigate settings")
        candidates = [u for u in (os.environ.get("FRIGATE_URL"),) if u]
        for ip in (_supervisor_addon_ip("ccab4aaf_frigate"), _dns_a("ccab4aaf-frigate")):
            if ip and f"http://{ip}:5000" not in candidates:
                candidates.append(f"http://{ip}:5000")
        candidates += list(cls.DEFAULT_URLS)
        for u in candidates:
            try:
                f = cls(u, timeout=3)
                f.get("/api/version")
                cls._cache.update(url=u, ts=time.time())
                return f
            except Exception:
                continue
        cls._cache["miss"] = time.time()
        raise urllib.error.URLError("no Frigate found at the usual addresses; set its address in the Frigate settings")

    def _request(self, method, path, body=None, retry_auth=True, text=None, timeout=None):
        data = None
        headers = {"Accept": "application/json"}
        if body is not None:
            data = json.dumps(body).encode()
            headers["Content-Type"] = "application/json"
        elif text is not None:
            data = text.encode()
            headers["Content-Type"] = "text/plain"
        if self.cookie:
            headers["Cookie"] = self.cookie
        req = urllib.request.Request(self.url + path, data=data, method=method, headers=headers)
        try:
            with urllib.request.urlopen(req, timeout=timeout or self.timeout) as r:
                return r.status, r.read()
        except urllib.error.HTTPError as e:
            if e.code == 401 and retry_auth and self.user:
                self.login()
                return self._request(method, path, body, retry_auth=False, text=text, timeout=timeout)
            return e.code, e.read()

    def login(self):
        req = urllib.request.Request(self.url + "/api/login", data=json.dumps({"user": self.user, "password": self.password}).encode(),
                                     method="POST", headers={"Content-Type": "application/json"})
        with urllib.request.urlopen(req, timeout=self.timeout) as r:
            for h, v in r.getheaders():
                if h.lower() == "set-cookie" and "frigate_token=" in v:
                    self.cookie = v.split(";", 1)[0]
        if not self.cookie:
            raise ValueError("Frigate login did not return a token")

    def get(self, path):
        st, body = self._request("GET", path)
        if st != 200:
            raise ValueError(f"Frigate answered HTTP {st} for {path}")
        try:
            return json.loads(body or b"null")
        except ValueError:                       # /api/version answers plain text
            return body.decode(errors="replace").strip()

    def config(self, refresh=False):
        if self._config is None or refresh:
            self._config = self.get("/api/config")
        return self._config

    @staticmethod
    def _hosts_in(url):
        try:
            h = urllib.parse.urlsplit(str(url)).hostname
            return {h} if h else set()
        except Exception:
            return set()

    def camera_hosts(self):
        """{frigate camera name: set of stream hosts}; restreams via go2rtc are followed to the real camera."""
        cfg = self.config()
        streams = (cfg.get("go2rtc") or {}).get("streams") or {}
        out = {}
        for name, cam in (cfg.get("cameras") or {}).items():
            hosts = set()
            for inp in ((cam.get("ffmpeg") or {}).get("inputs") or []):
                path = inp.get("path") if isinstance(inp, dict) else inp
                hs = self._hosts_in(path)
                if hs & {"127.0.0.1", "localhost", "::1"} and "8554" in str(path):
                    key = str(path).rstrip("/").rsplit("/", 1)[-1].split("?")[0]
                    srcs = streams.get(key)
                    for s in (srcs if isinstance(srcs, list) else [srcs]) if srcs else []:
                        hosts |= self._hosts_in(s)
                else:
                    hosts |= hs
            out[name] = hosts
        return out

    def camera_for_host(self, host):
        host = host.split(":")[0]
        for name, hosts in self.camera_hosts().items():
            if host in hosts:
                return name
        return None

    @staticmethod
    def _norm_masks(raw):
        """Frigate stores masks as a string, a list of strings or a dict name -> {coordinates}. -> (form, {name: coords})."""
        if raw in (None, "", [], {}):
            return "none", {}
        if isinstance(raw, str):
            return "list", {"mask_1": raw}
        if isinstance(raw, list):
            return "list", {f"mask_{i + 1}": (m.get("coordinates") if isinstance(m, dict) else m) for i, m in enumerate(raw)}
        if isinstance(raw, dict):
            return "dict", {k: (v.get("coordinates") if isinstance(v, dict) else v) for k, v in raw.items()}
        return "none", {}

    def masks(self, name):
        cam = (self.config().get("cameras") or {}).get(name) or {}
        mform, m = self._norm_masks((cam.get("motion") or {}).get("mask"))
        oform, o = self._norm_masks((cam.get("objects") or {}).get("mask"))
        return {"motion": {"form": mform, "items": m}, "objects": {"form": oform, "items": o}}

    def set_masks(self, name, polygons, motion=True, objects=True):
        """Replace the outside_zone* masks with `polygons` (coordinate strings), keep every other named mask."""
        cur = self.masks(name)
        new_names = ["outside_zone" if i == 0 else f"outside_zone_{i + 1}" for i in range(len(polygons))]
        pairs = []
        for kind, on in (("motion", motion), ("objects", objects)):
            if not on:
                continue
            base = f"cameras.{name}.{kind}.mask"
            form, items = cur[kind]["form"], cur[kind]["items"]
            if form == "list":          # convert the unnamed list into named masks so ours can live beside them
                pairs.append((base, ""))
                for k, v in items.items():
                    if v:
                        pairs.append((f"{base}.{k}.coordinates", v))
            for k, poly in zip(new_names, polygons):
                pairs.append((f"{base}.{k}.coordinates", poly))
            if form == "dict":
                for k in items:
                    if self.MASK_RE.fullmatch(k) and k not in new_names:
                        pairs.append((f"{base}.{k}", ""))
        if not pairs:
            return {"ok": True, "detail": "nothing to change"}
        query = "&".join(f"{urllib.parse.quote(k, safe='.')}={urllib.parse.quote(v, safe=',.')}" for k, v in pairs)
        st, body = self._request("PUT", f"/api/config/set?{query}", {"requires_restart": 0})
        try:
            msg = json.loads(body or b"{}")
        except ValueError:
            msg = {"message": (body or b"")[:300].decode(errors="replace")}
        if st != 200 or (isinstance(msg, dict) and msg.get("success") is False):
            return {"ok": False, "detail": f"Frigate refused the mask update (HTTP {st}): {msg.get('message') if isinstance(msg, dict) else msg}"}
        # Frigate answers before the new config is live; read back until it shows up (a few seconds at most)
        want = dict(zip(new_names, polygons))
        for attempt in range(8):
            got = self.masks_fresh(name)
            problems = []
            for kind, on in (("motion", motion), ("objects", objects)):
                if not on:
                    continue
                items = got[kind]["items"]
                for k, v in want.items():
                    if items.get(k) != v:
                        problems.append(f"{kind} mask {k} not applied")
                extra = [k for k in items if self.MASK_RE.fullmatch(k) and k not in want]
                if extra:
                    problems.append(f"{kind}: old mask(s) {', '.join(extra)} still present, remove them in Frigate's mask editor")
            if not problems:
                break
            time.sleep(0.75)
        if problems and all(p.endswith("not applied") for p in problems):
            problems = ["Frigate accepted the masks but has not shown them yet; press Reload in a few seconds to check"]
        detail = "; ".join(problems) if problems else f"{len(polygons)} mask{'s' if len(polygons) != 1 else ''} written" + (" (motion + objects)" if motion and objects else " (motion only)" if motion else " (objects only)")
        return {"ok": not problems, "detail": detail, "masks": got}

    def masks_fresh(self, name):
        self.config(refresh=True)
        return self.masks(name)

    # ---- stream wiring: record from the camera's main stream, detect on the substream
    def raw_config(self):
        """Frigate's config file as text. It carries the camera passwords, so it never leaves the add-on."""
        st, body = self._request("GET", "/api/config/raw")
        if st != 200:
            raise ValueError(f"Frigate answered HTTP {st} for its config file")
        text = body.decode(errors="replace")
        if text.lstrip().startswith('"'):          # Frigate wraps the file in a JSON string
            try:
                text = json.loads(text)
            except ValueError:
                pass
        return text

    def raw_doc(self):
        if yaml is None:
            raise ValueError("PyYAML is not installed, so the Frigate config cannot be edited here")
        return yaml.safe_load(self.raw_config()) or {}

    def save_raw_config(self, text, restart=False):
        """Validate and write the config file through Frigate; optionally restart it right away."""
        opt = "restart" if restart else "saveonly"
        st, body = self._request("POST", f"/api/config/save?save_option={opt}", text=text, timeout=30)
        try:
            msg = json.loads(body or b"{}")
        except ValueError:
            msg = {"message": (body or b"")[:400].decode(errors="replace")}
        detail = redact_urls(str(msg.get("message") if isinstance(msg, dict) else msg))
        if st != 200 or (isinstance(msg, dict) and msg.get("success") is False):
            raise ValueError(f"Frigate refused the config (HTTP {st}): {detail[:600]}")
        return detail

    def restart(self):
        st, body = self._request("POST", "/api/restart", timeout=20)
        if st != 200:
            raise ValueError(f"Frigate answered HTTP {st} to the restart request")
        return True

    @classmethod
    def stream_info(cls, doc, name):
        """Which camera stream each Frigate role uses, from a config document (file or running). No addresses are returned."""
        cam = ((doc.get("cameras") or {}).get(name)) or {}
        streams = ((doc.get("go2rtc") or {}).get("streams") or {})

        def sources(path):
            path = str(path or "")
            if cls._hosts_in(path) & {"127.0.0.1", "localhost", "::1"} and "8554" in path:
                key = path.rstrip("/").rsplit("/", 1)[-1].split("?")[0]
                srcs = streams.get(key)
                return [str(s) for s in (srcs if isinstance(srcs, list) else [srcs])] if srcs else []
            return [path]

        def kind(inp):
            if not inp:
                return "none"
            subs = {m.group(1) for s in sources(inp.get("path")) for m in [re.search(r"subtype=(\d)", s)] if m}
            return "main" if subs == {"0"} else "sub" if subs == {"1"} else "other"

        rec = det = None
        inputs = [i if isinstance(i, dict) else {"path": i} for i in ((cam.get("ffmpeg") or {}).get("inputs") or [])]
        for i in inputs:
            roles = [str(r) for r in (i.get("roles") or [])]
            rec = i if "record" in roles else rec
            det = i if "detect" in roles else det
        rec = rec or det                       # Frigate records from the detect stream when no input has the record role
        d = cam.get("detect") or {}
        return {"record": kind(rec), "detect": {"stream": kind(det), "width": d.get("width"), "height": d.get("height"), "fps": d.get("fps")},
                "inputs": len(inputs)}


def redact_urls(text):
    """Hide the login part of any rtsp:// or http:// address in a message."""
    return re.sub(r"(\w+://)[^/\s@]+@", r"\1***@", str(text))


RES_NAMES = {"QCIF": (176, 144), "CIF": (352, 240), "HD1": (352, 480), "BCIF": (704, 240), "D1": (704, 480), "WD1": (960, 576),
             "QVGA": (320, 240), "VGA": (640, 480), "SVGA": (800, 600), "XVGA": (1024, 768), "WXGA": (1280, 800),
             "720P": (1280, 720), "1080P": (1920, 1080), "1.3M": (1280, 960), "3M": (2048, 1536), "4M": (2688, 1520),
             "5M": (2592, 1944), "4K": (3840, 2160), "8M": (3840, 2160)}


def res_from_name(s):
    s = str(s or "").strip()
    m = re.fullmatch(r"(\d+)\s*[xX*]\s*(\d+)", s)
    if m:
        return int(m.group(1)), int(m.group(2))
    return RES_NAMES.get(s.upper())


def camera_encode_info(cam):
    """Resolution, frame rate and codec of the camera's main stream and substream (Dahua Encode table)."""
    enc = cam.get_config("Encode")
    if not enc:
        raise ValueError("the camera returned no Encode table")

    def v(fmt, key):
        return enc.get(f"Encode[0].{fmt}[0].Video.{key}")

    def num(x):
        try:
            return float(x) if "." in str(x) else int(x)
        except (TypeError, ValueError):
            return None

    out = {}
    for label, fmt in (("sub", "ExtraFormat"), ("main", "MainFormat")):
        size = res_from_name(v(fmt, "resolution"))
        out[label] = f"{size[0]}x{size[1]}" if size else (v(fmt, "resolution") or "?")
        out[label + "_size"] = list(size) if size else None
        out[label + "_fps"] = num(v(fmt, "FPS"))
        out[label + "_codec"] = v(fmt, "Compression")
        out[label + "_kbps"] = num(v(fmt, "BitRate"))
    return out


def main_stream_url(cam):
    host = cam.host.split(":")[0]
    return (f"rtsp://{urllib.parse.quote(cam.user, safe='')}:{urllib.parse.quote(cam.password, safe='')}"
            f"@{host}:554/cam/realmonitor?channel=1&subtype=0")


def rewire_record(doc, name, mode, record_url=None, detect_size=None):
    """Edit a parsed Frigate config in place. mode "main": camera `name` records from its own go2rtc stream
    `<name>_record` (fed by record_url, the camera's main stream) and keeps detecting on the existing input.
    mode "sub": back to one input that both records and detects. detect_size=(w, h) pins the detect resolution.
    Returns a list of what changed (empty when the config was already like that)."""
    cam = (doc.get("cameras") or {}).get(name)
    if not isinstance(cam, dict):
        raise ValueError(f"Frigate has no camera named {name!r}")
    ff = cam.setdefault("ffmpeg", {})
    inputs = [dict(i) if isinstance(i, dict) else {"path": i} for i in (ff.get("inputs") or [])]
    if not inputs:
        raise ValueError(f"{name}: Frigate's config lists no inputs for this camera")

    def roles(i):
        return [str(r) for r in (i.get("roles") or [])]

    detect = next((i for i in inputs if "detect" in roles(i)), inputs[0])
    others = [i for i in inputs if i is not detect and "record" not in roles(i)]      # audio-only inputs and such are kept
    rec_key = f"{name}_record"
    streams = doc.setdefault("go2rtc", {}).setdefault("streams", {})
    changed = []
    if mode == "main":
        if not record_url:
            raise ValueError("no main-stream address for the record input")
        if streams.get(rec_key) != [record_url]:
            streams[rec_key] = [record_url]
            changed.append(f"go2rtc stream {rec_key}")
        rec = {k: v for k, v in detect.items() if k not in ("path", "roles")}
        rec["path"] = f"rtsp://127.0.0.1:8554/{rec_key}"
        rec["roles"] = ["record"]
        det_roles = [r for r in roles(detect) if r != "record"]
        if "detect" not in det_roles:
            det_roles.append("detect")
        new_inputs = [rec, dict(detect, roles=det_roles)] + others
    else:
        if rec_key in streams:
            streams.pop(rec_key)
            changed.append(f"go2rtc stream {rec_key} removed")
        det_roles = roles(detect)
        for r in ("record", "detect"):
            if r not in det_roles:
                det_roles.append(r)
        new_inputs = [dict(detect, roles=det_roles)] + others
    if new_inputs != inputs:
        ff["inputs"] = new_inputs
        changed.append("record input" if mode == "main" else "single input")
    if detect_size:
        det = cam.setdefault("detect", {})
        w, h = int(detect_size[0]), int(detect_size[1])
        if det.get("width") != w or det.get("height") != h:
            det["width"], det["height"] = w, h
            changed.append(f"detect {w}x{h}")
    return changed


def frigate_streams(host, override=None):
    """GET view: how Frigate's camera for `host` records and detects, plus what the camera itself encodes."""
    out = {"ok": False}
    try:
        fr = Frigate.from_settings()
        name = override or fr.camera_for_host(host)
        out["name"] = name
        if not name:
            raise ValueError("no Frigate camera streams from this address; pick one under Frigate camera")
        running = fr.config()
        rcam = (running.get("cameras") or {}).get(name) or {}
        live = Frigate.stream_info(running, name)
        out.update(live)
        out["record_enabled"] = ((rcam.get("record") or {}).get("enabled"))
        out["retain"] = {"alerts": (((rcam.get("record") or {}).get("alerts") or {}).get("retain") or {}).get("days"),
                         "detections": (((rcam.get("record") or {}).get("detections") or {}).get("retain") or {}).get("days")}
        try:
            saved = Frigate.stream_info(fr.raw_doc(), name)
            saved["detect"] = {**live["detect"], **{k: v for k, v in saved["detect"].items() if v is not None}}
            out["pending_restart"] = saved != live
            if saved != live:
                out.update(saved)
        except Exception as e:
            out["file_error"] = redact_urls(e)
        out["ok"] = True
    except urllib.error.URLError as e:
        out["error"] = f"Frigate unreachable: {getattr(e, 'reason', e)}"
    except Exception as e:
        out["error"] = redact_urls(e)
    cam = REG.get(host)
    if cam and not cam.error:
        try:
            out["camera"] = camera_encode_info(cam)
        except Exception as e:
            out["camera_error"] = f"could not read the camera's encode settings: {e}"
    return out


def frigate_set_streams(cam, d):
    """POST: rewire the Frigate camera matching `cam` to record from the main stream ("main") or the substream ("sub")."""
    mode = "main" if d.get("record") == "main" else "sub"
    fr = Frigate.from_settings()
    name = (d.get("name") or "").strip() or ((STORE.design(cam.host) or {}).get("frigate") or {}).get("name") or fr.camera_for_host(cam.host)
    if not name:
        return {"ok": False, "error": "no Frigate camera matches this camera; pick one under Frigate camera"}
    size = None
    if d.get("detect_native"):
        info = camera_encode_info(cam)
        size = info.get("sub_size")
        if not size:
            return {"ok": False, "error": f"could not read the substream resolution from the camera (got {info.get('sub')!r})"}
    text = fr.raw_config()
    doc = yaml.safe_load(text) or {} if yaml else None
    if doc is None:
        return {"ok": False, "error": "PyYAML is not installed, so the Frigate config cannot be edited here"}
    changed = rewire_record(doc, name, mode, main_stream_url(cam) if mode == "main" else None, size)
    out = {"ok": True, "name": name, "changed": changed, "record": mode}
    if not changed:
        out["detail"] = "Frigate is already set up that way"
        return out
    # keep the previous file next to our own data (0600, like the camera logins) in case something goes wrong
    try:
        os.makedirs(CONF_DIR, exist_ok=True)
        fd = os.open(os.path.join(CONF_DIR, "frigate-config-before.yml"), os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
        with os.fdopen(fd, "w", encoding="utf-8") as f:
            f.write(text)
    except OSError:
        pass
    new_text = yaml.safe_dump(doc, sort_keys=False, default_flow_style=False, allow_unicode=True, width=4096)
    restart = bool(d.get("restart"))
    out["detail"] = fr.save_raw_config(new_text, restart=restart)
    out["restart_needed"] = not restart
    out.update(Frigate.stream_info(doc, name))
    return out


def frigate_status(host=None, override=None):
    """Reachability plus the Frigate camera that streams from `host` (never returns stream URLs)."""
    out = {"configured_url": STORE.settings.get("frigate_url", ""), "ok": False}
    try:
        fr = Frigate.from_settings()
        out["url"] = fr.url
        ver = fr.get("/api/version")
        out["version"] = ver if isinstance(ver, str) else str(ver)
        names = sorted((fr.config().get("cameras") or {}).keys())
        out["cameras"] = names
        out["ok"] = True
        if host:
            auto = fr.camera_for_host(host)
            out["auto_name"] = auto
            name = override or auto
            out["name"] = name
            if name and name in names:
                out["masks"] = fr.masks(name)
            elif name:
                out["error"] = f"Frigate has no camera named {name!r}"
    except urllib.error.URLError as e:
        out["error"] = f"Frigate unreachable at {out.get('url') or 'the configured address'}: {getattr(e, 'reason', e)}"
    except Exception as e:
        out["error"] = f"Frigate: {e}"
    return out


# ----------------------------------------------------------------------------- demo camera (no hardware needed)
class _StaticFrames:
    def __init__(self, jpeg):
        self.jpeg, self.frame_no, self.ts = jpeg, 1, time.time()
        self.running, self.mode, self.detail = False, "demo", "static image"

    def touch(self):
        pass

    def stop(self):
        pass

    def idle_check(self):
        pass

    def wait_frame(self, after_no, timeout=5.0):
        return self.jpeg, self.frame_no

    def hd_snapshot(self):
        return self.jpeg


class FakeCamera(Camera):
    """Pretends to be an LNB8111 (rectangle windows) or LNB9252B (cell masks) for trying the tool without cameras."""
    def __init__(self, host, model, jpeg):
        super().__init__(host, "admin", "", name=f"Demo {model}")
        self.info = {"deviceType": model, "version": "2.400.0000000.0.R" if model in RECT_MODELS else "2.800.0000000.0.R"}
        self.frames = _StaticFrames(jpeg)
        self.motion["stream"] = "connected"
        self.cfg = {"MotionDetect[0].Enable": "true"}
        for i in range(MAX_WINDOWS):
            b = f"MotionDetect[0].MotionDetectWindow[{i}]"
            self.cfg.update({f"{b}.Name": f"Region{i + 1}", f"{b}.Sensitive": "60", f"{b}.Threshold": "5"})
            for k in range(4):
                self.cfg[f"{b}.Window[{k}]"] = "0"
            for r in range(ROWS):
                self.cfg[f"{b}.Region[{r}]"] = "0"
        self.cfg["MotionDetect[0].MotionDetectWindow[0].Window[2]"] = str(CAM_MAX)
        self.cfg["MotionDetect[0].MotionDetectWindow[0].Window[3]"] = str(CAM_MAX)
        if model not in RECT_MODELS:
            for r in range(ROWS):
                self.cfg[f"MotionDetect[0].MotionDetectWindow[0].Region[{r}]"] = str(FULL_ROW)
        self._derive()

    def _derive(self):
        if self.info["deviceType"] in RECT_MODELS:   # the real camera reports the cells its rectangles cover
            for i in range(MAX_WINDOWS):
                b = f"MotionDetect[0].MotionDetectWindow[{i}]"
                cells = window_to_cells([self.cfg[f"{b}.Window[{k}]"] for k in range(4)])
                for r, v in enumerate(mirror_cells(cells)):
                    self.cfg[f"{b}.Region[{r}]"] = str(v)

    def connect(self):
        return True

    def start_events(self):
        pass

    def get_config(self, name):
        return dict(self.cfg) if name == "MotionDetect" else {}

    def set_config_raw(self, query):
        for k, vs in urllib.parse.parse_qs(query, keep_blank_values=True).items():
            if k in self.cfg:
                self.cfg[k] = vs[-1]
        self._derive()
        return "OK"

    def set_config(self, params):
        return self.set_config_raw("&".join(f"{urllib.parse.quote(k, safe='[].')}={urllib.parse.quote(str(v), safe='')}" for k, v in params.items()))

    def stop(self):
        pass


def demo_cameras(image_path):
    jpeg = None
    if image_path:
        with open(image_path, "rb") as f:
            jpeg = f.read()
    if not jpeg:   # a 16x9 grey JPEG so the layout has an aspect ratio to work with
        jpeg = base64.b64decode(
            "/9j/4AAQSkZJRgABAQEASABIAAD/2wBDAP//////////////////////////////////////////////////////////////////////////////////////"
            "wgALCAAJABABAREA/8QAFAABAAAAAAAAAAAAAAAAAAAACP/EABQQAQAAAAAAAAAAAAAAAAAAAAD/2gAIAQEAAD8AVN//2Q==")
    return [FakeCamera("demo-lnb8111", "LNB8111", jpeg), FakeCamera("demo-lnb9252b", "LNB9252B", jpeg)]


# ----------------------------------------------------------------------------- HTTP handler
class Handler(http.server.BaseHTTPRequestHandler):
    server_version = "LorexCamTool/2.0"

    def log_message(self, fmt, *args):
        if args and isinstance(args[0], str) and ("/api/snapshot" in args[0] or "/api/status" in args[0]):
            return
        sys.stderr.write("%s - %s\n" % (self.address_string(), fmt % args))

    def _send(self, code, body, ctype="application/json"):
        if isinstance(body, (dict, list)):
            body = json.dumps(body).encode()
        elif isinstance(body, str):
            body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store")
        self.end_headers()
        self.wfile.write(body)

    def _json_body(self):
        n = int(self.headers.get("Content-Length") or 0)
        return json.loads(self.rfile.read(n) or b"{}")

    def _cam(self, q, d=None):
        host = (d or {}).get("cam") or q.get("cam", [None])[0]
        cam = REG.get(host) if host else None
        if not cam:
            self._send(HTTPStatus.NOT_FOUND, {"error": f"unknown camera {host!r}"})
            return None
        if cam.error:
            self._send(HTTPStatus.BAD_GATEWAY, {"error": f"{cam.name}: {cam.error}"})
            return None
        return cam

    def do_GET(self):
        u = urllib.parse.urlparse(self.path)
        q = urllib.parse.parse_qs(u.query)
        try:
            if u.path in ("/", "/index.html"):
                with open(os.path.join(HERE, "index.html"), "rb") as f:
                    return self._send(200, f.read(), "text/html; charset=utf-8")
            if u.path == "/api/status":
                def sort_key(c):
                    ip = c.host.split(":")[0]
                    return tuple(int(n) for n in ip.split(".")) if re.fullmatch(r"[\d.]+", ip) else (999,)
                cams = sorted(REG.cams.values(), key=lambda c: (sort_key(c), c.host))
                return self._send(200, {"cameras": [c.summary() for c in cams], "saved": os.path.exists(CONF_FILE)})
            if u.path == "/api/discover":
                found = discover()
                for f in found:
                    f["added"] = f["ip"] in REG.cams
                return self._send(200, {"devices": found})
            if u.path == "/api/settings":
                return self._send(200, STORE.public_settings())
            if u.path == "/api/frigate/status":
                host = q.get("cam", [None])[0]
                return self._send(200, frigate_status(host, q.get("name", [None])[0] or ((STORE.design(host) or {}).get("frigate") or {}).get("name") if host else None))
            if u.path == "/api/frigate/streams":
                host = q.get("cam", [None])[0]
                if not host:
                    return self._send(400, {"error": "cam is required"})
                return self._send(200, frigate_streams(host, q.get("name", [None])[0] or ((STORE.design(host) or {}).get("frigate") or {}).get("name")))
            cam = self._cam(q)
            if not cam:
                return
            if u.path == "/api/zones":
                return self._send(200, self.zones_document(cam, ignore_stored=q.get("fresh", ["0"])[0] == "1"))
            if u.path == "/api/snapshot":
                if q.get("hd", ["0"])[0] == "1":
                    return self._send(200, cam.frames.hd_snapshot(), "image/jpeg")
                cam.frames.touch()
                frame, _ = cam.frames.wait_frame(-1, timeout=8)
                if frame is None:
                    return self._send(503, {"error": "no video yet: " + (cam.frames.detail or cam.frames.mode)})
                return self._send(200, frame, "image/jpeg")
            if u.path == "/api/stream":
                # MJPEG push to the browser, fed from the camera's single video connection
                self.send_response(200)
                self.send_header("Content-Type", "multipart/x-mixed-replace; boundary=frame")
                self.send_header("Cache-Control", "no-store")
                self.end_headers()
                last = -1
                while True:
                    cam.frames.touch()
                    frame, no = cam.frames.wait_frame(last, timeout=10)
                    if frame is None:
                        continue
                    if no == last:
                        continue
                    last = no
                    self.wfile.write(b"--frame\r\nContent-Type: image/jpeg\r\nContent-Length: %d\r\n\r\n" % len(frame) + frame + b"\r\n")
                    self.wfile.flush()
                return
            if u.path == "/api/config":
                out = {}
                for n in q.get("name", []):
                    try:
                        out.update(cam.get_config(n))
                    except urllib.error.HTTPError as e:
                        out[f"__error__{n}"] = f"HTTP {e.code}"
                return self._send(200, out)
            if u.path == "/api/motion":
                return self._send(200, cam.motion)
            if u.path == "/api/raw":
                path = q.get("path", [""])[0]
                if not path.startswith("/cgi-bin/"):
                    return self._send(400, {"error": "path must start with /cgi-bin/"})
                st, ctype, body = cam.client.get(path)
                return self._send(200, body, ctype or "text/plain")
            return self._send(404, {"error": "not found"})
        except urllib.error.HTTPError as e:
            return self._send(502, {"error": f"camera HTTP {e.code}: {e.reason}"})
        except (urllib.error.URLError, socket.timeout, OSError) as e:
            return self._send(502, {"error": f"camera unreachable: {e}"})
        except ValueError as e:
            return self._send(502, {"error": str(e)})

    def do_POST(self):
        u = urllib.parse.urlparse(self.path)
        try:
            d = self._json_body()
            if u.path == "/api/cameras/add":
                results = []
                threads, cams = [], []
                for c in d.get("cameras", []):
                    host = (c.get("host") or "").strip()
                    if not host:
                        continue
                    user = (c.get("user") or d.get("user") or "admin").strip()
                    pw = c.get("password") if c.get("password") is not None else d.get("password", "")
                    t = threading.Thread(target=lambda h=host, u_=user, p=pw, n=c.get("name"): cams.append(REG.add(h, u_, p, n)))
                    t.start(); threads.append(t)
                for t in threads:
                    t.join()
                for cam in cams:
                    results.append(cam.summary())
                    if cam.error and REG.get(cam.host) is cam:
                        REG.remove(cam.host)
                if d.get("remember", True):
                    REG.save()
                return self._send(200, {"results": results})
            if u.path == "/api/cameras/remove":
                REG.remove(d.get("host"))
                REG.save()
                return self._send(200, {"ok": True})
            if u.path == "/api/cameras/rename":
                cam = REG.get(d.get("host"))
                if cam:
                    cam.name = (d.get("name") or cam.host).strip()
                    REG.save()
                return self._send(200, {"ok": True})
            if u.path == "/api/cameras/quality":
                cam = REG.get(d.get("host"))
                if cam:
                    cam.set_quality(d.get("quality"))
                    REG.save()
                return self._send(200, {"ok": True, "quality": cam.quality if cam else None})
            if u.path == "/api/cameras/forget_all":
                for h in list(REG.cams):
                    REG.remove(h)
                try:
                    os.remove(CONF_FILE)
                except FileNotFoundError:
                    pass
                return self._send(200, {"ok": True})
            if u.path == "/api/settings":
                pw = d.get("frigate_password")
                STORE.set_settings(frigate_url=str(d.get("frigate_url", "")).strip() if "frigate_url" in d else None,
                                   frigate_user=str(d.get("frigate_user", "")).strip() if "frigate_user" in d else None,
                                   frigate_password=str(pw) if pw is not None else None)
                Frigate._cache.update(url=None, ts=0, miss=0)
                return self._send(200, STORE.public_settings())
            if u.path == "/api/zones/design":          # store a design without sending it anywhere (used by "Copy to")
                host = (d.get("cam") or "").strip()
                if host not in REG.cams:
                    return self._send(404, {"error": f"unknown camera {host!r}"})
                STORE.set_design(host, clean_design(d.get("design") or {}))
                return self._send(200, {"ok": True})
            if u.path == "/api/frigate/restart":
                try:
                    Frigate.from_settings().restart()
                    return self._send(200, {"ok": True, "detail": "Frigate is restarting; this takes up to a minute"})
                except urllib.error.URLError as e:
                    return self._send(200, {"ok": False, "error": f"Frigate unreachable: {getattr(e, 'reason', e)}"})
                except Exception as e:
                    return self._send(200, {"ok": False, "error": redact_urls(e)})
            cam = self._cam({}, d)
            if not cam:
                return
            if u.path == "/api/frigate/streams":
                try:
                    return self._send(200, frigate_set_streams(cam, d))
                except urllib.error.URLError as e:
                    return self._send(200, {"ok": False, "error": f"Frigate unreachable: {getattr(e, 'reason', e)}"})
                except Exception as e:
                    return self._send(200, {"ok": False, "error": redact_urls(e)})
            if u.path == "/api/zones/preview":
                design = clean_design(d.get("design") or {})
                encoding = camera_encoding(cam, design)
                return self._send(200, {"encoding": encoding, "plan": plan_zones(design, encoding)})
            if u.path == "/api/zones/save":
                return self._send(200, self.zones_save(cam, d))
            if u.path == "/api/set":
                params = d.get("params") or {}
                if not params:
                    return self._send(400, {"error": "no params"})
                items = list(params.items())
                results = [cam.set_config(dict(items[i:i + 40])) for i in range(0, len(items), 40)]
                ok = all(r.startswith("OK") for r in results)
                return self._send(200 if ok else 502, {"ok": ok, "result": results})
            return self._send(404, {"error": "not found"})
        except urllib.error.HTTPError as e:
            return self._send(502, {"error": f"camera HTTP {e.code}: {e.reason}"})
        except (urllib.error.URLError, socket.timeout, OSError) as e:
            return self._send(502, {"error": f"camera unreachable: {e}"})
        except (KeyError, ValueError, TypeError) as e:
            return self._send(400, {"error": f"bad request: {e}"})

    # ---------------------------------------------------------------- motion zones (shapes -> camera, Frigate)
    def zones_document(self, cam, design=None, ignore_stored=False):
        """Everything the zone editor needs: the saved design (or one derived from the camera), the plan it
        produces for this camera model, and whether the camera currently holds that plan."""
        stored = design or (None if ignore_stored else STORE.design(cam.host))
        state = read_zones(cam)
        encoding = camera_encoding(cam, stored)
        derived = stored is None
        if derived:
            stored = design_from_camera(state, encoding)
        plan = plan_zones(stored, encoding, state["legacy"])
        return {"cam": cam.host, "model": cam.info.get("deviceType"), "encoding": encoding, "legacy": state["legacy"],
                "enable": state["enable"], "design": stored, "derived": derived, "plan": plan,
                "camera": {"windows": [{"slot": w["slot"], "name": w["name"], "sens": w["sens"], "thr": w["thr"], "window": w["window"],
                                        "cells": effective_cells(w, encoding)} for w in state["windows"]]},
                "matches": camera_matches(state, plan, state["enable"], encoding)}

    def zones_save(self, cam, d):
        design = clean_design(d.get("design") or {})
        enable = bool(d.get("enable", True))
        state = read_zones(cam)
        encoding = camera_encoding(cam, design)
        plan = plan_zones(design, encoding, state["legacy"])
        STORE.set_design(cam.host, design)
        out = {"design": design, "plan": plan, "camera": None, "frigate": None}
        targets = d.get("targets") or {}
        if targets.get("camera", True):
            if not plan["fits"]:
                out["camera"] = {"ok": False, "detail": plan["warnings"][0]}
            else:
                results = set_config_chunked(cam, camera_params(plan, enable, state["legacy"]))
                bad = [r for r in results if not r.startswith("OK")]
                if bad:
                    out["camera"] = {"ok": False, "detail": f"camera refused: {bad[0][:200]}", "replies": results}
                else:
                    v = verify_camera(cam, plan, enable, state["legacy"])
                    out["camera"] = {"ok": v["ok"], "verified": v["ok"], "detail": "verified: the camera holds exactly this zone" if v["ok"] else "sent, but the camera reports something else: " + "; ".join(v["problems"]), "replies": results}
        fr_cfg = design.get("frigate") or {}
        if targets.get("frigate", fr_cfg.get("enabled", True)):
            try:
                fr = Frigate.from_settings()
                name = fr_cfg.get("name") or fr.camera_for_host(cam.host)
                if not name:
                    out["frigate"] = {"ok": False, "detail": "no Frigate camera streams from this address; pick one in the Frigate settings of this zone"}
                else:
                    polys = [poly_coords(p) for p in plan["masks"]]
                    res = fr.set_masks(name, polys, motion=True, objects=bool(fr_cfg.get("objects", True)))
                    res["name"] = name
                    out["frigate"] = res
            except urllib.error.URLError as e:
                out["frigate"] = {"ok": False, "detail": f"Frigate unreachable: {getattr(e, 'reason', e)}"}
            except Exception as e:
                out["frigate"] = {"ok": False, "detail": f"Frigate: {e}"}
        else:
            out["frigate"] = {"ok": True, "skipped": True, "detail": "not sent (unticked)"}
        return out


def main():
    global CONF_DIR, CONF_FILE, ZONES_FILE, SETTINGS_FILE
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("--port", type=int, default=8787)
    ap.add_argument("--lan", action="store_true", help="listen on all interfaces so other devices on the LAN can open it")
    ap.add_argument("--data", help="directory for saved camera logins (default: ~/.config/lorex-camera-tool)")
    ap.add_argument("--demo", action="store_true", help="add two pretend cameras (LNB8111 and LNB9252B) for trying the tool without hardware")
    ap.add_argument("--demo-image", help="JPEG shown as the demo cameras' picture")
    args = ap.parse_args()
    if args.data:
        CONF_DIR = args.data
        CONF_FILE = os.path.join(CONF_DIR, "cameras.json")
        ZONES_FILE = os.path.join(CONF_DIR, "zones.json")
        SETTINGS_FILE = os.path.join(CONF_DIR, "settings.json")
    STORE.load()
    REG.load()
    if args.demo:
        for cam in demo_cameras(args.demo_image):
            REG.cams[cam.host] = cam
    REG.start_janitor()
    bind = "0.0.0.0" if args.lan else "127.0.0.1"
    srv = http.server.ThreadingHTTPServer((bind, args.port), Handler)
    srv.daemon_threads = True
    print(f"Lorex camera tool: http://localhost:{args.port}/" + ("  (also reachable from the LAN)" if args.lan else "") + "  Ctrl-C to stop", flush=True)
    try:
        srv.serve_forever()
    except KeyboardInterrupt:
        pass


if __name__ == "__main__":
    main()
