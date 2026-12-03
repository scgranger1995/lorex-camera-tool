#!/usr/bin/env python3
"""Local web GUI for Dahua-based Lorex IP cameras (LNB8111, LNB9252B and similar), multi-camera.

Serves a single-page app that shows live snapshots from every camera, lets you paint motion-detection
zones over the picture (with zoom), and adjusts image settings per camera. All camera traffic goes
through this process using the cameras' own HTTP CGI API with digest authentication, so the browser
never needs the old plugin.

Standard library only (Python 3.9+). Run:  python3 server.py [--port 8787] [--lan]
"""
import argparse, hashlib, http.server, json, os, re, shutil, socket, struct, subprocess, sys, threading, time
import urllib.parse, urllib.request, urllib.error
from http import HTTPStatus

HERE = os.path.dirname(os.path.abspath(__file__))
CONF_DIR = os.path.join(os.path.expanduser("~"), ".config", "lorex-camera-tool")
CONF_FILE = os.path.join(CONF_DIR, "cameras.json")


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
        st, _, body = self.client.get(f"/cgi-bin/configManager.cgi?action=setConfig&{q}")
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


# ----------------------------------------------------------------------------- HTTP handler
class Handler(http.server.BaseHTTPRequestHandler):
    server_version = "LorexCamTool/2.0"

    def log_message(self, fmt, *args):
        if args and ("/api/snapshot" in args[0] or "/api/status" in args[0]):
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
            cam = self._cam(q)
            if not cam:
                return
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
            cam = self._cam({}, d)
            if not cam:
                return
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


def main():
    global CONF_DIR, CONF_FILE
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("--port", type=int, default=8787)
    ap.add_argument("--lan", action="store_true", help="listen on all interfaces so other devices on the LAN can open it")
    ap.add_argument("--data", help="directory for saved camera logins (default: ~/.config/lorex-camera-tool)")
    args = ap.parse_args()
    if args.data:
        CONF_DIR = args.data
        CONF_FILE = os.path.join(CONF_DIR, "cameras.json")
    REG.load()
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
