#!/usr/bin/env python3
"""Faux enregistreur Hikvision (NVR) pour tester la mosaïque NVR de LenScout.

Outil de TEST autonome : il ne fait PAS partie de l'application. Il répond
aux mêmes URL ISAPI qu'un vieil enregistreur (relevées sur un DS-9616NI-ST,
firmware V3.4.3), en Digest, avec son verrouillage après des échecs, et sert
des images de synthèse (mire, numéro de canal, heure). Pillow donne des
images lisibles ; sans Pillow, une petite image unie.

    python3 fake_nvr.py --port 8090 --channels 16 --offline 5,12

Puis, dans LenScout : Comptes > NVR > Ajouter, adresse `127.0.0.1:8090`,
identifiant `admin`, mot de passe `--password` (défaut ci-dessous).

Chaque requête est journalisée (jamais un secret), avec le nombre de
requêtes simultanées : de quoi vérifier que LenScout ménage l'appareil.
Toutes les `--stats` secondes, une ligne `STATS` donne les requêtes et les
connexions TCP de la période (et leur cumul). `--outage-at`/`--outage-for`
simulent une panne : passé ce délai après le lancement, plus aucune réponse
(connexions acceptées, laissées muettes) pendant la durée donnée.
"""

import argparse
import base64
import io
import os
import re
import sys
import threading
import time
from datetime import datetime
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import urlsplit

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from emulate import _md5, digest_response_ok, parse_authorization  # noqa: E402

try:
    from PIL import Image, ImageDraw, ImageFont
except ImportError:  # pragma: no cover
    Image = None

XML = "application/xml; charset=UTF-8"
NS = 'version="1.0" xmlns="http://www.hikvision.com/ver10/XMLSchema"'

# Image unie 64x36, quand Pillow manque.
PLAIN_JPEG = base64.b64decode(
    "/9j/4AAQSkZJRgABAQAAAQABAAD/2wBDAA0JCgsKCA0LCgsODg0PEyAVExISEyccHhcgLikxMC4pLSwzOko+MzZGNywtQFdBRkxOUlNSMj5aYVpQ"
    "YEpRUk//2wBDAQ4ODhMREyYVFSZPNS01T09PT09PT09PT09PT09PT09PT09PT09PT09PT09PT09PT09PT09PT09PT09PT09PT0//wAARCAAkAEAD"
    "ASIAAhEBAxEB/8QAHwAAAQUBAQEBAQEAAAAAAAAAAAECAwQFBgcICQoL/8QAtRAAAgEDAwIEAwUFBAQAAAF9AQIDAAQRBRIhMUEGE1FhByJxFDKB"
    "kaEII0KxwRVS0fAkM2JyggkKFhcYGRolJicoKSo0NTY3ODk6Q0RFRkdISUpTVFVWV1hZWmNkZWZnaGlqc3R1dnd4eXqDhIWGh4iJipKTlJWWl5iZ"
    "mqKjpKWmp6ipqrKztLW2t7i5usLDxMXGx8jJytLT1NXW19jZ2uHi4+Tl5ufo6erx8vP09fb3+Pn6/8QAHwEAAwEBAQEBAQEBAQAAAAAAAAECAwQF"
    "BgcICQoL/8QAtREAAgECBAQDBAcFBAQAAQJ3AAECAxEEBSExBhJBUQdhcRMiMoEIFEKRobHBCSMzUvAVYnLRChYkNOEl8RcYGRomJygpKjU2Nzg5"
    "OkNERUZHSElKU1RVVldYWVpjZGVmZ2hpanN0dXZ3eHl6goOEhYaHiImKkpOUlZaXmJmaoqOkpaanqKmqsrO0tba3uLm6wsPExcbHyMnK0tPU1dbX"
    "2Nna4uPk5ebn6Onq8vP09fb3+Pn6/9oADAMBAAIRAxEAPwDi6KKKskKKKKACiiigAooooAKKKKACiiigAooooAKKKKACiiigAooooAKKKKACiiig"
    "D//Z"
)

# Noms de canaux génériques.
NAMES = ["Entrée", "Parking", "Quai 1", "Quai 2", "Accueil", "Couloir", "Stock A", "Stock B",
         "Atelier", "Cour", "Portail", "Toit", "Escalier", "Bureau", "Local tech.", "Clôture"]

# Une teinte par canal : la mosaïque se lit d'un coup d'œil.
HUES = [(52, 101, 164), (78, 154, 6), (196, 160, 0), (206, 92, 0), (117, 80, 123), (193, 125, 17),
        (32, 74, 135), (143, 89, 2), (92, 53, 102), (164, 0, 0), (46, 52, 54), (85, 87, 83)]

_LOCK = threading.Lock()
_STATE = {"now": 0, "peak": 0, "requests": 0, "connections": 0, "total_requests": 0, "total_connections": 0}
_STARTED = time.time()


def font(size):
    for path in ("/usr/share/fonts/truetype/dejavu/DejaVuSans-Bold.ttf", "/System/Library/Fonts/Helvetica.ttc"):
        try:
            return ImageFont.truetype(path, size)
        except Exception:
            continue
    return ImageFont.load_default()


def picture(channel, name):
    """Mire 704x576 (comme le vrai) : bandes, horizon, numéro, heure."""
    if Image is None:
        return PLAIN_JPEG
    w, h = 704, 576
    base = HUES[(channel - 1) % len(HUES)]
    img = Image.new("RGB", (w, h))
    d = ImageDraw.Draw(img)
    for y in range(h):
        k = 0.55 + 0.45 * (1 - y / h)
        d.line([(0, y), (w, y)], fill=tuple(int(c * k) for c in base))
    # Sol et lignes de fuite : de quoi « cadrer ».
    d.polygon([(0, h), (w, h), (w, int(h * 0.62)), (0, int(h * 0.62))], fill=(38, 40, 42))
    for x in range(-w, 2 * w, 88):
        d.line([(w // 2, int(h * 0.62)), (x, h)], fill=(70, 72, 74), width=2)
    # Un repère qui bouge : chaque nouvelle image se voit.
    t = time.time()
    x = int((t * 60 + channel * 50) % (w + 80)) - 40
    d.rectangle([x, int(h * 0.5), x + 40, int(h * 0.62)], fill=(230, 230, 230))
    d.text((24, 20), f"CH{channel:02d}", font=font(64), fill=(255, 255, 255))
    d.text((24, 96), name, font=font(30), fill=(235, 235, 235))
    d.text((24, h - 44), datetime.now().strftime("%Y-%m-%d %H:%M:%S"), font=font(22), fill=(255, 255, 255))
    out = io.BytesIO()
    img.save(out, "JPEG", quality=70)
    return out.getvalue()


class Nvr:
    def __init__(self, args):
        self.login = args.login
        self.password = args.password
        self.realm = "DS-9616NI-ST"
        self.channels = args.channels
        self.offline = {int(x) for x in args.offline.split(",") if x.strip()}
        self.lock_after = args.lock_after
        self.delay = args.delay
        self.no_proxy_picture = args.no_proxy_picture
        self.no_image = {int(x) for x in args.no_image.split(",") if x.strip()}
        self.sub_only = {int(x) for x in args.sub_only.split(",") if x.strip()}
        self.device_error = {int(x) for x in args.device_error.split(",") if x.strip()}
        # Caméra de chaque canal : (adresse, port de gestion, protocole) ;
        # défaut : 192.0.2.(100+N), Hikvision, port SDK 8000.
        self.cameras = {}
        for spec in args.camera:
            ch, _, rest = spec.partition("=")
            addr, _, proto = rest.partition("/")
            host, _, port = addr.partition(":")
            self.cameras[int(ch)] = (host, int(port or 8000), (proto or "HIKVISION").upper())
        self.nonce_ttl = args.nonce_ttl
        self.outage_at = args.outage_at
        self.outage_for = args.outage_for
        # Nonces émis et leur date : au-delà de `nonce_ttl`, 401 `stale=true`.
        self.nonces = {}
        self.failures = 0
        self.locked_until = 0.0

    def in_outage(self):
        if self.outage_at is None:
            return 0.0
        start = _STARTED + self.outage_at
        end = start + self.outage_for
        now = time.time()
        return end - now if start <= now < end else 0.0


class Handler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"
    nvr = None

    def log_message(self, *args):
        pass

    def setup(self):
        # Une connexion TCP acceptée = un appel de `setup` (keep-alive compris).
        with _LOCK:
            _STATE["connections"] += 1
            _STATE["total_connections"] += 1
        super().setup()

    def _send(self, status, body, ctype=XML, extra=()):
        data = body if isinstance(body, bytes) else body.encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(data)))
        for k, v in extra:
            self.send_header(k, v)
        self.end_headers()
        self.wfile.write(data)

    def _log(self, outcome):
        with _LOCK:
            now, peak = _STATE["now"], _STATE["peak"]
        ts = datetime.now().strftime("%H:%M:%S.%f")[:-3]
        print(f"{ts}  {self.command:<4} {outcome:<16} en cours={now} pic={peak}  {self.path}", flush=True)

    def _challenge(self, stale=False):
        nonce = _md5(f"{time.time()}:{id(self)}")
        self.nvr.nonces[nonce] = time.time()
        extra = ', stale=true' if stale else ''
        self._send(401, "", extra=[("WWW-Authenticate", f'Digest realm="{self.nvr.realm}", nonce="{nonce}", qop="auth"{extra}')])

    def _authed(self):
        """None si authentifié ; sinon le 401 est déjà parti (verrou compris)."""
        nvr = self.nvr
        now = time.time()
        if nvr.locked_until and now >= nvr.locked_until:
            nvr.locked_until, nvr.failures = 0.0, 0
        fields = parse_authorization(self.headers.get("Authorization"))
        if nvr.locked_until:
            self._challenge()
            return "401 VERROUILLÉ"
        if fields and fields.get("username") == nvr.login and digest_response_ok(fields, self.command, nvr.password):
            issued = nvr.nonces.get(fields.get("nonce"))
            if nvr.nonce_ttl and (issued is None or now - issued > nvr.nonce_ttl):
                # Bonne réponse sur un nonce périmé : pas un échec, un nouveau défi.
                self._challenge(stale=True)
                return "401 nonce périmé"
            nvr.failures = 0
            return None
        if fields:
            nvr.failures += 1
            if nvr.lock_after and nvr.failures >= nvr.lock_after:
                nvr.locked_until = now + 30 * 60
        self._challenge()
        return f"401 échecs={nvr.failures}"

    def do_GET(self):
        silent = self.nvr.in_outage()
        if silent:
            # Panne : la requête reste sans réponse, la connexion se ferme à la fin.
            time.sleep(silent)
            self.close_connection = True
            return
        with _LOCK:
            _STATE["requests"] += 1
            _STATE["total_requests"] += 1
            _STATE["now"] += 1
            _STATE["peak"] = max(_STATE["peak"], _STATE["now"])
        try:
            self._log(self._route())
        finally:
            with _LOCK:
                _STATE["now"] -= 1

    def _write_refused(self):
        self._send(403, "")
        self._log("403 écriture")

    do_PUT = do_POST = do_DELETE = _write_refused

    def _route(self):
        refused = self._authed()
        if refused:
            return refused
        nvr = self.nvr
        path = urlsplit(self.path).path
        if path == "/ISAPI/System/deviceInfo":
            self._send(200, f'<?xml version="1.0" encoding="UTF-8"?>\n<DeviceInfo {NS}>\n<deviceName>Network Video Recorder</deviceName>'
                            f"<model>DS-9616NI-ST</model><serialNumber>FAKE0000000000000000</serialNumber>"
                            f"<firmwareVersion>V3.4.3</firmwareVersion><deviceType>NVR</deviceType>\n</DeviceInfo>\n")
            return "200 deviceInfo"
        if path == "/ISAPI/ContentMgmt/InputProxy/channels":
            def camera(i):
                host, port, proto = nvr.cameras.get(i, (f"192.0.2.{100 + i}", 8000, "HIKVISION"))
                return (f"<sourceInputPortDescriptor><proxyProtocol>{proto}</proxyProtocol><addressingFormatType>ipaddress</addressingFormatType>"
                        f"<ipAddress>{host}</ipAddress><managePortNo>{port}</managePortNo><srcInputPort>1</srcInputPort>"
                        f"<userName>admin</userName><streamType>auto</streamType></sourceInputPortDescriptor>")
            items = "".join(
                f"<InputProxyChannel {NS}><id>{i}</id><name>{NAMES[(i - 1) % len(NAMES)]}</name>{camera(i)}</InputProxyChannel>"
                for i in range(1, nvr.channels + 1))
            self._send(200, f'<?xml version="1.0" encoding="UTF-8"?>\n<InputProxyChannelList {NS}>{items}</InputProxyChannelList>\n')
            return "200 canaux"
        if path == "/ISAPI/ContentMgmt/InputProxy/channels/status":
            items = "".join(
                f"<InputProxyChannelStatus {NS}><id>{i}</id><online>{'false' if i in nvr.offline else 'true'}</online>"
                f"<chanDetectResult>{'offline' if i in nvr.offline else 'connect'}</chanDetectResult></InputProxyChannelStatus>"
                for i in range(1, nvr.channels + 1))
            self._send(200, f'<?xml version="1.0" encoding="UTF-8"?>\n<InputProxyChannelStatusList {NS}>{items}</InputProxyChannelStatusList>\n')
            return "200 état"
        m = re.fullmatch(r"/ISAPI/(ContentMgmt/StreamingProxy|Streaming)/channels/(\d+)/picture", path)
        if m:
            if m.group(1).startswith("ContentMgmt") and nvr.no_proxy_picture:
                self._send(403, "")
                return "403 image proxy"
            stream = int(m.group(2))
            ch, kind = divmod(stream, 100)
            if not 1 <= ch <= nvr.channels or kind not in (1, 2) or ch in nvr.offline or ch in nvr.no_image:
                self._send(404, "")
                return "404 image"
            if ch in nvr.device_error:
                # Comme le vrai V3.4.3 sur certaines caméras récentes : il ne sait pas en tirer une image fixe.
                self._send(500, '<ResponseStatus xmlns="urn:psialliance-org" version="1.0">'
                                f"<requestURL>{path}</requestURL><statusCode>3</statusCode><statusString>Device Error</statusString>"
                                "<subStatusCode>deviceError</subStatusCode></ResponseStatus>")
                return "500 deviceError"
            if ch in nvr.sub_only and kind == 1:
                # Caméra trop récente pour l'enregistreur : pas d'image du flux principal.
                self._send(500, "")
                return "500 image principale"
            time.sleep(nvr.delay)
            self._send(200, picture(ch, NAMES[(ch - 1) % len(NAMES)]), "image/jpeg")
            return f"200 image ch{ch}"
        # Comme le vrai V3.4.3 : liste des flux et httpPreview refusés.
        if path.startswith("/ISAPI/Streaming/channels"):
            self._send(403, "")
            return "403"
        self._send(404, "")
        return "404"


def stats(every):
    """Ligne `STATS` périodique : requêtes et connexions de la période."""
    while True:
        time.sleep(every)
        with _LOCK:
            r, c = _STATE["requests"], _STATE["connections"]
            tr, tc = _STATE["total_requests"], _STATE["total_connections"]
            _STATE["requests"] = _STATE["connections"] = 0
        ts = datetime.now().strftime("%H:%M:%S")
        print(f"{ts}  STATS t={time.time() - _STARTED:.0f}s  requêtes={r} connexions={c} (sur {every:g} s)  cumul requêtes={tr} connexions={tc}", flush=True)


def main():
    p = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    p.add_argument("--host", default="127.0.0.1")
    p.add_argument("--port", type=int, default=8090)
    p.add_argument("--channels", type=int, default=16)
    p.add_argument("--offline", default="5,12", help="canaux hors ligne, ex. 5,12")
    p.add_argument("--login", default="admin")
    p.add_argument("--password", default="Mosaique-2026")
    p.add_argument("--lock-after", type=int, default=5, help="échecs Digest avant verrouillage (0 : jamais)")
    p.add_argument("--delay", type=float, default=0.15, help="temps de réponse d'une image (s)")
    p.add_argument("--no-proxy-picture", action="store_true", help="403 sur StreamingProxy : force le repli")
    p.add_argument("--no-image", default="", help="canaux en ligne sans image (404), ex. 14,15,16")
    p.add_argument("--sub-only", default="", help="canaux sans image du flux principal (500), secondaire seulement, ex. 15")
    p.add_argument("--device-error", default="", help="canaux dont l'image rend ResponseStatus deviceError (500), ex. 14,15")
    p.add_argument("--camera", action="append", default=[], metavar="N=IP[:PORT][/PROTO]",
                   help="caméra annoncée pour le canal N (défaut 192.0.2.(100+N):8000/HIKVISION), répétable")
    p.add_argument("--nonce-ttl", type=float, default=0, help="durée de vie d'un nonce Digest (s, 0 : illimitée)")
    p.add_argument("--stats", type=float, default=10, help="période des lignes STATS (s)")
    p.add_argument("--outage-at", type=float, default=None, help="panne : début, en s après le lancement")
    p.add_argument("--outage-for", type=float, default=40, help="panne : durée (s)")
    args = p.parse_args()
    Handler.nvr = Nvr(args)
    threading.Thread(target=stats, args=(args.stats,), daemon=True).start()
    server = ThreadingHTTPServer((args.host, args.port), Handler)
    print(f"Faux NVR sur http://{args.host}:{args.port} — {args.channels} canaux, hors ligne : {args.offline or 'aucun'}", flush=True)
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass


if __name__ == "__main__":
    main()
