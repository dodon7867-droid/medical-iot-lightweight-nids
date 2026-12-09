#!/usr/bin/env python3
"""WBS 12 operator relay. Live control is restricted to the two fixed lab endpoints."""
import argparse
import csv
from datetime import datetime
import hashlib
import http.server
import ipaddress
import json
import math
import os
from pathlib import Path
import re
import secrets
import shlex
import subprocess
import sys
import tempfile
import threading
import time
from urllib.parse import parse_qs, urlsplit


DECK = Path(__file__).with_name("nids-presentation.html")
VIEWERS = {"test": "203.0.113.7", "normal": "203.0.113.50"}
TEST = VIEWERS["test"]
TABLE, CHAIN, SET = "wbs12_manual", "forward_demo", "test_hold"
BLOCK_SECONDS, ALERT_SECONDS, FRAME_FRESH = 60, 120, 3
MAX_JPEG = 1_000_000
LABELS = {"Recon", "Login guess", "Service flood", "Lateral movement", "Exfiltration", "Off-profile"}
FIELDS = ("src", "dst", "dport", "tier", "label", "stage", "action", "until", "msg", "advice", "ts", "notify", "qualified")
DEVICES = "/opt/nids-response/devices.csv"
LOG = "/tmp/nids/events.jsonl"


class RelayError(Exception):
    pass


def host_arg(value):
    if not re.fullmatch(r"(?:[A-Za-z0-9_][A-Za-z0-9_.-]*@)?[A-Za-z0-9][A-Za-z0-9_.-]*", value):
        raise argparse.ArgumentTypeError("use an SSH config alias or user@IPv4/hostname")
    return value


def port_arg(value):
    port = int(value)
    if not 1 <= port <= 65535:
        raise argparse.ArgumentTypeError("port must be 1 to 65535")
    return port


def camera_arg(value):
    try:
        ip = ipaddress.IPv4Address(value)
    except ValueError as exc:
        raise argparse.ArgumentTypeError(str(exc)) from exc
    if not any(ip in ipaddress.ip_network(net) for net in ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16")):
        raise argparse.ArgumentTypeError("use the camera's private lab IPv4 address")
    return str(ip)


def ssh(host, port):
    args = ["ssh", "-T", "-o", "BatchMode=yes", "-o", "ConnectTimeout=4",
            "-o", "ServerAliveInterval=4", "-o", "ServerAliveCountMax=2"]
    if port is not None:
        args += ["-p", str(port)]
    return [*args, "--", host]


class Router:
    def __init__(self, args):
        self.camera = args.camera
        self.args = ssh(args.router, args.router_port)

    def call(self, command, stdin=None):
        try:
            result = subprocess.run([*self.args, command], input=stdin, capture_output=True,
                                    text=True, errors="replace", timeout=8)
        except (OSError, subprocess.TimeoutExpired) as exc:
            raise RelayError("Router SSH unavailable or timed out.") from exc
        if result.returncode:
            raise RelayError("Router command failed. Check SSH, nftables, the device table and the event log.")
        return result.stdout

    def check_devices(self):
        rows = list(csv.DictReader(self.call("cat " + DEVICES).splitlines()))
        for addr, expected_tier in ((self.camera, "3"), (TEST, "0")):
            matches = [r for r in rows if r.get("ip") == addr]
            if (len(matches) != 1 or matches[0].get("tier") != expected_tier
                    or matches[0].get("never_block") != "false"):
                raise RelayError("Check the registered tier-3 camera and fixed test VM in devices.csv.")

    def policy(self):
        try:
            data = json.loads(self.call(f"nft -j list table inet {TABLE}"))["nftables"]
            chains = [entry["chain"] for entry in data if "chain" in entry]
            rules = [entry["rule"] for entry in data if "rule" in entry]
            sets = [entry["set"] for entry in data if "set" in entry]
            if (len(chains) != 1 or len(rules) != 2 or len(sets) != 1 or sets[0]["name"] != SET
                    or "timeout" not in sets[0]["flags"] or
                    any(chains[0].get(k) != v for k, v in
                        {"name": CHAIN, "type": "filter", "hook": "forward", "prio": -40, "policy": "accept"}.items())):
                raise ValueError()
            for rule, expect in zip(rules, ((("saddr", "@"+SET), ("daddr", self.camera)),
                                              (("saddr", self.camera), ("daddr", "@"+SET)))):
                expr = rule["expr"]
                if rule["chain"] != CHAIN or len(expr) != 3 or "drop" not in expr[-1]:
                    raise ValueError()
                for item, (field, right) in zip(expr, expect):
                    match = item["match"]
                    if (match["op"] not in ("==", "in") or match["right"] != right
                            or match["left"] != {"payload": {"protocol": "ip", "field": field}}):
                        raise ValueError()
            elements = list(sets[0].get("elem", []))
            for entry in data:
                separate = entry.get("element", {})
                if separate.get("name") == SET:
                    elements.extend(separate["elem"])
            for element in elements:
                value = element if isinstance(element, str) else element["elem"]["val"]
                if value != TEST:
                    raise ValueError()
            return bool(elements)
        except (ValueError, KeyError, TypeError, AttributeError) as exc:
            raise RelayError("Dedicated firewall rules do not match this camera and viewer pair.") from exc

    def prepare(self):
        self.check_devices()
        tables = self.call("nft list tables").splitlines()
        if f"table inet {TABLE}" in tables:
            self.policy()
            return
        rules = (f"create table inet {TABLE}\n"
                 f"add set inet {TABLE} {SET} {{ type ipv4_addr; flags timeout; timeout {BLOCK_SECONDS}s; size 1; }}\n"
                 f"add chain inet {TABLE} {CHAIN} {{ type filter hook forward priority -40; policy accept; }}\n"
                 f"add rule inet {TABLE} {CHAIN} ip saddr @{SET} ip daddr {self.camera} drop\n"
                 f"add rule inet {TABLE} {CHAIN} ip saddr {self.camera} ip daddr @{SET} drop\n")
        self.call("nft -f -", rules)
        self.policy()

    def change(self, block):
        verb = "add" if block else "delete"
        element = f"{TEST} timeout {BLOCK_SECONDS}s" if block else TEST
        self.call("nft -f -", f"{verb} element inet {TABLE} {SET} {{ {element} }}\n")
        if self.policy() != block:
            raise RelayError("Unable to confirm the requested firewall membership.")

    def events(self):
        raw = self.call(f"date +%s && tail -n 500 {LOG}")
        clock, _, lines = raw.partition("\n")
        try:
            now = int(clock)
        except ValueError as exc:
            raise RelayError("Router clock unavailable.") from exc
        events = []
        for line in lines.splitlines():
            try:
                row = json.loads(line)
                if not isinstance(row, dict):
                    continue
                item = {k: row[k] for k in FIELDS if k in row and isinstance(row[k], (str, int))}
                if not all(k in item for k in ("ts", "src", "dst", "label", "action")):
                    continue
                if isinstance(row.get("why"), dict):
                    item["why"] = {k: v for k, v in row["why"].items() if type(v) in (int, float)}
                item["id"] = hashlib.sha256(line.encode()).hexdigest()[:24]
                events.append(item)
            except (ValueError, TypeError):
                continue
        return now, events


def event_time(ts):
    if type(ts) is int:
        return ts
    try:
        parsed = datetime.fromisoformat(ts.replace("Z", "+00:00"))
        return parsed.timestamp() if parsed.tzinfo is not None else -math.inf
    except (AttributeError, ValueError, OverflowError, OSError):
        return -math.inf


def alert_for(events, camera, now, consumed):
    for event in reversed(events):
        if (event.get("action") == "alert" and event.get("src") == TEST and event.get("dst") == camera
                and event.get("tier") == 3 and event.get("label") in LABELS
                and 0 <= now - event_time(event.get("ts")) <= ALERT_SECONDS and event["id"] not in consumed):
            return event["id"]
    return None


class Frames:
    """Keep two observed versions per viewer, so image GETs agree with their state snapshot."""
    def __init__(self, directory):
        self.directory = directory
        self.history = {key: {} for key in VIEWERS}
        self.lock = threading.Lock()

    def info(self, role):
        blank = {"seq": None, "receivedAt": None, "ageSeconds": None, "url": None}
        try:
            with self.lock, (self.directory / (role + ".jpg")).open("rb") as image:
                info = os.fstat(image.fileno())
                age = time.time() - info.st_mtime
                if age < -1 or not 4 <= info.st_size <= MAX_JPEG:
                    return blank
                seq = f"{info.st_mtime_ns:x}-{info.st_size:x}"
                frames = self.history[role]
                if seq not in frames:
                    data = image.read(MAX_JPEG + 1)
                    if len(data) != info.st_size or not (data.startswith(b"\xff\xd8") and data.endswith(b"\xff\xd9")):
                        return blank
                    frames[seq] = data
                    if len(frames) > 2:
                        del frames[next(iter(frames))]
                return {"seq": seq, "receivedAt": info.st_mtime, "ageSeconds": round(max(0, age), 2),
                        "url": f"/api/frame/{role}.jpg?v={seq}"}
        except OSError:
            return blank

    def get(self, role, seq):
        with self.lock:
            return self.history[role].get(seq)


class Monitor:
    def __init__(self, router, frames):
        self.router = router
        self.frames = frames
        self.token = secrets.token_urlsafe(32)
        self.mutation = threading.Lock()
        self.lock = threading.Lock()
        self.consumed = {}
        self.observed = 0.0
        self.current = {"routerTime": None, "events": [], "blocked": None, "candidate": None,
                        "error": "Waiting for the first router observation."}

    def refresh(self):
        try:
            clock, events = self.router.events()
            # Clear old action candidates as the eligibility window passes.
            self.consumed = {k: limit for k, limit in self.consumed.items() if limit >= clock}
            try:
                blocked = self.router.policy()
                error = ""
            except RelayError as exc:
                blocked = None
                error = f"{exc} Confirm --prepare before using controls."
            candidate = None if blocked is not False else alert_for(events, self.router.camera, clock, self.consumed)
            snapshot = {"routerTime": clock, "events": events, "candidate": candidate,
                        "blocked": blocked, "error": error}
            checked_at = time.monotonic()
        except RelayError as exc:
            with self.lock:
                snapshot = dict(self.current, blocked=None, candidate=None, error=str(exc))
            checked_at = 0.0
        with self.lock:
            self.current, self.observed = snapshot, checked_at
        return snapshot

    def poll(self):
        while True:
            with self.mutation:
                self.refresh()
            time.sleep(1.25)

    def state(self):
        with self.lock:
            snapshot = dict(self.current)
            fresh = not snapshot["error"] and time.monotonic() - self.observed <= 8
        if not fresh:
            snapshot.update(candidate=None, blocked=None, error=snapshot["error"] or "Router observation is stale.")
        return dict(snapshot, mode="live", fresh=bool(fresh), token=self.token, camera=self.router.camera,
                    testIp=TEST, normalIp=VIEWERS["normal"], viewers={v: self.frames.info(v) for v in VIEWERS})

    def event_feed(self):
        with self.lock:
            if not self.observed or time.monotonic() - self.observed > 8:
                raise RelayError("No fresh router event log.")
            return self.current["routerTime"], self.current["events"]

    def control(self, block, event_id):
        with self.mutation:
            if block:
                self.router.check_devices()
                current = self.refresh()
                if current["blocked"] is not False or not event_id or event_id != current["candidate"]:
                    raise RelayError("The selected camera alert expired, changed, or the path is already blocked.")
                for role in VIEWERS:
                    age = self.frames.info(role)["ageSeconds"]
                    if age is None or age > FRAME_FRESH:
                        raise RelayError("Confirm fresh independent frames from both viewers before blocking.")
            elif not self.router.policy():
                raise RelayError("There is no manual block to release.")
            with self.lock:
                self.current = dict(self.current, blocked=None, candidate=None,
                                    error="Awaiting firewall membership read-back.")
                self.observed = 0.0
            self.router.change(block)
            if block:
                self.consumed[event_id] = current["routerTime"] + ALERT_SECONDS
            self.refresh()


class Handler(http.server.BaseHTTPRequestHandler):
    def reply(self, code, payload, content_type="application/json; charset=utf-8", headers=()):
        if not isinstance(payload, bytes):
            payload = json.dumps(payload, ensure_ascii=False, allow_nan=False).encode()
        self.send_response(code)
        for key, value in (("Content-Type", content_type), ("Content-Length", str(len(payload))),
                           ("Cache-Control", "no-store"), ("X-Content-Type-Options", "nosniff"),
                           ("X-Frame-Options", "DENY"), ("Referrer-Policy", "no-referrer")):
            self.send_header(key, value)
        for key, value in headers:
            self.send_header(key, value)
        self.end_headers()
        try:
            self.wfile.write(payload)
        except (BrokenPipeError, ConnectionResetError):
            pass

    def local(self):
        return self.headers.get("Host") in {f"{name}:{self.server.server_port}" for name in ("localhost", "127.0.0.1")}

    def do_GET(self):
        if not self.local():
            return self.reply(403, {"error": "Use the local operator URL."})
        route = urlsplit(self.path)
        monitor = self.server.monitor
        if route.path in ("/", "/nids-presentation.html"):
            try:
                return self.reply(200, DECK.read_bytes(), "text/html; charset=utf-8")
            except OSError:
                return self.reply(404, {"error": "Presentation HTML unavailable."})
        if route.path == "/api/state":
            return self.reply(200, monitor.state())
        if route.path == "/events.jsonl":
            try:
                clock, events = monitor.event_feed()
            except RelayError as exc:
                return self.reply(503, {"error": str(exc)})
            body = "".join(json.dumps(e, ensure_ascii=False) + "\n" for e in events).encode()
            return self.reply(200, body, "application/x-ndjson; charset=utf-8",
                              (("X-Router-Time", str(clock)), ("X-NIDS-Event-Source", "router")))
        match = re.fullmatch(r"/api/frame/(normal|test)\.jpg", route.path)
        if match:
            seq = parse_qs(route.query).get("v", [""])[0]
            frame = monitor.frames.get(match.group(1), seq)
            if frame:
                return self.reply(200, frame, "image/jpeg")
        self.reply(404, {"error": "Resource unavailable."})

    def do_POST(self):
        monitor = self.server.monitor
        if (not self.local() or self.headers.get("Origin") != "http://" + self.headers.get("Host", "")
                or not secrets.compare_digest(self.headers.get("X-NIDS-Token", "").encode(), monitor.token.encode())):
            return self.reply(403, {"ok": False, "error": "Open the relay on loopback and refresh."})
        if self.path not in ("/api/block", "/api/release"):
            return self.reply(404, {"ok": False, "error": "Unknown operation."})
        if self.headers.get_content_type() != "application/json":
            return self.reply(415, {"ok": False, "error": "Expected a JSON object."})
        try:
            length = int(self.headers.get("Content-Length", "0"))
            if not 1 <= length <= 512:
                raise ValueError()
            body = json.loads(self.rfile.read(length))
            block = self.path == "/api/block"
            if type(body) is not dict or set(body) != ({"eventId"} if block else set()):
                raise ValueError()
            if block and not isinstance(body["eventId"], str):
                raise ValueError()
        except (ValueError, UnicodeDecodeError):
            return self.reply(400, {"ok": False, "error": "Invalid operation fields."})
        try:
            monitor.control(block, body.get("eventId"))
        except RelayError as exc:
            return self.reply(409, {"ok": False, "error": str(exc)})
        self.reply(200, {"ok": True})

    def log_message(self, *args):
        return


def capture_command(camera, role):
    # The route and RTSP source are checked by the VM. Only decoded frames travel
    # back to the operator on its independent management SSH connection.
    return f"""set -e
route=$(ip -4 route get {camera} | tr '\\n\\t' '  ')
case " $route " in *" via 203.0.113.1 "*) ;; *) echo 'Wrong camera gateway for this viewer.' >&2; exit 20;; esac
case " $route " in *" src {VIEWERS[role]} "*) ;; *) echo 'Wrong camera source IP for this viewer.' >&2; exit 20;; esac
url=$(cat /tmp/nids-demo-rtsp-url)
authority=${{url#rtsp://}}; authority=${{authority%%/*}}; authority=${{authority##*@}}
case "$url" in rtsp://*/*) ;; *) echo 'Expected a camera RTSP URL.' >&2; exit 20;; esac
case "$authority" in {camera}|{camera}:554|{camera}:8554) ;; *) echo 'Expected the registered camera on RTSP port 554 or 8554.' >&2; exit 20;; esac
exec ffmpeg -nostdin -hide_banner -loglevel error -rtsp_transport tcp -timeout 8000000 -i "$url" -an -sn -dn -vf "select='isnan(prev_selected_t)+gte(t-prev_selected_t,0.5)',scale=480:-2" -vsync 0 -c:v mjpeg -q:v 5 -f image2pipe pipe:1 2>/dev/null"""


def write_frames(pipe, path):
    pending = bytearray()
    while True:
        part = os.read(pipe.fileno(), 32768)
        if not part:
            return
        pending.extend(part)
        while True:
            start = pending.find(b"\xff\xd8")
            if start < 0:
                del pending[:-1]
                break
            del pending[:start]
            end = pending.find(b"\xff\xd9", 2)
            if end < 0:
                if len(pending) > MAX_JPEG:
                    raise RelayError("JPEG exceeds the frame size limit.")
                break
            frame = pending[:end+2]
            del pending[:end+2]
            if len(frame) > MAX_JPEG:
                raise RelayError("JPEG exceeds the frame size limit.")
            with tempfile.NamedTemporaryFile(dir=path.parent, delete=False) as out:
                tmp = Path(out.name)
                try:
                    out.write(frame)
                    out.flush()
                    os.replace(tmp, path)
                finally:
                    tmp.unlink(missing_ok=True)


def capture(args):
    args.frames_dir.mkdir(mode=0o700, parents=True, exist_ok=True)
    role = args.capture_viewer
    target = args.frames_dir / (role + ".jpg")
    command = ssh(args.viewer_host, args.viewer_port) + [capture_command(args.camera, role)]
    print(f"Receiving {role} viewer frames into {target}. Ctrl+C to stop.", flush=True)
    while True:
        child = subprocess.Popen(command, stdout=subprocess.PIPE)
        try:
            write_frames(child.stdout, target)
        finally:
            child.stdout.close()
            child.terminate()
            try:
                child.wait(timeout=2)
            except subprocess.TimeoutExpired:
                child.kill()
                child.wait()
        if child.returncode == 20:
            raise RelayError("The viewer failed its camera, source-IP or gateway check.")
        print("Viewer connection ended. Retrying after 3 seconds.", file=sys.stderr, flush=True)
        time.sleep(3)


def main():
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--camera", required=True, type=camera_arg, help="registered private tier-3 IPv4")
    modes = ap.add_mutually_exclusive_group()
    modes.add_argument("--prepare", action="store_true", help="explicitly prepare and verify dedicated nft rules")
    modes.add_argument("--capture-viewer", choices=VIEWERS, help="collect decoded JPEG frames from one viewer VM")
    ap.add_argument("--viewer-host", type=host_arg, help="management SSH alias or user@host of that viewer VM")
    ap.add_argument("--viewer-port", type=port_arg, help="viewer management SSH port (default: SSH config)")
    ap.add_argument("--router", default="root@127.0.0.1", type=host_arg, help="router management SSH target")
    ap.add_argument("--router-port", default=2222, type=port_arg)
    ap.add_argument("--frames-dir", type=Path, default=Path("viewer-frames"))
    ap.add_argument("--port", type=port_arg, default=8765)
    args = ap.parse_args()
    if args.capture_viewer:
        if not args.viewer_host:
            ap.error("--capture-viewer requires --viewer-host")
        return capture(args)
    if args.viewer_host or args.viewer_port:
        ap.error("--viewer-host/--viewer-port require --capture-viewer")
    router = Router(args)
    if args.prepare:
        router.prepare()
        print("Dedicated firewall rules verified. Manual blocks expire after 60 seconds.")
        return
    monitor = Monitor(router, Frames(args.frames_dir))
    with http.server.ThreadingHTTPServer(("127.0.0.1", args.port), Handler) as server:
        server.monitor = monitor
        threading.Thread(target=monitor.poll, daemon=True).start()
        print(f"Open http://127.0.0.1:{args.port}/nids-presentation.html?mode=live#slide-6", flush=True)
        server.serve_forever()


if __name__ == "__main__":
    try:
        main()
    except KeyboardInterrupt:
        pass
    except (RelayError, OSError) as err:
        sys.exit(str(err))
