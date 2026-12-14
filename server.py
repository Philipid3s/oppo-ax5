#!/usr/bin/env python3
"""
AX5 Flasher - local web wizard to inspect an Android phone over USB, unlock its
bootloader and flash a Generic System Image (GSI).

Listens on 127.0.0.1 only. No third-party dependencies (Python 3.9+ stdlib).
Start:  python server.py [--port 8765]      then open http://127.0.0.1:8765
"""
import argparse
import gzip
import hashlib
import ipaddress
import json
import lzma
import os
import re
import shlex
import shutil
import socket
import struct
import subprocess
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
import uuid
import zipfile
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

VERSION = "1.1.0"
ROOT = Path(__file__).resolve().parent
STATIC = ROOT / "static"
IMAGES = ROOT / "images"
DOWNLOADS = ROOT / "downloads"
BACKUPS = ROOT / "backups"
LOGS = ROOT / "logs"
CATALOG = ROOT / "catalog.json"
HOST = "127.0.0.1"  # never configurable: this server runs adb/fastboot
PORT = int(os.environ.get("PORT", "8765"))

MAX_BODY = 64 * 1024
MAX_DOWNLOAD = 8 * 1024 ** 3
DISK_MARGIN = 512 * 1024 ** 2
MAX_JOBS = 100
MIN_BATTERY = 50
USER_AGENT = f"ax5-flasher/{VERSION}"

# Timeouts (seconds) so a phone unplugged mid-command never hangs a job forever
# (fastboot otherwise waits indefinitely with "< waiting for any device >").
T_SHORT, T_ERASE, T_FLASH, T_WIPE = 60, 300, 45 * 60, 15 * 60

for d in (IMAGES, DOWNLOADS, BACKUPS, LOGS):
    d.mkdir(exist_ok=True)


# --------------------------------------------------------------------------- tools
def find_tool(name):
    exe = name + (".exe" if os.name == "nt" else "")
    candidates = []
    for env in ("ANDROID_SDK_ROOT", "ANDROID_HOME"):
        if os.environ.get(env):
            candidates.append(Path(os.environ[env]) / "platform-tools" / exe)
    if os.environ.get("LOCALAPPDATA"):
        candidates.append(Path(os.environ["LOCALAPPDATA"]) / "Android" / "Sdk" / "platform-tools" / exe)
    candidates.append(Path.home() / "Library" / "Android" / "sdk" / "platform-tools" / exe)
    candidates.append(Path.home() / "Android" / "Sdk" / "platform-tools" / exe)
    for c in candidates:
        if c.is_file():
            return str(c)
    return shutil.which(name)


ADB = find_tool("adb")
FASTBOOT = find_tool("fastboot")

STATE = {"dry_run": True}
JOBS = {}
JOBS_LOCK = threading.Lock()
PHONE_LOCK = threading.Lock()   # one phone-touching job at a time
FILES_LOCK = threading.Lock()   # one decompression at a time (avoids two writers on one file)
ACTIVE_DOWNLOADS = set()
ACTIVE_LOCK = threading.Lock()
RELEASE_CACHE = {}


class ApiError(Exception):
    def __init__(self, message, code=400):
        super().__init__(message)
        self.code = code


class JobError(Exception):
    pass


class Cancelled(JobError):
    pass


def short(args):
    """Command line for display, with tool paths shortened."""
    out = []
    for a in args:
        a = str(a)
        if a in (ADB, FASTBOOT):
            a = Path(a).stem
        out.append(shlex.quote(a))
    return " ".join(out)


def run_quick(args, timeout=20):
    try:
        p = subprocess.run(args, capture_output=True, text=True, timeout=timeout, errors="replace")
        return p.returncode, (p.stdout or "") + (p.stderr or "")
    except FileNotFoundError:
        return 127, f"not found: {args[0]}"
    except subprocess.TimeoutExpired:
        return 124, "timed out"


def adb_devices():
    if not ADB:
        return []
    _, out = run_quick([ADB, "devices", "-l"])
    devs = []
    for line in out.splitlines():
        if not line.strip() or line.startswith(("List of", "*")):
            continue
        parts = line.split()
        if len(parts) >= 2:
            info = {}
            for p in parts[2:]:
                k, _, v = p.partition(":")
                info[k] = v
            devs.append({"serial": parts[0], "state": parts[1], **info})
    return devs


def fastboot_devices():
    if not FASTBOOT:
        return []
    _, out = run_quick([FASTBOOT, "devices"], timeout=10)
    devs = []
    for line in out.splitlines():
        parts = line.split()
        if len(parts) >= 2 and parts[1] in ("fastboot", "fastbootd"):
            devs.append({"serial": parts[0], "state": parts[1]})
    return devs


def getvar(name, serial=None):
    args = [FASTBOOT] + (["-s", serial] if serial else []) + ["getvar", name]
    _, out = run_quick(args, timeout=15)
    for line in out.splitlines():
        line = line.strip()
        if line.startswith("(bootloader)"):
            line = line[len("(bootloader)"):].strip()
        if line.lower().startswith(name.lower() + ":"):
            return line[len(name) + 1:].strip()
    return None


# --------------------------------------------------------------------------- analysis
def parse_battery(text):
    vals = dict(re.findall(r"^\s*([A-Za-z ]+):\s*(\S+)\s*$", text, re.M))
    level = vals.get("level")
    powered = any(vals.get(k) == "true" for k in ("AC powered", "USB powered", "Wireless powered"))
    return {"level": int(level) if level and level.isdigit() else None, "powered": powered}


def analyse(props, kernel_arch, battery=None):
    g = props.get
    abilist64 = g("ro.product.cpu.abilist64", "")
    abi = g("ro.product.cpu.abi", "")
    if abi.startswith("x86"):
        arch = "x86_64" if abilist64 else "x86"
    elif abilist64:
        arch = "arm64"
    elif "64" in kernel_arch:
        arch = "a64"  # 64-bit kernel/binder with 32-bit userspace ("arm32_binder64")
    else:
        arch = "arm"

    ab = g("ro.build.ab_update") == "true"
    sar = g("ro.build.system_root_image") == "true"
    treble = g("ro.treble.enabled") == "true"
    vndk_lite = g("ro.vndk.lite") == "true"
    dynamic = g("ro.boot.dynamic_partitions") == "true"
    try:
        sdk = int(g("ro.build.version.sdk", "0") or 0)
    except ValueError:
        sdk = 0
    partition = "ab" if (ab or sar or sdk >= 29) else "aonly"
    variant = f"{arch}_{'b' if partition == 'ab' else 'a'}vN"

    warnings, notes = [], []
    if not treble:
        warnings.append("ro.treble.enabled is not 'true': this phone does not advertise Project Treble, "
                        "so a GSI is unlikely to boot.")
    if battery and battery.get("level") is not None and battery["level"] < MIN_BATTERY:
        warnings.append(f"Battery is at {battery['level']}%. Charge to at least {MIN_BATTERY}% before "
                        "unlocking or flashing: a phone that dies mid-flash may not start again.")
    if g("ro.boot.flash.locked") == "1" or g("ro.boot.verifiedbootstate") == "green":
        notes.append("Bootloader is currently LOCKED (verified boot state: "
                     f"{g('ro.boot.verifiedbootstate', '?')}).")
    if g("ro.oem_unlock_supported") in ("0", "") and g("sys.oem_unlock_allowed") != "1":
        warnings.append("The OS does not report OEM-unlock support (ro.oem_unlock_supported). "
                        "Oppo rarely enables it: the standard fastboot unlock will probably be refused.")
    elif g("sys.oem_unlock_allowed") != "1":
        notes.append("Turn on 'OEM unlocking' in Developer options before trying to unlock (if the toggle exists).")
    if 0 < sdk <= 28:
        notes.append(f"Vendor is Android {g('ro.build.version.release')} (SDK {sdk}). Newer GSIs may not boot on an old "
                     "vendor: start with Android 11 era builds (phh v3xx), vanilla, then go newer.")
    if partition == "aonly" or arch in ("arm", "a64"):
        notes.append(f"Variant '{arch} / {partition}' is uncommon. phh stopped publishing A-only images at "
                     "Android 11 (v300); its A/B images are meant to boot on A-only phones too, so those are "
                     "marked as matches. 32-bit userspace = files named 'arm32_binder64' (a64).")
    if vndk_lite:
        notes.append("Vendor uses VNDK-lite: prefer images tagged 'vndklite' when available.")

    return {
        "model": g("ro.product.model"),
        "brand": g("ro.product.brand"),
        "device": g("ro.product.device"),
        "board": g("ro.product.board") or g("ro.board.platform"),
        "platform": g("ro.board.platform"),
        "android": g("ro.build.version.release"),
        "sdk": sdk,
        "security_patch": g("ro.build.version.security_patch"),
        "build": g("ro.build.display.id"),
        "cpu_abi": abi,
        "abilist64": abilist64,
        "kernel_arch": kernel_arch,
        "treble": treble,
        "ab_update": ab,
        "system_as_root": sar,
        "dynamic_partitions": dynamic,
        "vndk_version": g("ro.vndk.version"),
        "vndk_lite": vndk_lite,
        "oem_unlock_supported": g("ro.oem_unlock_supported"),
        "oem_unlock_allowed": g("sys.oem_unlock_allowed"),
        "flash_locked": g("ro.boot.flash.locked"),
        "verified_boot_state": g("ro.boot.verifiedbootstate"),
        "battery": battery,
        "recommended": {"arch": arch, "partition": partition, "variant": variant, "vndk_lite": vndk_lite},
        "warnings": warnings,
        "notes": notes,
    }


def single_adb_serial():
    devs = adb_devices()
    ready = [d for d in devs if d["state"] == "device"]
    if not ready:
        if any(d["state"] == "unauthorized" for d in devs):
            raise ApiError("Phone is connected but unauthorized: accept the 'Allow USB debugging?' prompt on the phone.")
        raise ApiError("No phone in adb mode. Connect it with USB debugging on.")
    if len(ready) > 1:
        raise ApiError("More than one adb device connected; keep only the phone plugged in.")
    return ready[0]["serial"]


def inspect_adb():
    if not ADB:
        raise ApiError("adb not found. Install Android SDK platform-tools.")
    serial = single_adb_serial()
    _, out = run_quick([ADB, "-s", serial, "shell", "getprop"], timeout=30)
    props = dict(re.findall(r"^\[([^\]]+)\]: \[(.*)\]\s*$", out, re.M))
    if not props:
        raise ApiError("Could not read device properties: " + out[:300])
    _, um = run_quick([ADB, "-s", serial, "shell", "uname", "-m"])
    _, bat = run_quick([ADB, "-s", serial, "shell", "dumpsys", "battery"])
    result = analyse(props, um.strip(), parse_battery(bat))
    result["serial"] = serial
    return result


def inspect_fastboot():
    if not FASTBOOT:
        raise ApiError("fastboot not found. Install Android SDK platform-tools.")
    devs = fastboot_devices()
    if not devs:
        raise ApiError("No phone in fastboot (bootloader) mode. Use 'Reboot to bootloader' first.")
    if len(devs) > 1:
        raise ApiError("More than one fastboot device connected.")
    s = devs[0]["serial"]
    names = ["product", "unlocked", "secure", "slot-count", "current-slot", "is-userspace",
             "version-bootloader", "battery-soc-ok", "battery-voltage",
             "partition-type:system", "partition-size:system", "has-slot:system"]
    return {"serial": s, "mode": devs[0]["state"], "vars": {n: getvar(n, s) for n in names}}


# --------------------------------------------------------------------------- jobs
class Job:
    def __init__(self, action, title, dry_run, cancellable):
        self.id = uuid.uuid4().hex[:10]
        self.action = action
        self.title = title
        self.dry_run = dry_run
        self.cancellable = cancellable
        self.cancel_event = threading.Event()
        self.log = []
        self.status = "running"
        self.progress = None
        self.result = None
        self.started = time.time()
        self.finished = None
        self._file = open(LOGS / f"{time.strftime('%Y%m%d-%H%M%S')}-{action}-{self.id}.log",
                          "a", encoding="utf-8")

    def emit(self, line):
        entry = f"[{time.strftime('%H:%M:%S')}] {line}"
        self.log.append(entry)
        try:
            self._file.write(entry + "\n")
            self._file.flush()
        except (OSError, ValueError):
            pass

    def check_cancel(self):
        if self.cancel_event.is_set():
            raise Cancelled("Cancelled by user.")

    def close(self):
        self.finished = time.time()
        try:
            self._file.close()
        except OSError:
            pass

    def summary(self):
        return {"id": self.id, "action": self.action, "title": self.title, "status": self.status,
                "dry_run": self.dry_run, "progress": self.progress, "cancellable": self.cancellable,
                "started": self.started, "finished": self.finished}

    def to_json(self, since=0):
        since = max(0, min(since, len(self.log)))
        return {**self.summary(), "result": self.result, "log": self.log[since:], "next": len(self.log)}


def run_cmd(job, args, destructive=False, allow_fail=False, timeout=T_SHORT):
    """Run a command, streaming its output into the job log. Always time-limited."""
    shown = short(args)
    if destructive and job.dry_run:
        job.emit(f"[dry-run] would run: {shown}")
        return 0, ""
    job.emit(f"$ {shown}")
    p = subprocess.Popen(args, stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                         text=True, errors="replace", bufsize=1)
    timed_out = threading.Event()

    def kill():
        timed_out.set()
        p.kill()

    timer = threading.Timer(timeout, kill)
    timer.start()
    captured = []
    try:
        for line in p.stdout:
            line = line.rstrip()
            if line:
                captured.append(line)
                job.emit("    " + line)
        rc = p.wait()
    finally:
        timer.cancel()
    if timed_out.is_set():
        if allow_fail:
            job.emit(f"timed out after {timeout}s: {shown}")
            return 124, "\n".join(captured)
        raise JobError(f"Timed out after {timeout}s (phone unplugged?): {shown}")
    if rc != 0 and not allow_fail:
        raise JobError(f"Command failed (exit {rc}): {shown}")
    return rc, "\n".join(captured)


def prune_jobs():
    with JOBS_LOCK:
        done = sorted((j for j in JOBS.values() if j.status != "running"), key=lambda j: j.started)
        while len(JOBS) > MAX_JOBS and done:
            JOBS.pop(done.pop(0).id, None)


def start_job(action, title, fn, phone=True, cancellable=False):
    if phone and not PHONE_LOCK.acquire(blocking=False):
        raise ApiError("Another phone operation is running. Wait for it to finish.", 409)
    try:
        # Dry run only concerns the phone; downloads and decompression always run for real.
        job = Job(action, title, STATE["dry_run"] and phone, cancellable)
    except Exception:
        if phone:
            PHONE_LOCK.release()
        raise
    with JOBS_LOCK:
        JOBS[job.id] = job
    prune_jobs()

    def runner():
        try:
            job.emit(f"=== {title}{'  (DRY RUN - nothing will be changed on the phone)' if job.dry_run else ''} ===")
            job.result = fn(job)
            job.status = "done"
            job.emit("=== finished ===")
        except Cancelled as e:
            job.status = "cancelled"
            job.emit(f"--- {e}")
        except JobError as e:
            job.status = "failed"
            job.emit(f"!!! {e}")
        except Exception as e:  # noqa: BLE001
            job.status = "failed"
            job.emit(f"!!! Unexpected error: {e!r}")
        finally:
            job.close()
            if phone:
                PHONE_LOCK.release()

    threading.Thread(target=runner, daemon=True, name=f"job-{action}").start()
    return job


def one_fastboot_device(job):
    devs = fastboot_devices()
    if len(devs) == 1:
        job.emit(f"Fastboot device: {devs[0]['serial']} ({devs[0]['state']})")
        return devs[0]["serial"]
    msg = "No phone in fastboot mode." if not devs else "More than one fastboot device connected."
    if job.dry_run:
        job.emit(f"[dry-run] warning: {msg} Continuing the simulation.")
        return None
    raise JobError(msg)


def fb(serial, *args):
    return [FASTBOOT] + (["-s", serial] if serial else []) + list(args)


def battery_guard(job, serial):
    """Refuse destructive work if the bootloader reports a low battery."""
    if not serial:
        return
    soc = (getvar("battery-soc-ok", serial) or "").lower()
    volt = getvar("battery-voltage", serial)
    if volt:
        job.emit(f"Battery voltage: {volt}")
    if soc == "no":
        if job.dry_run:
            job.emit("[dry-run] warning: bootloader reports battery too low (battery-soc-ok: no).")
            return
        raise JobError("Bootloader reports the battery is too low (battery-soc-ok: no). Charge the phone first.")


# --------------------------------------------------------------------------- params
def p_bool(p, key, default):
    v = p.get(key, default)
    if not isinstance(v, bool):
        raise JobError(f"Parameter '{key}' must be true or false.")
    return v


def p_str(p, key, required=True, max_len=2048):
    v = p.get(key)
    if v is None or v == "":
        if required:
            raise JobError(f"Parameter '{key}' is required.")
        return None
    if not isinstance(v, str) or len(v) > max_len:
        raise JobError(f"Parameter '{key}' must be a string of at most {max_len} characters.")
    return v


# --------------------------------------------------------------------------- images
def safe_file(name):
    """Resolve a plain file name inside images/ or downloads/ only."""
    if not name or name != Path(name).name or name.startswith("."):
        raise JobError(f"Invalid file name: {name!r}")
    for base in (IMAGES, DOWNLOADS):
        p = (base / name).resolve()
        if p.parent == base.resolve() and p.is_file():
            return p
    raise JobError(f"File not found in images/ or downloads/: {name}")


def image_info(path):
    """Detect format and filesystem size (bytes) of a system image."""
    with open(path, "rb") as f:
        head = f.read(28)
        f.seek(1024)
        sb = f.read(1024)
    if len(head) >= 28 and head[:4] == b"\x3a\xff\x26\xed":
        _, _, _, _, _, blk_sz, total_blks, _, _ = struct.unpack("<IHHHHIIII", head)
        return {"kind": "sparse", "fs_size": blk_sz * total_blks}
    if len(sb) >= 0x154 and sb[0x38:0x3a] == b"\x53\xef":
        blocks_lo, = struct.unpack_from("<I", sb, 4)
        log_bs, = struct.unpack_from("<I", sb, 24)
        incompat, = struct.unpack_from("<I", sb, 0x60)
        blocks_hi = struct.unpack_from("<I", sb, 0x150)[0] if incompat & 0x80 else 0
        if log_bs > 6:
            return {"kind": "ext4", "fs_size": None}
        return {"kind": "ext4", "fs_size": ((blocks_hi << 32) | blocks_lo) * (1024 << log_bs)}
    if len(sb) >= 0x28 and sb[:4] == b"\xe2\xe1\xf5\xe0":
        blkszbits = sb[12]
        blocks, = struct.unpack_from("<I", sb, 0x24)
        return {"kind": "erofs", "fs_size": blocks << blkszbits if blkszbits < 32 else None}
    return {"kind": None, "fs_size": None}


def image_kind(path):
    return image_info(path)["kind"]


def ensure_space(folder, needed, what):
    free = shutil.disk_usage(folder).free
    if needed + DISK_MARGIN > free:
        raise JobError(f"Not enough disk space for {what}: need about {(needed + DISK_MARGIN) // 2**20} MiB, "
                       f"{free // 2**20} MiB free.")


def copy_stream(job, src, dst, label, total=None, hasher=None, limit=None):
    done, mark, step = 0, 256 * 2**20, 256 * 2**20
    while True:
        job.check_cancel()
        chunk = src.read(4 * 2**20)
        if not chunk:
            break
        done += len(chunk)
        if limit and done > limit:
            raise JobError(f"Output exceeds the {limit // 2**30} GiB limit; stopping.")
        dst.write(chunk)
        if hasher:
            hasher.update(chunk)
        if total:
            job.progress = min(100.0, round(done * 100 / total, 1))
        if done >= mark:
            job.emit(f"{label}: {done // 2**20} MiB" + (f" / {total // 2**20} MiB" if total else ""))
            mark += step
    return done


def atomic_write(job, out, writer):
    """Write to out.part, then rename: an interrupted run never leaves a truncated file behind."""
    part = out.with_name(out.name + ".part")
    try:
        with open(part, "wb") as dst:
            writer(dst)
        os.replace(part, out)
    except BaseException:
        part.unlink(missing_ok=True)
        raise


def prepare_image(job, path):
    """Decompress .xz/.gz/.zip into images/ and return the raw .img path."""
    suffix = path.suffix.lower()
    if suffix == ".img":
        return path
    with FILES_LOCK:
        if suffix in (".xz", ".gz"):
            out = IMAGES / path.with_suffix("").name
            if not out.name.lower().endswith(".img"):
                out = out.with_name(out.name + ".img")
            if out.exists() and out.stat().st_mtime >= path.stat().st_mtime:
                job.emit(f"Using already-decompressed {out.name}")
                return out
            # Uncompressed size is not cheaply known; GSIs compress roughly 3-4x.
            ensure_space(IMAGES, path.stat().st_size * 4, "decompression")
            job.emit(f"Decompressing {path.name} -> images/{out.name} (this takes a few minutes)...")
            opener = lzma.open if suffix == ".xz" else gzip.open
            with opener(path, "rb") as src:
                atomic_write(job, out, lambda dst: copy_stream(job, src, dst, "decompressed", limit=MAX_DOWNLOAD))
            return out
        if suffix == ".zip":
            with zipfile.ZipFile(path) as z:
                imgs = [i for i in z.infolist() if i.filename.lower().endswith(".img") and not i.is_dir()]
                if not imgs:
                    raise JobError("No .img file inside the zip.")
                member = max(imgs, key=lambda i: i.file_size)
                if member.file_size > MAX_DOWNLOAD:
                    raise JobError("Image inside the zip is larger than the size limit.")
                ensure_space(IMAGES, member.file_size, "extraction")
                out = IMAGES / Path(member.filename).name  # basename only: no path traversal
                job.emit(f"Extracting {member.filename} -> images/{out.name}...")
                with z.open(member) as src:
                    atomic_write(job, out, lambda dst: copy_stream(
                        job, src, dst, "extracted", total=member.file_size, limit=MAX_DOWNLOAD))
                return out
    raise JobError(f"Unsupported file type: {path.name} (use .img, .img.xz, .img.gz or .zip)")


# --------------------------------------------------------------------------- downloads
def check_public_https(url):
    """Allow only https URLs that resolve to public addresses (no localhost / LAN)."""
    u = urllib.parse.urlparse(url)
    if u.scheme != "https" or not u.hostname:
        raise JobError(f"Only https:// URLs are allowed: {url}")
    try:
        infos = socket.getaddrinfo(u.hostname, u.port or 443, proto=socket.IPPROTO_TCP)
    except socket.gaierror as e:
        raise JobError(f"Cannot resolve {u.hostname}: {e}")
    for info in infos:
        ip = ipaddress.ip_address(info[4][0].split("%")[0])
        if not ip.is_global:
            raise JobError(f"Refusing to download from a non-public address ({u.hostname} -> {ip}).")


class SafeRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        check_public_https(newurl)
        return super().redirect_request(req, fp, code, msg, headers, newurl)


OPENER = urllib.request.build_opener(SafeRedirect)


def sanitize_name(name):
    name = re.sub(r"[^A-Za-z0-9._+-]", "_", name).lstrip(".")
    return name[:200] or "download.bin"


# --------------------------------------------------------------------------- actions
def act_reboot_bootloader(job, _p):
    try:
        serial = single_adb_serial()
    except ApiError as e:
        raise JobError(str(e))
    run_cmd(job, [ADB, "-s", serial, "reboot", "bootloader"])
    job.emit("The phone should show the fastboot screen in a few seconds.")


def act_reboot_system(job, _p):
    s = one_fastboot_device(job)
    run_cmd(job, fb(s, "reboot"))


def act_unlock_ability(job, _p):
    s = one_fastboot_device(job)
    if not s:
        return None
    for var in ("unlocked", "secure", "battery-soc-ok"):
        job.emit(f"{var}: {getvar(var, s)}")
    _, out = run_cmd(job, fb(s, "flashing", "get_unlock_ability"), allow_fail=True)
    m = re.search(r"get_unlock_ability:\s*(\d)", out)
    ability = m.group(1) if m else None
    if ability == "1":
        job.emit("Unlock ability = 1: the bootloader accepts unlock requests.")
    elif ability == "0":
        job.emit("Unlock ability = 0: unlocking is blocked (turn on 'OEM unlocking', or the vendor forbids it).")
    else:
        job.emit("The bootloader did not answer get_unlock_ability (common on Oppo).")
    return {"ability": ability}


def act_unlock(job, p):
    if p.get("confirm") != "UNLOCK":
        raise JobError("Confirmation text must be exactly UNLOCK.")
    s = one_fastboot_device(job)
    if s and (getvar("unlocked", s) or "").lower() == "yes":
        job.emit("Bootloader is already unlocked. Nothing to do.")
        return {"unlocked": True}
    battery_guard(job, s)
    job.emit("Watch the phone: it may ask you to confirm with the volume keys and the power button.")
    job.emit("Unlocking ERASES ALL DATA on the phone.")
    rc, out = run_cmd(job, fb(s, "flashing", "unlock"), destructive=True, allow_fail=True, timeout=180)
    if job.dry_run:
        run_cmd(job, fb(s, "oem", "unlock"), destructive=True)
        return {"unlocked": None}
    if rc != 0 or re.search(r"FAILED|unknown command|not allowed", out, re.I):
        job.emit("'flashing unlock' was refused, trying the older 'oem unlock'...")
        run_cmd(job, fb(s, "oem", "unlock"), destructive=True, allow_fail=True, timeout=180)
    time.sleep(2)
    state = (getvar("unlocked", s) or "").lower() if fastboot_devices() else "unknown (device rebooted)"
    job.emit(f"unlocked: {state}")
    if state == "yes":
        return {"unlocked": True}
    job.emit("The bootloader is still locked. Oppo does not offer an official unlock for most models; "
             "see the notes in step 3 for model-specific community methods.")
    return {"unlocked": False}


def act_backup(job, _p):
    try:
        s = single_adb_serial()
    except ApiError as e:
        raise JobError(str(e))
    dest = BACKUPS / time.strftime("%Y%m%d-%H%M%S")
    dest.mkdir(parents=True)
    _, props = run_quick([ADB, "-s", s, "shell", "getprop"], timeout=30)
    (dest / "getprop.txt").write_text(props, encoding="utf-8")
    job.emit(f"Saved device properties to {dest / 'getprop.txt'}")
    folders = ("DCIM", "Pictures", "Download", "Documents", "Movies", "Music", "Recordings")
    for i, folder in enumerate(folders):
        job.progress = round(i * 100 / len(folders), 1)
        rc, _ = run_quick([ADB, "-s", s, "shell", "ls", f"/sdcard/{folder}"], timeout=15)
        if rc != 0:
            job.emit(f"skip /sdcard/{folder} (not present)")
            continue
        run_cmd(job, [ADB, "-s", s, "pull", "-a", f"/sdcard/{folder}", str(dest)], allow_fail=True, timeout=4 * 3600)
    job.progress = 100.0
    job.emit(f"Backup folder: {dest}")
    job.emit("Note: apps, app data, SMS and contacts are NOT included. Export contacts from the phone separately.")
    return {"path": str(dest)}


def act_prepare(job, p):
    img = prepare_image(job, safe_file(p_str(p, "image", max_len=255)))
    info = image_info(img)
    job.emit(f"Ready: images/{img.name} ({img.stat().st_size // 2**20} MiB, format: {info['kind'] or 'unknown'}"
             + (f", filesystem {info['fs_size'] // 2**20} MiB" if info["fs_size"] else "") + ")")
    return {"image": img.name, **info}


def act_flash(job, p):
    if p.get("confirm") != "FLASH":
        raise JobError("Confirmation text must be exactly FLASH.")
    image = p_str(p, "image", max_len=255)
    vb = p_str(p, "vbmeta", required=False, max_len=255)
    wipe = p_bool(p, "wipe", True)
    reboot = p_bool(p, "reboot", True)
    vbp = safe_file(vb) if vb else None
    img_src = safe_file(image)

    # Check the phone before spending minutes decompressing.
    s = one_fastboot_device(job)
    if s:
        unlocked = (getvar("unlocked", s) or "").lower()
        job.emit(f"Bootloader unlocked: {unlocked or 'unknown'}")
        if unlocked != "yes" and not job.dry_run:
            raise JobError("Bootloader is not unlocked. Flashing would fail; unlock it first (step 3).")
        battery_guard(job, s)

    img = prepare_image(job, img_src)
    info = image_info(img)
    kind, fs_size, size = info["kind"], info["fs_size"], img.stat().st_size
    job.emit(f"Image: {img.name}, {size // 2**20} MiB, format: {kind or 'unknown'}"
             + (f", filesystem {fs_size // 2**20} MiB" if fs_size else ""))
    if kind is None:
        raise JobError("This does not look like a system image (no sparse, ext4 or erofs signature).")
    if kind == "erofs":
        job.emit("WARNING: EROFS image. Kernels from Android 8-10 phones usually cannot mount EROFS; "
                 "the phone will likely not boot. Prefer an ext4 image.")
    if vbp and image_kind(vbp) is not None:
        raise JobError(f"{vbp.name} looks like a filesystem image, not a vbmeta image.")

    if s:
        psize = getvar("partition-size:system", s)
        if psize:
            try:
                limit = int(psize, 16)
            except ValueError:
                limit = None
            if limit:
                needed = fs_size or (size if kind != "sparse" else None)
                job.emit(f"System partition size: {limit // 2**20} MiB")
                if needed and needed > limit:
                    if (getvar("is-userspace", s) or "").lower() == "yes":
                        job.emit("Image is larger than the current system partition; fastbootd will resize it.")
                    else:
                        raise JobError(f"Image needs {needed // 2**20} MiB but the system partition is "
                                       f"{limit // 2**20} MiB. Pick a smaller (vanilla / go) build.")

    job.check_cancel()
    steps = []
    if vbp:
        steps.append((fb(s, "--disable-verity", "--disable-verification", "flash", "vbmeta", str(vbp)), False, T_SHORT))
    steps.append((fb(s, "erase", "system"), True, T_ERASE))
    steps.append((fb(s, "flash", "system", str(img)), False, T_FLASH))
    if wipe:
        steps.append((fb(s, "-w"), False, T_WIPE))
    if reboot:
        steps.append((fb(s, "reboot"), False, T_SHORT))
    if not wipe:
        job.emit("Skipping data wipe (not recommended when switching OS: the phone may bootloop).")
    for i, (cmd, allow_fail, timeout) in enumerate(steps):
        job.progress = round(i * 100 / len(steps), 1)
        run_cmd(job, cmd, destructive=True, allow_fail=allow_fail, timeout=timeout)
    job.progress = 100.0
    job.emit("First boot can take 5-10 minutes. If it bootloops, return to step 4 and try another variant.")
    return {"flashed": not job.dry_run}


def act_download(job, p):
    url = p_str(p, "url")
    expected = p_str(p, "sha256", required=False, max_len=80)
    if expected:
        expected = expected.lower().removeprefix("sha256:")
        if not re.fullmatch(r"[0-9a-f]{64}", expected):
            raise JobError("sha256 must be 64 hexadecimal characters.")
    check_public_https(url)
    name = sanitize_name(p_str(p, "name", required=False, max_len=255)
                         or Path(urllib.parse.unquote(urllib.parse.urlparse(url).path)).name)
    dest = DOWNLOADS / name
    with ACTIVE_LOCK:
        if name in ACTIVE_DOWNLOADS:
            raise JobError(f"{name} is already being downloaded.")
        ACTIVE_DOWNLOADS.add(name)
    try:
        job.emit(f"Downloading {url}")
        req = urllib.request.Request(url, headers={"User-Agent": USER_AGENT})
        try:
            r = OPENER.open(req, timeout=60)
        except urllib.error.HTTPError as e:
            raise JobError(f"Server answered HTTP {e.code} {e.reason}")
        except urllib.error.URLError as e:
            raise JobError(f"Download failed: {e.reason}")
        with r:
            total = int(r.headers.get("Content-Length") or 0) or None
            if total and total > MAX_DOWNLOAD:
                raise JobError(f"File is {total // 2**20} MiB, above the {MAX_DOWNLOAD // 2**30} GiB limit.")
            ensure_space(DOWNLOADS, total or 0, "the download")
            hasher = hashlib.sha256()
            atomic_write(job, dest, lambda f: copy_stream(job, r, f, "downloaded", total=total,
                                                          hasher=hasher, limit=MAX_DOWNLOAD))
        digest = hasher.hexdigest()
        if expected and digest != expected:
            dest.unlink(missing_ok=True)
            raise JobError(f"SHA-256 mismatch: expected {expected}, got {digest}. File deleted.")
        dest.with_name(dest.name + ".sha256").write_text(f"{digest}  {dest.name}\n", encoding="utf-8")
        job.emit(f"SHA-256: {digest}" + (" (verified against GitHub)" if expected else ""))
        job.emit(f"Saved downloads/{dest.name}")
        return {"file": dest.name, "sha256": digest, "verified": bool(expected)}
    finally:
        with ACTIVE_LOCK:
            ACTIVE_DOWNLOADS.discard(name)


ACTIONS = {
    # name: (title, function, touches phone, cancellable)
    "reboot_bootloader": ("Reboot to bootloader", act_reboot_bootloader, True, False),
    "reboot_system": ("Reboot to system", act_reboot_system, True, False),
    "unlock_ability": ("Check unlock ability", act_unlock_ability, True, False),
    "unlock": ("Unlock bootloader", act_unlock, True, False),
    "backup": ("Back up phone files", act_backup, True, False),
    "flash": ("Flash GSI", act_flash, True, False),
    "prepare": ("Prepare image", act_prepare, False, True),
    "download": ("Download image", act_download, False, True),
}


# --------------------------------------------------------------------------- catalog
def list_images():
    files = []
    for base in (DOWNLOADS, IMAGES):
        for f in sorted(base.iterdir()):
            if not f.is_file() or f.name.endswith((".part", ".sha256")) or f.name.startswith("."):
                continue
            entry = {"name": f.name, "folder": base.name, "size": f.stat().st_size, "kind": None, "fs_size": None}
            if f.suffix.lower() == ".img":
                try:
                    entry.update(image_info(f))
                except OSError:
                    pass
            side = f.with_name(f.name + ".sha256")
            if side.is_file():
                entry["sha256"] = side.read_text(encoding="utf-8").split()[0]
            files.append(entry)
    return files


def load_catalog():
    return json.loads(CATALOG.read_text(encoding="utf-8"))


def github_releases(repo):
    allowed = {e.get("github") for e in load_catalog()["sources"] if e.get("github")}
    if repo not in allowed:
        raise ApiError("Repository not in catalog.")
    cached = RELEASE_CACHE.get(repo)
    if cached and time.time() - cached[0] < 600:
        return cached[1]
    headers = {"User-Agent": USER_AGENT, "Accept": "application/vnd.github+json"}
    if os.environ.get("GITHUB_TOKEN"):
        headers["Authorization"] = f"Bearer {os.environ['GITHUB_TOKEN']}"
    req = urllib.request.Request(f"https://api.github.com/repos/{repo}/releases?per_page=40", headers=headers)
    try:
        with urllib.request.urlopen(req, timeout=20) as r:
            data = json.load(r)
    except urllib.error.HTTPError as e:
        if e.code in (403, 429) and e.headers.get("X-RateLimit-Remaining") == "0":
            raise ApiError("GitHub rate limit reached (60 requests/hour without a token). Wait, or start the "
                           "server with a GITHUB_TOKEN environment variable.", 429)
        raise ApiError(f"GitHub answered HTTP {e.code}", 502)
    except Exception as e:  # noqa: BLE001
        raise ApiError(f"Could not reach GitHub: {e}", 502)
    releases = [{
        "tag": rel.get("tag_name"), "name": rel.get("name"), "date": rel.get("published_at"),
        "url": rel.get("html_url"),
        "assets": [{"name": a["name"], "size": a["size"], "url": a["browser_download_url"],
                    "sha256": (a.get("digest") or "").removeprefix("sha256:") or None}
                   for a in rel.get("assets", [])
                   if re.search(r"\.img(\.xz|\.gz)?$|\.img\.zip$", a["name"], re.I)],
    } for rel in data]
    releases = [r for r in releases if r["assets"]]
    RELEASE_CACHE[repo] = (time.time(), releases)
    return releases


# --------------------------------------------------------------------------- http
CSP = ("default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self' data:; connect-src 'self'; "
       "frame-ancestors 'none'; base-uri 'none'; form-action 'none'")


class Handler(BaseHTTPRequestHandler):
    server_version = f"AX5Flasher/{VERSION}"
    sys_version = ""

    def log_message(self, fmt, *args):
        pass

    def _allowed_hosts(self):
        return {f"127.0.0.1:{PORT}", f"localhost:{PORT}"}

    def _host_ok(self):
        # Blocks DNS-rebinding: a hostile page resolving its own name to 127.0.0.1 sends its own Host.
        return self.headers.get("Host", "") in self._allowed_hosts()

    def _origin_ok(self):
        origin = self.headers.get("Origin")
        return origin is None or origin in {f"http://{h}" for h in self._allowed_hosts()}

    def _send(self, code, body, ctype="application/json; charset=utf-8"):
        data = body if isinstance(body, bytes) else json.dumps(body).encode()
        self.send_response(code)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(data)))
        self.send_header("Cache-Control", "no-store")
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("X-Frame-Options", "DENY")
        self.send_header("Referrer-Policy", "no-referrer")
        self.send_header("Cross-Origin-Opener-Policy", "same-origin")
        self.send_header("Cross-Origin-Resource-Policy", "same-origin")
        self.send_header("Content-Security-Policy", CSP)
        self.end_headers()
        if self.command != "HEAD":
            self.wfile.write(data)

    def _route(self, fn):
        try:
            self._send(200, fn())
        except ApiError as e:
            self._send(e.code, {"error": str(e)})
        except JobError as e:
            self._send(400, {"error": str(e)})
        except Exception as e:  # noqa: BLE001
            self._send(500, {"error": repr(e)})

    def do_OPTIONS(self):  # never grant CORS preflights
        self._send(405, {"error": "Method not allowed"})

    def do_GET(self):
        if not self._host_ok():
            return self._send(403, {"error": "Forbidden host"})
        u = urllib.parse.urlparse(self.path)
        q = urllib.parse.parse_qs(u.query)
        path = u.path
        if path == "/api/health":
            return self._route(lambda: {"ok": True, "version": VERSION})
        if path == "/api/status":
            return self._route(lambda: {
                "version": VERSION, "adb": ADB, "fastboot": FASTBOOT, "dry_run": STATE["dry_run"],
                "adb_devices": adb_devices(), "fastboot_devices": fastboot_devices(),
                "busy": PHONE_LOCK.locked()})
        if path == "/api/inspect/adb":
            return self._route(inspect_adb)
        if path == "/api/inspect/fastboot":
            return self._route(inspect_fastboot)
        if path == "/api/catalog":
            return self._route(load_catalog)
        if path == "/api/releases":
            return self._route(lambda: github_releases(q.get("repo", [""])[0]))
        if path == "/api/images":
            return self._route(list_images)
        if path == "/api/jobs":
            def jobs():
                with JOBS_LOCK:
                    items = sorted(JOBS.values(), key=lambda j: j.started, reverse=True)[:20]
                return [j.summary() for j in items]
            return self._route(jobs)
        m = re.fullmatch(r"/api/job/([0-9a-f]{10})", path)
        if m:
            def get_job():
                job = JOBS.get(m.group(1))
                if not job:
                    raise ApiError("Unknown job", 404)
                try:
                    since = int(q.get("since", ["0"])[0])
                except ValueError:
                    since = 0
                return job.to_json(since)
            return self._route(get_job)
        if path.startswith("/api/"):
            return self._send(404, {"error": "Not found"})
        return self._static(path)

    do_HEAD = do_GET

    def do_POST(self):
        if not self._host_ok() or not self._origin_ok():
            return self._send(403, {"error": "Forbidden origin"})
        if self.headers.get("X-Requested-With") != "ax5-flasher":
            return self._send(403, {"error": "Missing request header"})
        if not (self.headers.get("Content-Type") or "").startswith("application/json"):
            return self._send(415, {"error": "Content-Type must be application/json"})
        try:
            length = int(self.headers.get("Content-Length") or 0)
        except ValueError:
            return self._send(400, {"error": "Bad Content-Length"})
        if length > MAX_BODY:
            return self._send(413, {"error": "Request body too large"})
        try:
            body = json.loads(self.rfile.read(length)) if length else {}
        except ValueError:
            return self._send(400, {"error": "Invalid JSON"})
        if not isinstance(body, dict):
            return self._send(400, {"error": "Body must be a JSON object"})

        path = urllib.parse.urlparse(self.path).path
        if path == "/api/settings":
            def settings():
                if "dry_run" in body:
                    if not isinstance(body["dry_run"], bool):
                        raise ApiError("dry_run must be true or false")
                    STATE["dry_run"] = body["dry_run"]
                return {"dry_run": STATE["dry_run"]}
            return self._route(settings)
        if path == "/api/action":
            def action():
                name = body.get("action")
                if name not in ACTIONS:
                    raise ApiError(f"Unknown action: {name}")
                title, fn, phone, cancellable = ACTIONS[name]
                if phone and not (ADB and FASTBOOT):
                    raise ApiError("adb/fastboot not found.")
                params = body.get("params") or {}
                if not isinstance(params, dict):
                    raise ApiError("params must be a JSON object")
                job = start_job(name, title, lambda j: fn(j, params), phone=phone, cancellable=cancellable)
                return {"job": job.id}
            return self._route(action)
        m = re.fullmatch(r"/api/job/([0-9a-f]{10})/cancel", path)
        if m:
            def cancel():
                job = JOBS.get(m.group(1))
                if not job:
                    raise ApiError("Unknown job", 404)
                if not job.cancellable:
                    raise ApiError("This operation cannot be cancelled safely (it talks to the phone).", 409)
                if job.status == "running":
                    job.cancel_event.set()
                    job.emit("Cancel requested...")
                return job.summary()
            return self._route(cancel)
        self._send(404, {"error": "Not found"})

    def _static(self, path):
        rel = "index.html" if path in ("", "/") else urllib.parse.unquote(path).lstrip("/")
        f = (STATIC / rel).resolve()
        if STATIC.resolve() not in f.parents or not f.is_file():
            return self._send(404, b"Not found", "text/plain; charset=utf-8")
        ctype = {".html": "text/html; charset=utf-8", ".js": "text/javascript; charset=utf-8",
                 ".css": "text/css; charset=utf-8", ".svg": "image/svg+xml"}.get(f.suffix, "application/octet-stream")
        self._send(200, f.read_bytes(), ctype)


class Server(ThreadingHTTPServer):
    daemon_threads = True
    # On Windows, SO_REUSEADDR lets a second instance bind the same port silently; refuse instead.
    allow_reuse_address = os.name != "nt"


def make_server(port):
    global PORT
    PORT = port
    return Server((HOST, port), Handler)


def main():
    ap = argparse.ArgumentParser(description="AX5 Flasher local web app")
    ap.add_argument("--port", type=int, default=PORT, help="port on 127.0.0.1 (default %(default)s)")
    args = ap.parse_args()
    print(f"AX5 Flasher {VERSION}")
    print(f"adb:      {ADB or 'NOT FOUND'}")
    print(f"fastboot: {FASTBOOT or 'NOT FOUND'}")
    try:
        httpd = make_server(args.port)
    except OSError as e:
        raise SystemExit(f"Cannot listen on {HOST}:{args.port} ({e}). Is AX5 Flasher already running?")
    print(f"Running at http://{HOST}:{args.port}  (Ctrl+C to stop)", flush=True)
    try:
        httpd.serve_forever()
    except KeyboardInterrupt:
        print("\nStopping.")
    finally:
        httpd.server_close()


if __name__ == "__main__":
    main()
