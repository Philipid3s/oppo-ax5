#!/usr/bin/env python3
"""
AX5 Flasher - local web wizard to inspect an Android phone over USB, unlock its
bootloader and flash a Generic System Image (GSI).

Runs only on 127.0.0.1. No third-party dependencies (Python 3.9+ stdlib).
Start:  python server.py      then open http://127.0.0.1:8765
"""
import gzip
import json
import lzma
import os
import re
import shlex
import shutil
import subprocess
import threading
import time
import urllib.parse
import urllib.request
import uuid
import zipfile
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

ROOT = Path(__file__).resolve().parent
STATIC = ROOT / "static"
IMAGES = ROOT / "images"
DOWNLOADS = ROOT / "downloads"
BACKUPS = ROOT / "backups"
CATALOG = ROOT / "catalog.json"
HOST = "127.0.0.1"
PORT = int(os.environ.get("PORT", "8765"))

for d in (IMAGES, DOWNLOADS, BACKUPS):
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
PHONE_LOCK = threading.Lock()  # only one phone-touching job at a time
RELEASE_CACHE = {}


class ApiError(Exception):
    def __init__(self, message, code=400):
        super().__init__(message)
        self.code = code


class JobError(Exception):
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
def analyse(props, kernel_arch):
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
    sdk = int(g("ro.build.version.sdk", "0") or 0)
    partition = "ab" if (ab or sar or sdk >= 29) else "aonly"

    letter = "b" if partition == "ab" else "a"
    variant = f"{arch}_{letter}vN"

    warnings, notes = [], []
    if not treble:
        warnings.append("ro.treble.enabled is not 'true': this phone does not advertise Project Treble, "
                        "so a GSI is unlikely to boot.")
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
                     "vendor: start with Android 10-11 era builds (e.g. phh v2xx-v3xx), vanilla, then go newer.")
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
        "recommended": {"arch": arch, "partition": partition, "variant": variant, "vndk_lite": vndk_lite},
        "warnings": warnings,
        "notes": notes,
    }


def inspect_adb():
    if not ADB:
        raise ApiError("adb not found. Install Android SDK platform-tools.")
    devs = adb_devices()
    ready = [d for d in devs if d["state"] == "device"]
    if not ready:
        if any(d["state"] == "unauthorized" for d in devs):
            raise ApiError("Phone is connected but unauthorized: accept the 'Allow USB debugging?' prompt on the phone.")
        raise ApiError("No phone in adb mode. Connect it with USB debugging on.")
    if len(ready) > 1:
        raise ApiError("More than one adb device connected; keep only the phone plugged in.")
    serial = ready[0]["serial"]
    _, out = run_quick([ADB, "-s", serial, "shell", "getprop"], timeout=30)
    props = dict(re.findall(r"^\[([^\]]+)\]: \[(.*)\]\s*$", out, re.M))
    if not props:
        raise ApiError("Could not read device properties: " + out[:300])
    _, um = run_quick([ADB, "-s", serial, "shell", "uname", "-m"])
    result = analyse(props, um.strip())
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
             "version-bootloader", "partition-type:system", "partition-size:system", "has-slot:system"]
    return {"serial": s, "mode": devs[0]["state"], "vars": {n: getvar(n, s) for n in names}}


# --------------------------------------------------------------------------- jobs
class Job:
    def __init__(self, title, dry_run):
        self.id = uuid.uuid4().hex[:10]
        self.title = title
        self.dry_run = dry_run
        self.log = []
        self.status = "running"
        self.result = None
        self.started = time.time()

    def emit(self, line):
        self.log.append(f"[{time.strftime('%H:%M:%S')}] {line}")

    def to_json(self, since=0):
        return {"id": self.id, "title": self.title, "status": self.status, "dry_run": self.dry_run,
                "result": self.result, "log": self.log[since:], "next": len(self.log)}


def run_cmd(job, args, destructive=False, allow_fail=False, timeout=None):
    """Run a command, streaming its output into the job log."""
    shown = short(args)
    if destructive and job.dry_run:
        job.emit(f"[dry-run] would run: {shown}")
        return 0, ""
    job.emit(f"$ {shown}")
    p = subprocess.Popen(args, stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                         text=True, errors="replace", bufsize=1)
    timer = None
    if timeout:
        timer = threading.Timer(timeout, p.kill)
        timer.start()
    captured = []
    for line in p.stdout:
        line = line.rstrip()
        if line:
            captured.append(line)
            job.emit("    " + line)
    rc = p.wait()
    if timer:
        timer.cancel()
    if rc != 0 and not allow_fail:
        raise JobError(f"Command failed (exit {rc}): {shown}")
    return rc, "\n".join(captured)


def start_job(title, fn, phone=True):
    if phone and not PHONE_LOCK.acquire(blocking=False):
        raise ApiError("Another phone operation is running. Wait for it to finish.", 409)
    job = Job(title, STATE["dry_run"])
    JOBS[job.id] = job

    def runner():
        try:
            job.emit(f"=== {title}{'  (DRY RUN - nothing will be changed on the phone)' if job.dry_run else ''} ===")
            job.result = fn(job)
            job.status = "done"
            job.emit("=== finished ===")
        except JobError as e:
            job.status = "failed"
            job.emit(f"!!! {e}")
        except Exception as e:  # noqa: BLE001
            job.status = "failed"
            job.emit(f"!!! Unexpected error: {e!r}")
        finally:
            if phone:
                PHONE_LOCK.release()

    threading.Thread(target=runner, daemon=True).start()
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


# --------------------------------------------------------------------------- actions
def act_reboot_bootloader(job, _p):
    devs = [d for d in adb_devices() if d["state"] == "device"]
    if len(devs) != 1:
        raise JobError("Need exactly one phone in adb mode.")
    run_cmd(job, [ADB, "-s", devs[0]["serial"], "reboot", "bootloader"], timeout=30)
    job.emit("The phone should show the fastboot screen in a few seconds.")


def act_reboot_system(job, _p):
    s = one_fastboot_device(job)
    run_cmd(job, fb(s, "reboot"), timeout=30)


def act_unlock_ability(job, _p):
    s = one_fastboot_device(job)
    if not s:
        return None
    for var in ("unlocked", "secure"):
        job.emit(f"{var}: {getvar(var, s)}")
    rc, out = run_cmd(job, fb(s, "flashing", "get_unlock_ability"), allow_fail=True, timeout=20)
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
    job.emit("Watch the phone: it may ask you to confirm with the volume keys and the power button.")
    job.emit("Unlocking ERASES ALL DATA on the phone.")
    rc, out = run_cmd(job, fb(s, "flashing", "unlock"), destructive=True, allow_fail=True, timeout=120)
    if job.dry_run:
        run_cmd(job, fb(s, "oem", "unlock"), destructive=True)
        return {"unlocked": None}
    if rc != 0 or re.search(r"FAILED|unknown command|not allowed", out, re.I):
        job.emit("'flashing unlock' was refused, trying the older 'oem unlock'...")
        rc, out = run_cmd(job, fb(s, "oem", "unlock"), destructive=True, allow_fail=True, timeout=120)
    time.sleep(2)
    state = (getvar("unlocked", s) or "").lower() if fastboot_devices() else "unknown (device rebooted)"
    job.emit(f"unlocked: {state}")
    if state == "yes":
        return {"unlocked": True}
    job.emit("The bootloader is still locked. Oppo does not offer an official unlock for most models; "
             "see the notes in step 3 for model-specific community methods.")
    return {"unlocked": False}


def act_backup(job, _p):
    devs = [d for d in adb_devices() if d["state"] == "device"]
    if len(devs) != 1:
        raise JobError("Need exactly one phone in adb mode.")
    s = devs[0]["serial"]
    dest = BACKUPS / time.strftime("%Y%m%d-%H%M%S")
    dest.mkdir(parents=True)
    _, props = run_quick([ADB, "-s", s, "shell", "getprop"], timeout=30)
    (dest / "getprop.txt").write_text(props, encoding="utf-8")
    job.emit(f"Saved device properties to {dest / 'getprop.txt'}")
    for folder in ("DCIM", "Pictures", "Download", "Documents", "Movies", "Music", "Recordings"):
        rc, _ = run_quick([ADB, "-s", s, "shell", "ls", f"/sdcard/{folder}"], timeout=15)
        if rc != 0:
            job.emit(f"skip /sdcard/{folder} (not present)")
            continue
        run_cmd(job, [ADB, "-s", s, "pull", "-a", f"/sdcard/{folder}", str(dest)], allow_fail=True)
    job.emit(f"Backup folder: {dest}")
    job.emit("Note: apps, app data, SMS and contacts are NOT included. Export contacts from the phone separately.")
    return {"path": str(dest)}


def safe_file(name):
    """Resolve a file name inside images/ or downloads/ only."""
    for base in (IMAGES, DOWNLOADS):
        p = (base / name).resolve()
        if p.parent == base.resolve() and p.is_file():
            return p
    raise JobError(f"File not found in images/ or downloads/: {name}")


def image_kind(path):
    with open(path, "rb") as f:
        head = f.read(4)
        f.seek(0x400)
        erofs = f.read(4)
        f.seek(0x438)
        ext = f.read(2)
    if head == b"\x3a\xff\x26\xed":
        return "sparse"
    if ext == b"\x53\xef":
        return "ext4"
    if erofs == b"\xe2\xe1\xf5\xe0":
        return "erofs"
    return None


def copy_stream(job, src, dst, label):
    done, step, mark = 0, 256 * 1024 * 1024, 256 * 1024 * 1024
    while True:
        chunk = src.read(4 * 1024 * 1024)
        if not chunk:
            break
        dst.write(chunk)
        done += len(chunk)
        if done >= mark:
            job.emit(f"{label}: {done // (1024 * 1024)} MiB")
            mark += step


def prepare_image(job, path):
    """Decompress .xz/.gz/.zip into images/ and return the raw .img path."""
    suffix = path.suffix.lower()
    if suffix == ".img":
        return path
    if suffix in (".xz", ".gz"):
        out = IMAGES / path.with_suffix("").name
        if not out.name.lower().endswith(".img"):
            out = out.with_name(out.name + ".img")
        if out.exists() and out.stat().st_mtime >= path.stat().st_mtime:
            job.emit(f"Using already-decompressed {out.name}")
            return out
        job.emit(f"Decompressing {path.name} -> images/{out.name} (this takes a few minutes)...")
        opener = lzma.open if suffix == ".xz" else gzip.open
        with opener(path, "rb") as src, open(out, "wb") as dst:
            copy_stream(job, src, dst, "decompressed")
        return out
    if suffix == ".zip":
        with zipfile.ZipFile(path) as z:
            imgs = [i for i in z.infolist() if i.filename.lower().endswith(".img")]
            if not imgs:
                raise JobError("No .img file inside the zip.")
            member = max(imgs, key=lambda i: i.file_size)
            out = IMAGES / Path(member.filename).name
            job.emit(f"Extracting {member.filename} -> images/{out.name}...")
            with z.open(member) as src, open(out, "wb") as dst:
                copy_stream(job, src, dst, "extracted")
            return out
    raise JobError(f"Unsupported file type: {path.name} (use .img, .img.xz, .img.gz or .zip)")


def act_prepare(job, p):
    img = prepare_image(job, safe_file(p.get("image", "")))
    kind = image_kind(img)
    job.emit(f"Ready: images/{img.name} ({img.stat().st_size // (1024 * 1024)} MiB, format: {kind or 'unknown'})")
    return {"image": img.name, "kind": kind}


def act_flash(job, p):
    if p.get("confirm") != "FLASH":
        raise JobError("Confirmation text must be exactly FLASH.")
    img = prepare_image(job, safe_file(p.get("image", "")))
    kind = image_kind(img)
    size = img.stat().st_size
    job.emit(f"Image: {img.name}, {size // (1024 * 1024)} MiB, format: {kind or 'unknown'}")
    if kind is None:
        raise JobError("This does not look like a system image (no sparse, ext4 or erofs signature).")
    if kind == "erofs":
        job.emit("WARNING: EROFS image. Kernels from Android 8-10 phones usually cannot mount EROFS; "
                 "the phone will likely not boot. Prefer an ext4 image.")

    s = one_fastboot_device(job)
    if s:
        unlocked = (getvar("unlocked", s) or "").lower()
        job.emit(f"Bootloader unlocked: {unlocked or 'unknown'}")
        if unlocked != "yes" and not job.dry_run:
            raise JobError("Bootloader is not unlocked. Flashing would fail; unlock it first (step 3).")
        psize = getvar("partition-size:system", s)
        if psize:
            try:
                limit = int(psize, 16)
                job.emit(f"System partition size: {limit // (1024 * 1024)} MiB")
                if kind != "sparse" and size > limit:
                    raise JobError("Image is larger than the system partition. Pick a smaller (vanilla/go) build.")
            except ValueError:
                pass
        if (getvar("is-userspace", s) or "").lower() == "yes":
            job.emit("Device is in fastbootd (userspace fastboot): dynamic partitions will be resized automatically.")

    vb = p.get("vbmeta")
    if vb:
        vbp = safe_file(vb)
        run_cmd(job, fb(s, "--disable-verity", "--disable-verification", "flash", "vbmeta", str(vbp)),
                destructive=True, timeout=120)
    run_cmd(job, fb(s, "erase", "system"), destructive=True, allow_fail=True, timeout=300)
    run_cmd(job, fb(s, "flash", "system", str(img)), destructive=True)
    if p.get("wipe", True):
        run_cmd(job, fb(s, "-w"), destructive=True, timeout=600)
    else:
        job.emit("Skipping data wipe (not recommended when switching OS: the phone may bootloop).")
    if p.get("reboot", True):
        run_cmd(job, fb(s, "reboot"), destructive=True, timeout=60)
    job.emit("First boot can take 5-10 minutes. If it bootloops, return to step 4 and try another variant.")
    return {"flashed": not job.dry_run}


def act_download(job, p):
    url = p.get("url", "")
    u = urllib.parse.urlparse(url)
    if u.scheme != "https":
        raise JobError("Only https:// URLs are allowed.")
    name = p.get("name") or Path(urllib.parse.unquote(u.path)).name or "download.bin"
    name = re.sub(r"[^A-Za-z0-9._+-]", "_", name)
    dest = DOWNLOADS / name
    part = dest.with_name(dest.name + ".part")
    job.emit(f"Downloading {url}")
    req = urllib.request.Request(url, headers={"User-Agent": "ax5-flasher/1.0"})
    with urllib.request.urlopen(req, timeout=60) as r, open(part, "wb") as f:
        total = int(r.headers.get("Content-Length") or 0)
        done, next_pct = 0, 5
        while True:
            chunk = r.read(1024 * 1024)
            if not chunk:
                break
            f.write(chunk)
            done += len(chunk)
            if total and done * 100 // total >= next_pct:
                job.emit(f"{done * 100 // total}%  ({done // (1024 * 1024)} / {total // (1024 * 1024)} MiB)")
                next_pct += 5
    part.replace(dest)
    job.emit(f"Saved downloads/{dest.name}")
    return {"file": dest.name}


ACTIONS = {
    # name: (title, function, touches phone)
    "reboot_bootloader": ("Reboot to bootloader", act_reboot_bootloader, True),
    "reboot_system": ("Reboot to system", act_reboot_system, True),
    "unlock_ability": ("Check unlock ability", act_unlock_ability, True),
    "unlock": ("Unlock bootloader", act_unlock, True),
    "backup": ("Back up phone files", act_backup, True),
    "flash": ("Flash GSI", act_flash, True),
    "prepare": ("Prepare image", act_prepare, False),
    "download": ("Download image", act_download, False),
}


# --------------------------------------------------------------------------- catalog
def list_images():
    files = []
    for base in (DOWNLOADS, IMAGES):
        for f in sorted(base.iterdir()):
            if f.is_file() and not f.name.endswith(".part") and f.name != ".gitkeep":
                files.append({"name": f.name, "folder": base.name, "size": f.stat().st_size,
                              "kind": image_kind(f) if f.suffix.lower() == ".img" else None})
    return files


def github_releases(repo):
    catalog = json.loads(CATALOG.read_text(encoding="utf-8"))
    allowed = {e.get("github") for e in catalog["sources"] if e.get("github")}
    if repo not in allowed:
        raise ApiError("Repository not in catalog.")
    cached = RELEASE_CACHE.get(repo)
    if cached and time.time() - cached[0] < 600:
        return cached[1]
    url = f"https://api.github.com/repos/{repo}/releases?per_page=40"
    req = urllib.request.Request(url, headers={"User-Agent": "ax5-flasher/1.0",
                                               "Accept": "application/vnd.github+json"})
    try:
        with urllib.request.urlopen(req, timeout=20) as r:
            data = json.load(r)
    except Exception as e:  # noqa: BLE001
        raise ApiError(f"Could not reach GitHub: {e}", 502)
    releases = [{
        "tag": rel.get("tag_name"), "name": rel.get("name"), "date": rel.get("published_at"),
        "url": rel.get("html_url"),
        "assets": [{"name": a["name"], "size": a["size"], "url": a["browser_download_url"]}
                   for a in rel.get("assets", [])
                   if re.search(r"\.img(\.xz|\.gz)?$|\.img\.zip$", a["name"], re.I)],
    } for rel in data]
    releases = [r for r in releases if r["assets"]]
    RELEASE_CACHE[repo] = (time.time(), releases)
    return releases


# --------------------------------------------------------------------------- http
class Handler(BaseHTTPRequestHandler):
    server_version = "AX5Flasher/1.0"

    def log_message(self, fmt, *args):
        pass

    def _host_ok(self):
        return self.headers.get("Host", "") in (f"127.0.0.1:{PORT}", f"localhost:{PORT}")

    def _send(self, code, body, ctype="application/json; charset=utf-8"):
        data = body if isinstance(body, bytes) else json.dumps(body).encode()
        self.send_response(code)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(data)))
        self.send_header("Cache-Control", "no-store")
        self.send_header("X-Content-Type-Options", "nosniff")
        self.end_headers()
        self.wfile.write(data)

    def _route(self, fn):
        if not self._host_ok():
            return self._send(403, {"error": "Forbidden host"})
        try:
            self._send(200, fn())
        except ApiError as e:
            self._send(e.code, {"error": str(e)})
        except JobError as e:
            self._send(400, {"error": str(e)})
        except Exception as e:  # noqa: BLE001
            self._send(500, {"error": repr(e)})

    def do_GET(self):
        u = urllib.parse.urlparse(self.path)
        q = urllib.parse.parse_qs(u.query)
        path = u.path
        if path == "/api/status":
            return self._route(lambda: {
                "adb": ADB, "fastboot": FASTBOOT, "dry_run": STATE["dry_run"],
                "adb_devices": adb_devices(), "fastboot_devices": fastboot_devices(),
                "busy": PHONE_LOCK.locked()})
        if path == "/api/inspect/adb":
            return self._route(inspect_adb)
        if path == "/api/inspect/fastboot":
            return self._route(inspect_fastboot)
        if path == "/api/catalog":
            return self._route(lambda: json.loads(CATALOG.read_text(encoding="utf-8")))
        if path == "/api/releases":
            return self._route(lambda: github_releases(q.get("repo", [""])[0]))
        if path == "/api/images":
            return self._route(list_images)
        if path.startswith("/api/job/"):
            jid = path.rsplit("/", 1)[-1]

            def get_job():
                job = JOBS.get(jid)
                if not job:
                    raise ApiError("Unknown job", 404)
                return job.to_json(int(q.get("since", ["0"])[0]))
            return self._route(get_job)
        return self._static(path)

    def do_POST(self):
        if self.headers.get("X-Requested-With") != "ax5-flasher":
            return self._send(403, {"error": "Missing request header"})
        try:
            length = int(self.headers.get("Content-Length") or 0)
            body = json.loads(self.rfile.read(length) or b"{}") if length else {}
        except ValueError:
            return self._send(400, {"error": "Invalid JSON"})
        path = urllib.parse.urlparse(self.path).path
        if path == "/api/settings":
            def settings():
                if "dry_run" in body:
                    STATE["dry_run"] = bool(body["dry_run"])
                return {"dry_run": STATE["dry_run"]}
            return self._route(settings)
        if path == "/api/action":
            def action():
                name = body.get("action")
                if name not in ACTIONS:
                    raise ApiError(f"Unknown action: {name}")
                title, fn, phone = ACTIONS[name]
                if phone and not (ADB and FASTBOOT):
                    raise ApiError("adb/fastboot not found.")
                params = body.get("params") or {}
                job = start_job(title, lambda j: fn(j, params), phone=phone)
                return {"job": job.id}
            return self._route(action)
        self._send(404, {"error": "Not found"})

    def _static(self, path):
        if not self._host_ok():
            return self._send(403, b"Forbidden", "text/plain")
        rel = "index.html" if path in ("", "/") else path.lstrip("/")
        f = (STATIC / rel).resolve()
        if STATIC.resolve() not in f.parents or not f.is_file():
            return self._send(404, b"Not found", "text/plain")
        ctype = {".html": "text/html; charset=utf-8", ".js": "text/javascript; charset=utf-8",
                 ".css": "text/css; charset=utf-8", ".svg": "image/svg+xml"}.get(f.suffix, "application/octet-stream")
        self._send(200, f.read_bytes(), ctype)


def main():
    print(f"adb:      {ADB or 'NOT FOUND'}")
    print(f"fastboot: {FASTBOOT or 'NOT FOUND'}")
    # On Windows, SO_REUSEADDR lets a second instance bind the same port silently; refuse instead.
    ThreadingHTTPServer.allow_reuse_address = os.name != "nt"
    try:
        httpd = ThreadingHTTPServer((HOST, PORT), Handler)
    except OSError as e:
        raise SystemExit(f"Cannot listen on {HOST}:{PORT} ({e}). Is AX5 Flasher already running?")
    print(f"AX5 Flasher running at http://{HOST}:{PORT}  (Ctrl+C to stop)", flush=True)
    httpd.serve_forever()


if __name__ == "__main__":
    main()
