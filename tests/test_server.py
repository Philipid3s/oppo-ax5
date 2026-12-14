"""Tests for server.py. Run:  python -m unittest discover -s tests -v

No phone needed: phone actions run in dry-run mode, and adb/fastboot device lists come back empty.
"""
import gzip
import http.client
import json
import lzma
import shutil
import struct
import sys
import tempfile
import threading
import time
import unittest
import zipfile
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import server  # noqa: E402


def ext4_image(blocks=1000, log_bs=2):
    b = bytearray(8192)
    sb = 1024
    struct.pack_into("<I", b, sb + 4, blocks)
    struct.pack_into("<I", b, sb + 24, log_bs)
    b[sb + 0x38:sb + 0x3a] = b"\x53\xef"
    return bytes(b)


def sparse_image(blk_sz=4096, total=2500):
    return struct.pack("<IHHHHIIII", 0xED26FF3A, 1, 0, 28, 12, blk_sz, total, 1, 0) + bytes(100)


def erofs_image(blocks=300, bits=12):
    b = bytearray(4096)
    b[1024:1028] = b"\xe2\xe1\xf5\xe0"
    b[1024 + 12] = bits
    struct.pack_into("<I", b, 1024 + 0x24, blocks)
    return bytes(b)


class TempDirs(unittest.TestCase):
    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp())
        self._saved = {k: getattr(server, k) for k in ("IMAGES", "DOWNLOADS", "BACKUPS", "LOGS")}
        for k in self._saved:
            d = self.tmp / k.lower()
            d.mkdir()
            setattr(server, k, d)
        server.STATE["dry_run"] = True

    def tearDown(self):
        for k, v in self._saved.items():
            setattr(server, k, v)
        shutil.rmtree(self.tmp, ignore_errors=True)

    def job(self, action="test", cancellable=True):
        j = server.Job(action, "test", True, cancellable)
        self.addCleanup(j.close)
        return j


class AnalyseTests(unittest.TestCase):
    def test_oppo_like_32bit_aonly(self):
        p = {"ro.product.cpu.abi": "armeabi-v7a", "ro.treble.enabled": "true",
             "ro.build.version.sdk": "27", "ro.vndk.lite": "true"}
        r = server.analyse(p, "aarch64", {"level": 30, "powered": False})
        self.assertEqual(r["recommended"]["variant"], "a64_avN")
        self.assertTrue(r["recommended"]["vndk_lite"])
        self.assertTrue(any("Battery is at 30%" in w for w in r["warnings"]))

    def test_arm64_ab(self):
        p = {"ro.product.cpu.abi": "arm64-v8a", "ro.product.cpu.abilist64": "arm64-v8a",
             "ro.treble.enabled": "true", "ro.build.ab_update": "true", "ro.build.version.sdk": "30"}
        self.assertEqual(server.analyse(p, "aarch64")["recommended"]["variant"], "arm64_bvN")

    def test_no_treble_warns(self):
        r = server.analyse({"ro.build.version.sdk": "25"}, "armv7l")
        self.assertEqual(r["recommended"]["arch"], "arm")
        self.assertTrue(any("Treble" in w for w in r["warnings"]))

    def test_bad_sdk_does_not_crash(self):
        self.assertEqual(server.analyse({"ro.build.version.sdk": "x"}, "")["sdk"], 0)

    def test_parse_battery(self):
        out = "Current Battery Service state:\n  AC powered: false\n  USB powered: true\n  level: 87\n"
        self.assertEqual(server.parse_battery(out), {"level": 87, "powered": True})


class ImageTests(TempDirs):
    def test_image_info(self):
        f = self.tmp / "x.img"
        f.write_bytes(ext4_image(1000, 2))
        self.assertEqual(server.image_info(f), {"kind": "ext4", "fs_size": 1000 * 4096})
        f.write_bytes(sparse_image(4096, 2500))
        self.assertEqual(server.image_info(f), {"kind": "sparse", "fs_size": 4096 * 2500})
        f.write_bytes(erofs_image(300, 12))
        self.assertEqual(server.image_info(f), {"kind": "erofs", "fs_size": 300 * 4096})
        f.write_bytes(b"\0" * 4096)
        self.assertIsNone(server.image_info(f)["kind"])
        f.write_bytes(b"tiny")
        self.assertIsNone(server.image_info(f)["kind"])

    def test_safe_file_rejects_traversal(self):
        (server.IMAGES / "ok.img").write_bytes(b"x")
        self.assertEqual(server.safe_file("ok.img").name, "ok.img")
        for bad in ("../server.py", "..\\server.py", "/etc/passwd", "", ".hidden", "sub/ok.img"):
            with self.assertRaises(server.JobError, msg=bad):
                server.safe_file(bad)

    def test_prepare_xz_gz_zip(self):
        data = ext4_image()
        (server.DOWNLOADS / "a.img.xz").write_bytes(lzma.compress(data))
        (server.DOWNLOADS / "b.img.gz").write_bytes(gzip.compress(data))
        with zipfile.ZipFile(server.DOWNLOADS / "c.zip", "w") as z:
            z.writestr("../../evil/system.img", data)
            z.writestr("readme.txt", "hi")
        for name, expected in (("a.img.xz", "a.img"), ("b.img.gz", "b.img"), ("c.zip", "system.img")):
            out = server.prepare_image(self.job(), server.DOWNLOADS / name)
            self.assertEqual(out, server.IMAGES / expected)
            self.assertEqual(out.read_bytes(), data)
        self.assertFalse(list(server.IMAGES.glob("*.part")))
        self.assertFalse((self.tmp / "evil").exists())

    def test_prepare_corrupt_leaves_no_file(self):
        (server.DOWNLOADS / "bad.img.xz").write_bytes(lzma.compress(ext4_image())[:-40])
        with self.assertRaises((lzma.LZMAError, EOFError)):
            server.prepare_image(self.job(), server.DOWNLOADS / "bad.img.xz")
        self.assertEqual(list(server.IMAGES.iterdir()), [])

    def test_prepare_cancel(self):
        (server.DOWNLOADS / "a.img.xz").write_bytes(lzma.compress(ext4_image()))
        j = self.job()
        j.cancel_event.set()
        with self.assertRaises(server.Cancelled):
            server.prepare_image(j, server.DOWNLOADS / "a.img.xz")
        self.assertEqual(list(server.IMAGES.iterdir()), [])

    def test_list_images_skips_partials(self):
        (server.IMAGES / "s.img").write_bytes(ext4_image())
        (server.DOWNLOADS / "d.img.xz").write_bytes(b"x")
        (server.DOWNLOADS / "d.img.xz.sha256").write_text("ab" * 32 + "  d.img.xz\n")
        (server.DOWNLOADS / "e.img.xz.part").write_bytes(b"x")
        names = {f["name"]: f for f in server.list_images()}
        self.assertEqual(set(names), {"s.img", "d.img.xz"})
        self.assertEqual(names["d.img.xz"]["sha256"], "ab" * 32)
        self.assertEqual(names["s.img"]["kind"], "ext4")


class DownloadTests(unittest.TestCase):
    def test_url_checks(self):
        for bad in ("http://example.com/x.img", "ftp://example.com/x", "https://127.0.0.1/x",
                    "https://localhost/x", "https://10.0.0.1/x", "https://[::1]/x", "https:///x"):
            with self.assertRaises(server.JobError, msg=bad):
                server.check_public_https(bad)

    def test_sanitize_name(self):
        self.assertEqual(server.sanitize_name("../../a b.img"), "_.._a_b.img")
        self.assertEqual(server.sanitize_name("..."), "download.bin")


class ParamTests(unittest.TestCase):
    def test_bool_and_str(self):
        self.assertTrue(server.p_bool({}, "wipe", True))
        with self.assertRaises(server.JobError):
            server.p_bool({"wipe": "false"}, "wipe", True)
        with self.assertRaises(server.JobError):
            server.p_str({"image": 5}, "image")
        self.assertIsNone(server.p_str({}, "vbmeta", required=False))


class HttpTests(TempDirs):
    @classmethod
    def setUpClass(cls):
        cls.httpd = server.make_server(0)
        cls.port = cls.httpd.server_address[1]
        server.PORT = cls.port
        threading.Thread(target=cls.httpd.serve_forever, daemon=True).start()

    @classmethod
    def tearDownClass(cls):
        cls.httpd.shutdown()
        cls.httpd.server_close()

    def req(self, method, path, body=None, headers=None):
        h = {"Host": f"127.0.0.1:{self.port}"}
        if body is not None:
            h.update({"Content-Type": "application/json", "X-Requested-With": "ax5-flasher"})
        h.update(headers or {})
        c = http.client.HTTPConnection("127.0.0.1", self.port, timeout=10)
        c.request(method, path, body=json.dumps(body) if isinstance(body, (dict, list)) else body, headers=h)
        r = c.getresponse()
        data = r.read()
        c.close()
        return r, data

    def wait_job(self, jid):
        for _ in range(100):
            r, d = self.req("GET", f"/api/job/{jid}")
            j = json.loads(d)
            if j["status"] != "running":
                return j
            time.sleep(0.05)
        self.fail("job did not finish")

    def test_static_and_headers(self):
        r, d = self.req("GET", "/")
        self.assertEqual(r.status, 200)
        self.assertIn(b"AX5 Flasher", d)
        self.assertIn("frame-ancestors 'none'", r.getheader("Content-Security-Policy"))
        self.assertEqual(r.getheader("X-Frame-Options"), "DENY")
        self.assertEqual(self.req("GET", "/../server.py")[0].status, 404)
        self.assertEqual(self.req("GET", "/%2e%2e/server.py")[0].status, 404)

    def test_host_and_origin_checks(self):
        self.assertEqual(self.req("GET", "/api/status", headers={"Host": "evil.com"})[0].status, 403)
        r, _ = self.req("POST", "/api/settings", {"dry_run": False}, {"Origin": "https://evil.com"})
        self.assertEqual(r.status, 403)
        r, _ = self.req("POST", "/api/settings", {"dry_run": False}, {"X-Requested-With": "x"})
        self.assertEqual(r.status, 403)
        r, _ = self.req("POST", "/api/settings", {"dry_run": False}, {"Content-Type": "text/plain"})
        self.assertEqual(r.status, 415)
        self.assertEqual(self.req("OPTIONS", "/api/settings")[0].status, 405)
        self.assertTrue(server.STATE["dry_run"])

    def test_body_limits(self):
        r, _ = self.req("POST", "/api/settings", "x" * (server.MAX_BODY + 1))
        self.assertEqual(r.status, 413)
        self.assertEqual(self.req("POST", "/api/settings", "[1]")[0].status, 400)
        self.assertEqual(self.req("POST", "/api/settings", "{bad")[0].status, 400)
        self.assertEqual(self.req("POST", "/api/settings", {"dry_run": "no"})[0].status, 400)
        self.assertEqual(self.req("POST", "/api/action", {"action": "rm -rf"})[0].status, 400)

    def test_dry_run_flash(self):
        (server.IMAGES / "sys.img").write_bytes(ext4_image())
        r, d = self.req("POST", "/api/action", {"action": "flash", "params": {"confirm": "FLASH", "image": "sys.img"}})
        self.assertEqual(r.status, 200, d)
        j = self.wait_job(json.loads(d)["job"])
        self.assertEqual(j["status"], "done", j["log"])
        log = "\n".join(j["log"])
        self.assertIn("[dry-run] would run: fastboot flash system", log)
        self.assertIn("fastboot -w", log)
        self.assertTrue(list(server.LOGS.glob("*-flash-*.log")))

    def test_flash_validation(self):
        (server.IMAGES / "junk.img").write_bytes(b"\0" * 4096)
        cases = [({"confirm": "yes", "image": "junk.img"}, "Confirmation"),
                 ({"confirm": "FLASH", "image": "junk.img"}, "does not look like"),
                 ({"confirm": "FLASH", "image": "junk.img", "wipe": "no"}, "true or false"),
                 ({"confirm": "FLASH", "image": "../server.py"}, "Invalid file name")]
        for params, msg in cases:
            r, d = self.req("POST", "/api/action", {"action": "flash", "params": params})
            j = self.wait_job(json.loads(d)["job"])
            self.assertEqual(j["status"], "failed")
            self.assertIn(msg, "\n".join(j["log"]))

    def test_cancel_rules(self):
        (server.IMAGES / "sys.img").write_bytes(ext4_image())
        r, d = self.req("POST", "/api/action", {"action": "flash", "params": {"confirm": "FLASH", "image": "sys.img"}})
        jid = json.loads(d)["job"]
        r, _ = self.req("POST", f"/api/job/{jid}/cancel", {})
        self.assertEqual(r.status, 409)
        self.wait_job(jid)
        r, d = self.req("GET", "/api/jobs")
        self.assertTrue(any(j["id"] == jid for j in json.loads(d)))


if __name__ == "__main__":
    unittest.main()
