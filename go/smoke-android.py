#!/usr/bin/env python3
"""Runs a built subnsub-helper on an Android device over adb and checks what it does.

  python3 go/smoke-android.py --helper out/helper --tests out/helper.test --testdata go/testdata --as root
  python3 go/smoke-android.py --helper out/helper --tests out/helper.test --testdata go/testdata --as shell

The device is whatever `adb` reaches: an emulator, or a phone with USB
debugging on. --as says who the helper runs as there: root (adb root, which a
userdebug image allows), or the shell user, which is who a helper installed
over USB is. The helper and its tests are built for the device's processor
(GOOS=linux, CGO off: on an x86-64 emulator that is linux/amd64). --slow N
stretches the times some tests have shortened, for an emulator without real
hardware acceleration, where a round trip over loopback takes 50 to 100 ms.

In order:

  1. `version` prints a version, and `selftest` says this is Android.
  2. Run with no arguments, the helper prints one reading of the device: its
     memory, /data, its processes, what it is, and the three things Android
     alone has: the thermal service's sensors, the throttling status, and the
     battery.
  3. The thermal status is set to SEVERE and the next reading says so; set
     back, the reading agrees with the service again. The battery is set to
     37% and unplugged and the next reading says so; set back.
  4. `connect` pushes to a relay. The relay is this script, reached from the
     device through `adb reverse`: it checks the token and two pushes, the
     second with the processor's load in it.
  5. `serve` answers /quota with the same reading, through `adb forward`.
  6. A terminal's holder as its own process, asked from another: the test
     TestPtyHoldProcess, given the helper on the device.
  7. Every test of the package, run on the device.

Nothing is installed. The helper's home is a folder this run makes under
/data/local/tmp and removes at the end, nothing else there is touched, and
the only relay it is told about is the one in this script.
"""
import argparse
import http.server
import json
import socket
import subprocess
import sys
import threading
import time
import urllib.request

# A folder of this run's own on the device, made in main(). Its name is short:
# the tests make their sockets in folders under it, and a socket's path holds
# 107 characters.
BASE = ""
HOME = ""


def say(msg):
    print("smoke-android: " + msg, flush=True)


def adb(*args, timeout=120, check=True):
    p = subprocess.run(["adb", *args], capture_output=True, text=True, timeout=timeout, errors="replace")
    if check and p.returncode != 0:
        raise SystemExit("adb %s: exit %d: %s" % (" ".join(args), p.returncode, (p.stdout + p.stderr).strip()[-600:]))
    return p.stdout


def sh(cmd, timeout=120, check=True):
    return adb("shell", cmd, timeout=timeout, check=check)


def helper(args, timeout=120, check=True):
    return sh("HOME=%s TMPDIR=%s %s/helper %s" % (HOME, BASE, BASE, args), timeout=timeout, check=check)


def become(who):
    adb("root" if who == "root" else "unroot", check=False)
    time.sleep(3)
    adb("wait-for-device", timeout=120)
    uid = sh("id -u").strip()
    want = "0" if who == "root" else "2000"
    if uid != want:
        raise SystemExit("asked to run as %s, and the device's shell is uid %s" % (who, uid))


def reading(label):
    raw = helper("2>/dev/null")
    try:
        r = json.loads(raw)
    except ValueError:
        raise SystemExit("%s: not JSON: %s" % (label, raw[:400]))
    s = r.get("system") or {}
    if len(str(r.get("agent_id") or "")) < 8:
        raise SystemExit("%s: agent_id is %r" % (label, r.get("agent_id")))
    if not s.get("ok"):
        raise SystemExit("%s: system.ok is %r" % (label, s.get("ok")))
    for k in ("mem_total", "disk_total", "procs", "uptime_sec"):
        v = s.get(k)
        if not isinstance(v, (int, float)) or v <= 0:
            raise SystemExit("%s: system.%s is %r" % (label, k, v))
    return r


def device_status():
    """The throttling status the thermal service itself prints."""
    for line in sh("dumpsys thermalservice").splitlines():
        if line.startswith("Thermal Status: "):
            return int(line.split(":")[1])
    raise SystemExit("the thermal service printed no status")


def free_port():
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def background(cmd, log):
    """Starts cmd on the device, detached, and returns its process id."""
    out = sh("HOME=%s TMPDIR=%s nohup %s >%s/%s 2>&1 </dev/null & echo $!" % (HOME, BASE, cmd, BASE, log))
    return out.strip().splitlines()[-1]


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--helper", required=True)
    ap.add_argument("--tests", default="")
    ap.add_argument("--testdata", default="")
    ap.add_argument("--slow", type=int, default=1)
    ap.add_argument("--as", dest="who", choices=["root", "shell"], required=True)
    ap.add_argument("--log", default="")
    a = ap.parse_args()

    global BASE, HOME
    become(a.who)
    BASE = sh("mktemp -d /data/local/tmp/hs.XXXXXX").strip()
    if not BASE.startswith("/data/local/tmp/hs.") or " " in BASE or len(BASE) != len("/data/local/tmp/hs.XXXXXX"):
        raise SystemExit("mktemp answered %r" % BASE)
    HOME = BASE + "/home"
    started = []
    forwards = []
    try:
        sh("mkdir %s" % HOME)
        adb("push", a.helper, BASE + "/helper", timeout=300)
        sh("chmod 755 %s/helper" % BASE)
        # 1. The program runs, and knows where it is.
        version = helper("version").strip()
        if not version or " " in version:
            raise SystemExit("version printed %r" % version)
        self = helper("selftest", check=False)
        if "android       : yes" not in self:
            raise SystemExit("selftest does not say this is Android:\n" + self[:800])
        say("%s as %s (%s)" % (version, a.who, sh("id").strip()[:60]))

        # 2. One reading.
        r = reading("the reading")
        ident, s = r["agent_id"], r["system"]
        if (s.get("device") or {}).get("form") != "phone":
            raise SystemExit("device is %r" % s.get("device"))
        temps = s.get("temps") or []
        hal = [t for t in temps if str(t.get("id", "")).endswith("/hal")]
        if not hal:
            raise SystemExit("no sensor from the thermal service: temps %r" % temps)
        for t in hal:
            if not (-60 < t.get("temp_c", -999) < 300) or not t.get("label"):
                raise SystemExit("a sensor without a temperature or a type: %r" % t)
        if s.get("thermal_status") != device_status():
            raise SystemExit("thermal_status is %r and the thermal service says %r" % (s.get("thermal_status"), device_status()))
        b = s.get("battery") or {}
        if not (0 <= b.get("percent", -1) <= 100):
            raise SystemExit("battery is %r" % b)
        if reading("the second reading")["agent_id"] != ident:
            raise SystemExit("the id was not kept between two readings")
        say("read: %d sensor(s), hottest %s C, main %s C, battery %s%% %s, /data %d MiB" % (
            len(hal), s.get("temp_c"), s.get("temp_main_c"), b.get("percent"), b.get("state", ""), s["disk_total"] >> 20))

        # 3. What Android alone has, changed under the helper.
        # A status the device is not at now: SEVERE, or CRITICAL from SEVERE.
        forced = 4 if device_status() == 3 else 3
        try:
            sh("cmd thermalservice override-status %d" % forced)
            got = reading("throttled")["system"].get("thermal_status")
            if got != forced:
                raise SystemExit("the thermal service was set to %d and the reading says %r" % (forced, got))
        finally:
            sh("cmd thermalservice reset", check=False)
        # Reset, the service goes back to what the device is at, which on a
        # warm phone is not 0.
        got, real = reading("no longer overridden")["system"].get("thermal_status"), device_status()
        if got != real or sh("dumpsys thermalservice | grep IsStatusOverride").strip() != "IsStatusOverride: false":
            raise SystemExit("the thermal service was reset to %r and the reading says %r" % (real, got))
        try:
            sh("dumpsys battery unplug; dumpsys battery set level 37; dumpsys battery set status 3")
            b = reading("on battery")["system"].get("battery") or {}
            if b.get("percent") != 37 or b.get("state") != "discharging" or b.get("power"):
                raise SystemExit("the battery is at 37%%, unplugged, and the reading says %r" % b)
        finally:
            sh("dumpsys battery reset", check=False)
        say("thermal status and battery follow the device")

        # 4. The push.
        token = helper("token").strip()
        if len(token) < 32:
            raise SystemExit("token printed %r" % token)
        pushes, asked, bad = [], [], []

        class Relay(http.server.BaseHTTPRequestHandler):
            def log_message(self, *args):
                pass

            def answer(self, code):
                self.send_response(code)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", "2")
                self.end_headers()
                self.wfile.write(b"{}")

            def do_GET(self):
                asked.append("GET " + self.path.split("?")[0])
                self.answer(404)

            def do_POST(self):
                body = self.rfile.read(int(self.headers.get("Content-Length") or 0))
                path = self.path.split("?")[0]
                asked.append("POST " + path)
                if path != "/push":
                    return self.answer(404)
                if self.headers.get("Authorization") != "Bearer " + token:
                    bad.append("a push without the token it was given")
                    return self.answer(401)
                if self.headers.get("User-Agent") != "subnsub-helper":
                    bad.append("a push from %r" % self.headers.get("User-Agent"))
                    return self.answer(400)
                pushes.append(json.loads(body))
                self.answer(200)

        port = free_port()
        relay = http.server.ThreadingHTTPServer(("127.0.0.1", port), Relay)
        threading.Thread(target=relay.serve_forever, daemon=True).start()
        adb("reverse", "tcp:%d" % port, "tcp:%d" % port)
        forwards.append(("reverse", port))
        started.append(background("%s/helper connect http://127.0.0.1:%d %s" % (BASE, port, token), "connect.log"))
        until = time.time() + 180
        while len(pushes) < 2 and not bad and time.time() < until:
            time.sleep(1)
        relay.shutdown()
        if bad:
            raise SystemExit(bad[0])
        if len(pushes) < 2:
            raise SystemExit("%d of 2 pushes within 180 s; asked: %s. The helper wrote: %s" % (
                len(pushes), ", ".join(sorted(set(asked))), sh("tail -5 %s/connect.log" % BASE, check=False)))
        for n, p in enumerate(pushes[:2]):
            if p.get("agent_id") != ident:
                raise SystemExit("push %d is from %r, the reading before it from %r" % (n + 1, p.get("agent_id"), ident))
        s2 = pushes[1].get("system") or {}
        cpu = s2.get("cpu_percent")
        if not isinstance(cpu, (int, float)) or not 0 <= cpu <= 100:
            raise SystemExit("the second push has cpu_percent %r" % cpu)
        missing = s2.get("missing") or []
        # The shell user may not read /proc/diskstats; root may.
        if a.who == "root" and "diskio" in missing:
            raise SystemExit("root's second push is missing %r" % missing)
        if "network" in missing or "cpu" in missing:
            raise SystemExit("the second push is missing %r" % missing)
        sh("kill %s" % started.pop(), check=False)
        say("pushed twice as %s, processor at %s%%, missing %s" % (ident, cpu, missing or "nothing"))

        # 5. The local server.
        sport = free_port()
        started.append(background("%s/helper serve %d" % (BASE, sport), "serve.log"))
        adb("forward", "tcp:%d" % sport, "tcp:%d" % sport)
        forwards.append(("forward", sport))
        got, until = None, time.time() + 90
        while got is None and time.time() < until:
            try:
                with urllib.request.urlopen("http://127.0.0.1:%d/quota" % sport, timeout=30) as resp:
                    got = json.loads(resp.read())
            except Exception:
                time.sleep(1)
        if got is None:
            raise SystemExit("serve did not answer /quota within 90 s. It wrote: " + sh("tail -5 %s/serve.log" % BASE, check=False))
        if got.get("agent_id") != ident:
            raise SystemExit("/quota is from %r, not %r" % (got.get("agent_id"), ident))
        sh("kill %s" % started.pop(), check=False)
        say("serve answered /quota")

        # 6 and 7. The tests, on the device.
        if a.tests:
            adb("push", a.tests, BASE + "/helper.test", timeout=300)
            sh("chmod 755 %s/helper.test" % BASE)
            if a.testdata:
                # What the tests read beside themselves.
                adb("push", a.testdata, BASE + "/testdata", timeout=300)
            env = "cd %s && HOME=%s TMPDIR=%s" % (BASE, BASE, BASE)
            if a.slow > 1:
                # The tests' shortened times, stretched (slow_test.go).
                env += " HELPER_TEST_SLOW=%d" % a.slow
            out = sh("%s PTY_HOLD_E2E=%s/helper ./helper.test -test.run '^TestPtyHoldProcess$' -test.v 2>&1" % (env, BASE), timeout=300, check=False)
            if "--- PASS: TestPtyHoldProcess" not in out:
                raise SystemExit("a terminal's holder as its own process:\n" + out[-1500:])
            say("a terminal's holder runs as its own process and answers")
            out = sh("%s ./helper.test -test.v 2>&1; echo EXIT=$?" % env, timeout=3000, check=False)
            if a.log:
                with open(a.log, "w", encoding="utf-8") as f:
                    f.write(out)
            lines = out.splitlines()
            passed = sum(1 for l in lines if l.startswith("--- PASS"))
            skipped = sum(1 for l in lines if l.startswith("--- SKIP"))
            failed = [l for l in lines if l.startswith("--- FAIL") or l.startswith("panic:")]
            if failed or "EXIT=0" not in lines[-1:]:
                raise SystemExit("go test on the device: %d passed, %d failed:\n%s\n%s" % (
                    passed, len(failed), "\n".join(failed[:40]), "\n".join(lines[-12:])))
            say("go test on the device: %d passed, %d skipped" % (passed, skipped))
        say("ok")
    finally:
        for pid in started:
            sh("kill %s" % pid, check=False)
        for kind, port in forwards:
            adb(kind, "--remove", "tcp:%d" % port, check=False)
        # Only the folder this run made.
        if BASE.startswith("/data/local/tmp/hs."):
            sh("rm -rf %s" % BASE, check=False)


if __name__ == "__main__":
    sys.exit(main())
