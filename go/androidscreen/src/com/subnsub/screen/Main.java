package com.subnsub.screen;

import android.graphics.Rect;
import android.hardware.display.VirtualDisplay;
import android.media.MediaCodec;
import android.media.MediaCodecInfo;
import android.media.MediaFormat;
import android.net.LocalServerSocket;
import android.net.LocalSocket;
import android.os.Build;
import android.os.Bundle;
import android.os.IBinder;
import android.os.Looper;
import android.os.SystemClock;
import android.view.InputDevice;
import android.view.InputEvent;
import android.view.KeyCharacterMap;
import android.view.KeyEvent;
import android.view.MotionEvent;
import android.view.Surface;

import org.json.JSONArray;
import org.json.JSONObject;

import java.io.BufferedOutputStream;
import java.io.ByteArrayOutputStream;
import java.io.EOFException;
import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.lang.reflect.Method;
import java.nio.ByteBuffer;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.ArrayDeque;
import java.util.Arrays;
import java.util.List;

/**
 * The phone's screen as Out!'s Low-Bandwidth (`eco`) host serves a Mac's: the same ScreenWire
 * frames (input/Sources/OutCore/ScreenWire.swift), so the page's screen-eco.js viewer takes a
 * phone as it takes a Mac.
 *
 * Run via app_process as the shell user (uid 2000), as the probe is: the shell may mirror the
 * display onto a surface of its own and inject input, so no root and no installed app.
 *
 *   to the page    1 status (JSON) hello / live / end    2 video configuration: codec, avcC or hvcC
 *                  3 video frame: flags (1 = key), 90 kHz stamp, [length: 4][NAL unit]...
 *                  8 layout: display w h (points; here the display's pixels), picture w h
 *   from the page  1 control (JSON) open / size / kbps / key / text / mode
 *                  2 pointer: buttons, x y      3 key: down, Mac virtual key code
 *                  4 scroll: dx dy x y          5 ack: seq, stamp
 *
 * Picture: a virtual display mirroring display 0 onto the input surface of a hardware MediaCodec
 * encoder (H.264 or HEVC, no B frames, the previous frame repeated after 100 ms of stillness so a
 * key frame asked for always comes). Pace, as Out!'s ScreenEcoPace in short: the page acknowledges
 * every picture; with FLIGHT_MOST pictures or a round trip's worth of bytes unacknowledged, the
 * encoder's input is suspended (nothing is dropped, so no key frame is needed after) and resumed
 * with a fresh picture once they land; the bitrate follows what the road delivers, up to the
 * page's. Pictures are dropped, and a key frame follows, only past FLIGHT_DROP.
 *
 * Usage: CLASSPATH=screen.dex app_process /system/bin com.subnsub.screen.Main [socket-name] [once] [avc] [no-low-latency]
 * Listens on the abstract socket @socket-name (default subnsub-screen), one viewer at a time.
 * `once`, as the helper runs it (screen_android_linux.go): one viewer, then gone; gone as well when
 * none has come within ACCEPT_WAIT_MS.
 */
public final class Main {
    static final int TO_STATUS = 1, TO_VIDEO_CONFIG = 2, TO_VIDEO_FRAME = 3, TO_LAYOUT = 8;
    static final int FROM_CONTROL = 1, FROM_POINTER = 2, FROM_KEY = 3, FROM_SCROLL = 4, FROM_ACK = 5;
    static final int CODEC_AVC = 1, CODEC_HEVC = 2;
    static final int CONTROL_LIMIT = 300 << 10;
    static final int FLIGHT_MOST = 6, FLIGHT_RESUME = 3, FLIGHT_DROP = 40;
    static final int RATE_LEAST = 250_000, RATE_START = 2_000_000;
    static final long MS = 1_000_000L;
    static final int KBPS_DEFAULT = 12_000, KBPS_LEAST = 500, KBPS_MOST = 40_000;
    static final long ACCEPT_WAIT_MS = 30_000;

    public static void main(String[] args) throws Exception {
        String name = args.length > 0 ? args[0] : "subnsub-screen";
        boolean once = false;
        for (int i = 1; i < args.length; i++) {
            if ("avc".equals(args[i])) Encoders.hevc = false;
            if ("no-low-latency".equals(args[i])) LOW_LATENCY = false;
            if ("once".equals(args[i])) once = true;
        }
        Looper.prepareMainLooper();
        LocalServerSocket server = new LocalServerSocket(name);
        log("listening on @" + name + " (Android " + Build.VERSION.RELEASE + ", " + Build.MODEL + ")");
        if (once) {
            Thread w = new Thread(() -> {
                try { Thread.sleep(ACCEPT_WAIT_MS); } catch (InterruptedException e) { return; }
                log("no viewer came");
                System.exit(0);
            }, "accept-wait");
            w.setDaemon(true);
            w.start();
            LocalSocket socket = server.accept();
            w.interrupt();
            new Session(socket).runOnThread();
            System.exit(0);
        }
        while (true) {
            LocalSocket socket = server.accept();
            new Session(socket).runOnThread();
        }
    }

    static void log(String s) {
        System.err.println(String.format(java.util.Locale.ROOT, "[screen %.3f] %s", SystemClock.uptimeMillis() / 1000.0, s));
    }

    // ── Display ──

    static final class DisplayState {
        final int width, height, rotation, layerStack;
        DisplayState(int w, int h, int r, int l) { width = w; height = h; rotation = r; layerStack = l; }
        boolean sameSize(DisplayState o) { return o != null && o.width == width && o.height == height; }
    }

    static DisplayState display() throws Exception {
        Class<?> g = Class.forName("android.hardware.display.DisplayManagerGlobal");
        Object global = g.getMethod("getInstance").invoke(null);
        Object info = g.getMethod("getDisplayInfo", int.class).invoke(global, 0);
        Class<?> c = info.getClass();
        return new DisplayState(c.getField("logicalWidth").getInt(info), c.getField("logicalHeight").getInt(info),
                c.getField("rotation").getInt(info), c.getField("layerStack").getInt(info));
    }

    /** As ScreenWire.pictureSize: what fits the page's window at its density, never larger than the
     *  display, not smaller than a quarter of it or 640 across; sides a multiple of 8 for the encoder. */
    static int[] pictureSize(int dw, int dh, int ww, int wh, double scale) {
        double factor = 1;
        if (ww > 0 && wh > 0) {
            factor = Math.min(Math.min(ww * scale / dw, wh * scale / dh), 1);
            double least = Math.max(0.25, Math.min(1, 640.0 / dw));
            factor = Math.max(factor, least);
        }
        int w = Math.max(16, ((int) Math.round(dw * factor)) & ~7);
        int h = Math.max(16, ((int) Math.round(dh * factor)) & ~7);
        return new int[] { w, h };
    }

    // ── Session ──

    static final class Session {
        final LocalSocket socket;
        final InputStream in;
        final OutputStream out;
        final Input input = new Input();
        final Object writeLock = new Object();
        volatile boolean closed;
        boolean opened, observe;
        List<String> codecs = new ArrayList<>();
        int kbps = KBPS_DEFAULT, windowW, windowH;
        double windowScale = 1;
        Pipeline pipe;
        // Pace: pictures on the wire (seq, bytes, sent at ns), the round trip, the bitrate.
        final ArrayDeque<long[]> flight = new ArrayDeque<>();
        long sent, acked, dropped, flightBytes, suspends;
        boolean suspended, needKey, keyAsked, busy;
        int rate = RATE_START;
        long minRtt = -1, minRttAt, srtt, windowAt, windowAcked, windowSent, cutAt;
        byte[] lastConfig;

        void runOnThread() throws InterruptedException {
            log("viewer connected");
            Thread t = new Thread(this::run, "session");
            t.start();
            t.join();
            log("viewer gone");
        }

        Session(LocalSocket s) throws IOException {
            socket = s;
            in = s.getInputStream();
            out = new BufferedOutputStream(s.getOutputStream(), 256 << 10);
        }

        void run() {
            Looper.prepare();
            try {
                JSONArray offered = new JSONArray();
                if (Encoders.hevc()) offered.put("hevc");
                offered.put("avc");
                status(new JSONObject().put("s", "hello").put("v", 3).put("name", Build.MODEL)
                        .put("user", "").put("codecs", offered).put("signin", false).put("own", false)
                        .put("eco", true).put("rtc", false).put("platform", "android"));
                Thread watch = new Thread(this::watchDisplay, "display-watch");
                watch.setDaemon(true);
                watch.start();
                byte[] head = new byte[4];
                while (!closed) {
                    readFully(head);
                    int kind = head[0] & 0xff;
                    int n = (head[1] & 0xff) << 16 | (head[2] & 0xff) << 8 | (head[3] & 0xff);
                    if (n > CONTROL_LIMIT) throw new IOException("frame too long: " + n);
                    byte[] body = new byte[n];
                    readFully(body);
                    handle(kind, body);
                }
            } catch (EOFException e) {
                // the viewer closed
            } catch (Throwable t) {
                log("session: " + t);
            } finally {
                close();
            }
        }

        void readFully(byte[] b) throws IOException {
            int at = 0;
            while (at < b.length) {
                int r = in.read(b, at, b.length - at);
                if (r < 0) throw new EOFException();
                at += r;
            }
        }

        void close() {
            Pipeline old;
            synchronized (this) {
                if (closed) return;
                closed = true;
                old = pipe;
                pipe = null;
            }
            input.release();
            if (old != null) old.stop();
            try { socket.close(); } catch (IOException ignored) { }
        }

        void handle(int kind, byte[] body) throws Exception {
            switch (kind) {
                case FROM_CONTROL: control(new JSONObject(new String(body, StandardCharsets.UTF_8))); break;
                case FROM_POINTER:
                    if (body.length == 5 && opened && !observe)
                        input.pointer(body[0] & 7, (body[1] & 0xff) << 8 | (body[2] & 0xff), (body[3] & 0xff) << 8 | (body[4] & 0xff));
                    break;
                case FROM_KEY:
                    if (body.length == 3 && opened && !observe) input.key(body[0] != 0, (body[1] & 0xff) << 8 | (body[2] & 0xff));
                    break;
                case FROM_SCROLL:
                    if (body.length == 8 && opened && !observe) {
                        int dx = (short) ((body[0] & 0xff) << 8 | (body[1] & 0xff));
                        int dy = (short) ((body[2] & 0xff) << 8 | (body[3] & 0xff));
                        input.scroll(dx, dy, (body[4] & 0xff) << 8 | (body[5] & 0xff), (body[6] & 0xff) << 8 | (body[7] & 0xff));
                    }
                    break;
                case FROM_ACK:
                    if (body.length == 8) ack(((long) (body[0] & 0xff) << 24 | (body[1] & 0xff) << 16 | (body[2] & 0xff) << 8 | (body[3] & 0xff)));
                    break;
                default:
                    break;
            }
        }

        void control(JSONObject o) throws Exception {
            String t = o.optString("t");
            switch (t) {
                case "open": {
                    if (opened) return;
                    opened = true;
                    JSONArray cs = o.optJSONArray("codecs");
                    codecs.clear();
                    if (cs != null) for (int i = 0; i < cs.length(); i++) codecs.add(cs.optString(i));
                    if (codecs.isEmpty()) codecs.add("avc");
                    kbps = rate(o.optInt("kbps", KBPS_DEFAULT));
                    synchronized (this) { rate = Math.min(kbps * 1000, RATE_START); }
                    window(o);
                    input.wake();
                    restart("open");
                    break;
                }
                case "size":
                    if (!opened) return;
                    window(o);
                    restart("size");
                    break;
                case "kbps":
                    if (!opened) return;
                    kbps = rate(o.optInt("kbps", KBPS_DEFAULT));
                    synchronized (this) {
                        if (rate > kbps * 1000) rate = kbps * 1000;
                        if (pipe != null) pipe.bitrate(rate);
                    }
                    break;
                case "key":
                    synchronized (this) { if (pipe != null) pipe.requestKey(); }
                    break;
                case "text":
                    if (opened && !observe) input.text(o.optString("text"));
                    break;
                case "nav": {
                    // The phone's own three: Back, Home, the recent apps.
                    if (!opened || observe) return;
                    String k = o.optString("key");
                    if ("back".equals(k)) input.tap(KeyEvent.KEYCODE_BACK);
                    else if ("home".equals(k)) input.tap(KeyEvent.KEYCODE_HOME);
                    else if ("recents".equals(k)) input.tap(KeyEvent.KEYCODE_APP_SWITCH);
                    break;
                }
                case "mode":
                    observe = o.optBoolean("observe", false);
                    if (observe) input.release();
                    break;
                case "ping": {
                    // Clock for measurements: the phone's wall time and the encoder's clock (CLOCK_MONOTONIC, µs) at one instant.
                    long mono = System.nanoTime() / 1000;
                    status(new JSONObject().put("s", "pong").put("c", o.opt("c")).put("wall", System.currentTimeMillis()).put("mono", mono));
                    break;
                }
                default:
                    break;
            }
        }

        static int rate(int asked) {
            if (asked <= 0) return KBPS_DEFAULT;
            return Math.max(KBPS_LEAST, Math.min(KBPS_MOST, asked));
        }

        void window(JSONObject o) {
            int w = o.optInt("w", 0), h = o.optInt("h", 0);
            if (w >= 160 && h >= 120 && w <= 16384 && h <= 16384) {
                windowW = w; windowH = h;
                windowScale = Math.max(1, Math.min(3, o.optDouble("scale", 1)));
            } else {
                windowW = 0; windowH = 0;
            }
        }

        final Object restartLock = new Object();

        /** A new mirror and encoder for the display as it is now; one at a time, the old one stopped first. */
        void restart(String why) throws Exception {
            synchronized (restartLock) { restartLocked(why); }
        }

        void restartLocked(String why) throws Exception {
            Pipeline old;
            synchronized (this) {
                if (closed) return;
                old = pipe;
                pipe = null;
            }
            if (old != null) old.stop();
            DisplayState d = display();
            int[] size = pictureSize(d.width, d.height, windowW, windowH, windowScale);
            String mime = MediaFormat.MIMETYPE_VIDEO_AVC;
            int codec = CODEC_AVC;
            for (String c : codecs) {
                if ("hevc".equals(c) && Encoders.hevc()) { mime = MediaFormat.MIMETYPE_VIDEO_HEVC; codec = CODEC_HEVC; break; }
                if ("avc".equals(c)) break;
            }
            Pipeline p;
            synchronized (this) {
                if (closed) return;
                // The page counts pictures for the whole session, so the count goes on; a new
                // encoder starts unsuspended, with a key frame.
                p = new Pipeline(this, d, size[0], size[1], mime, codec, rate);
                suspended = false; needKey = false; keyAsked = false; lastConfig = null;
                pipe = p;
            }
            p.start();
            log(why + ": display " + d.width + "x" + d.height + " rot " + d.rotation + " -> " + size[0] + "x" + size[1]
                    + " " + (codec == CODEC_HEVC ? "hevc" : "avc") + " " + p.bitrate / 1000 + " of " + kbps + " kbps via " + p.mirrorKind);
            layout(d.width, d.height, size[0], size[1]);
            status(new JSONObject().put("s", "live").put("w", d.width).put("h", d.height).put("cw", size[0]).put("ch", size[1])
                    .put("own", false).put("audio", false).put("input", input.ready()).put("codec", codec == CODEC_HEVC ? "hevc" : "avc")
                    .put("eco", true).put("platform", "android").put("rotation", d.rotation));
        }

        void watchDisplay() {
            Looper.prepare();
            while (!closed) {
                try {
                    Thread.sleep(400);
                    Pipeline p;
                    synchronized (this) { p = pipe; }
                    if (p == null) continue;
                    DisplayState d = display();
                    if (!d.sameSize(p.display)) restart("rotation");
                } catch (Throwable t) {
                    if (!closed) log("display watch: " + t);
                }
            }
        }

        // ── Writing ──

        void frame(int kind, byte[] body, int off, int n) throws IOException {
            synchronized (writeLock) {
                out.write(kind);
                out.write(n >> 16 & 0xff);
                out.write(n >> 8 & 0xff);
                out.write(n & 0xff);
                out.write(body, off, n);
                out.flush();
            }
        }

        void status(JSONObject o) throws IOException {
            byte[] b = o.toString().getBytes(StandardCharsets.UTF_8);
            frame(TO_STATUS, b, 0, b.length);
        }

        void layout(int w, int h, int pw, int ph) throws IOException {
            byte[] b = { (byte) (w >> 8), (byte) w, (byte) (h >> 8), (byte) h, (byte) (pw >> 8), (byte) pw, (byte) (ph >> 8), (byte) ph };
            frame(TO_LAYOUT, b, 0, b.length);
        }

        void config(Pipeline p, int codec, byte[] record) throws IOException {
            synchronized (this) { if (closed || p != pipe) return; }
            if (lastConfig != null && Arrays.equals(lastConfig, record)) return;
            lastConfig = record;
            byte[] b = new byte[1 + record.length];
            b[0] = (byte) codec;
            System.arraycopy(record, 0, b, 1, record.length);
            frame(TO_VIDEO_CONFIG, b, 0, b.length);
        }

        /** One picture. Too many on the wire: the encoder's input waits (ack resumes it); far too many: dropped, and a key frame follows. */
        void video(Pipeline p, boolean key, long ptsUs, byte[] units, int n) throws IOException {
            boolean hold = false, send = false, ask = false;
            synchronized (this) {
                if (closed || p != pipe) return;
                if (flight.size() >= FLIGHT_DROP || (needKey && !key)) {
                    dropped++;
                    needKey = true;
                    // Held only with pictures on the wire, whose acks let it go; otherwise a key frame now.
                    if (flight.size() >= FLIGHT_DROP) {
                        if (!suspended) { suspended = true; suspends++; hold = true; }
                    } else if (!suspended && !keyAsked) {
                        keyAsked = true; ask = true;
                    }
                } else {
                    needKey = false;
                    keyAsked = false;
                    send = true;
                    sent++;
                    int len = 5 + n;
                    flight.addLast(new long[] { sent, len, System.nanoTime() });
                    flightBytes += len;
                    windowSent += len;
                    if (!suspended && (flight.size() >= FLIGHT_MOST || flightBytes >= room())) {
                        suspended = true; suspends++; busy = true; hold = true;
                    }
                }
            }
            if (hold) p.suspend(true);
            if (ask) p.requestKey();
            if (!send) return;
            long stamp = (ptsUs * 9 / 100) & 0xffffffffL;
            byte[] head = { (byte) (key ? 1 : 0), (byte) (stamp >> 24), (byte) (stamp >> 16), (byte) (stamp >> 8), (byte) stamp };
            synchronized (writeLock) {
                int len = head.length + n;
                out.write(TO_VIDEO_FRAME);
                out.write(len >> 16 & 0xff);
                out.write(len >> 8 & 0xff);
                out.write(len & 0xff);
                out.write(head);
                out.write(units, 0, n);
                out.flush();
            }
        }

        /** The page has every picture up to seq (it counts them for the session). */
        void ack(long seq) {
            long now = System.nanoTime();
            Pipeline p;
            boolean resume = false, key = false;
            int newRate = 0;
            synchronized (this) {
                if (seq <= acked) return;
                acked = seq;
                long sample = -1, bytes = 0;
                while (!flight.isEmpty() && flight.peekFirst()[0] <= seq) {
                    long[] f = flight.pollFirst();
                    flightBytes -= f[1];
                    windowAcked += f[1];
                    if (f[0] == seq) { sample = now - f[2]; bytes = f[1]; }
                }
                if (sample >= 0) {
                    // Less the time the picture itself takes on the wire (at most half), so a key frame is not taken for a queue.
                    long q = sample - Math.min(sample / 2, bytes * 8_000_000_000L / Math.max(rate, RATE_START));
                    srtt = srtt == 0 ? q : (7 * srtt + q) / 8;
                    if (minRtt < 0 || q < minRtt || now - minRttAt > 10_000 * MS) { minRtt = q; minRttAt = now; }
                }
                newRate = adapt(now);
                p = pipe;
                if (suspended && flight.size() < FLIGHT_RESUME && flightBytes < room() / 2) {
                    suspended = false; resume = true; key = needKey;
                    if (key) keyAsked = true;
                }
            }
            if (p == null) return;
            if (newRate > 0) p.bitrate(newRate);
            if (resume) {
                p.suspend(false);
                if (key) p.requestKey();
                p.refresh();
            }
        }

        /** Bytes the road holds for one round trip and a little more, at the bitrate now. */
        long room() {
            long rtt = minRtt < 0 ? 250 * MS : minRtt;
            return Math.max(32_000, (long) rate / 8 * (rtt + 150 * MS) / 1_000_000_000L);
        }

        /** Every half second: a queue building up cuts the bitrate (no lower than what arrived, when the road was full); a clear road under load raises it. */
        int adapt(long now) {
            if (windowAt == 0) { windowAt = now; return 0; }
            long span = now - windowAt;
            if (span < 500 * MS) return 0;
            long delivered = windowAcked * 8_000_000_000L / span, offered = windowSent * 8_000_000_000L / span;
            boolean full = busy || offered > rate * 4L / 10;
            windowAt = now; windowAcked = 0; windowSent = 0; busy = suspended;
            long queue = srtt - Math.max(0, minRtt);
            int ceiling = kbps * 1000, next = rate;
            if (queue > Math.max(100 * MS, minRtt / 2) && now - cutAt > Math.max(2 * srtt, 500 * MS)) {
                next = (int) (rate * 3L / 4);
                if (full && delivered > next) next = (int) Math.min(rate, delivered);
                next = Math.max(RATE_LEAST, next);
                cutAt = now;
            } else if (queue < 50 * MS && full) {
                // Up by a quarter on a road with no queue at all (a LAN), a tenth otherwise.
                next = (int) Math.min(ceiling, rate * (queue < 20 * MS ? 125L : 110L) / 100 + 1);
            }
            if (next > ceiling) next = ceiling;
            if (Math.abs(next - rate) * 20L < rate) return 0;
            rate = next;
            return next;
        }
    }

    // ── Encoders ──

    static final class Encoders {
        static Boolean hevc;
        static synchronized boolean hevc() {
            if (hevc == null) {
                boolean found = false;
                try {
                    for (MediaCodecInfo i : new android.media.MediaCodecList(android.media.MediaCodecList.REGULAR_CODECS).getCodecInfos()) {
                        if (!i.isEncoder()) continue;
                        if (Build.VERSION.SDK_INT >= 29 && !i.isHardwareAccelerated()) continue;
                        for (String type : i.getSupportedTypes()) if (type.equalsIgnoreCase(MediaFormat.MIMETYPE_VIDEO_HEVC)) found = true;
                    }
                } catch (Throwable t) { log("codec list: " + t); }
                hevc = found;
            }
            return hevc;
        }
    }

    // ── Pipeline: mirror -> encoder -> frames ──

    static boolean vendorLogged, refreshLogged;
    static boolean LOW_LATENCY = true;

    static final class Pipeline {
        final Session session;
        final DisplayState display;
        final int width, height, codecId;
        final String mime;
        int bitrate;
        MediaCodec codec;
        Surface surface;
        Object mirror;
        String mirrorKind = "";
        Thread thread;
        volatile boolean stopping;
        // Stats.
        long statFrames, statBytes, statKeys, statLatencyUs, statLatencyN, statAt;

        Pipeline(Session s, DisplayState d, int w, int h, String mime, int codecId, int bitrate) {
            session = s; display = d; width = w; height = h; this.mime = mime; this.codecId = codecId; this.bitrate = bitrate;
        }

        void start() throws Exception {
            MediaFormat f = MediaFormat.createVideoFormat(mime, width, height);
            f.setInteger(MediaFormat.KEY_COLOR_FORMAT, MediaCodecInfo.CodecCapabilities.COLOR_FormatSurface);
            f.setInteger(MediaFormat.KEY_BIT_RATE, bitrate);
            f.setInteger(MediaFormat.KEY_FRAME_RATE, 60);
            f.setInteger(MediaFormat.KEY_I_FRAME_INTERVAL, 300); // key frames when asked for, not by the clock
            f.setLong(MediaFormat.KEY_REPEAT_PREVIOUS_FRAME_AFTER, 100_000);
            f.setFloat("max-fps-to-encoder", 60);
            f.setInteger(MediaFormat.KEY_PRIORITY, 0);
            if (Build.VERSION.SDK_INT >= 29) f.setInteger(MediaFormat.KEY_MAX_B_FRAMES, 0);
            if (Build.VERSION.SDK_INT >= 30) f.setInteger(MediaFormat.KEY_LATENCY, 1);
            if (LOW_LATENCY) f.setInteger("vendor.qti-ext-enc-low-latency.enable", 1); // Qualcomm; others ignore unknown keys
            codec = MediaCodec.createEncoderByType(mime);
            try {
                codec.configure(f, null, null, MediaCodec.CONFIGURE_FLAG_ENCODE);
            } catch (Throwable t) {
                // Some encoders refuse keys they do not know; the plain set is enough.
                log("configure with low-latency keys failed (" + t + "), plain");
                codec.release();
                codec = MediaCodec.createEncoderByType(mime);
                MediaFormat g = MediaFormat.createVideoFormat(mime, width, height);
                g.setInteger(MediaFormat.KEY_COLOR_FORMAT, MediaCodecInfo.CodecCapabilities.COLOR_FormatSurface);
                g.setInteger(MediaFormat.KEY_BIT_RATE, bitrate);
                g.setInteger(MediaFormat.KEY_FRAME_RATE, 60);
                g.setInteger(MediaFormat.KEY_I_FRAME_INTERVAL, 300);
                g.setLong(MediaFormat.KEY_REPEAT_PREVIOUS_FRAME_AFTER, 100_000);
                codec.configure(g, null, null, MediaCodec.CONFIGURE_FLAG_ENCODE);
            }
            if (Build.VERSION.SDK_INT >= 31 && !vendorLogged) {
                vendorLogged = true;
                try {
                    List<String> v = codec.getSupportedVendorParameters();
                    StringBuilder b = new StringBuilder();
                    for (String k : v) if (k.contains("latency") || k.contains("low") || k.contains("lowlat") || k.contains("priority")) b.append(k).append(' ');
                    log(codec.getName() + ": " + v.size() + " vendor parameters; latency ones: " + b);
                } catch (Throwable t) { log("vendor parameters: " + t); }
            }
            surface = codec.createInputSurface();
            mirror = mirror(surface);
            codec.start();
            statAt = SystemClock.uptimeMillis();
            thread = new Thread(this::drain, "encoder");
            thread.start();
        }

        Object mirror(Surface s) throws Exception {
            try {
                Method m = android.hardware.display.DisplayManager.class.getMethod("createVirtualDisplay",
                        String.class, int.class, int.class, int.class, Surface.class);
                Object vd = m.invoke(null, "subnsub-screen", width, height, 0, s);
                if (vd != null) { mirrorKind = "DisplayManager"; return vd; }
            } catch (Throwable t) {
                log("DisplayManager mirror: " + cause(t));
            }
            Class<?> sc = Class.forName("android.view.SurfaceControl");
            IBinder d = (IBinder) sc.getMethod("createDisplay", String.class, boolean.class).invoke(null, "subnsub-screen", false);
            sc.getMethod("openTransaction").invoke(null);
            try {
                sc.getMethod("setDisplaySurface", IBinder.class, Surface.class).invoke(null, d, s);
                sc.getMethod("setDisplayProjection", IBinder.class, int.class, Rect.class, Rect.class)
                        .invoke(null, d, 0, new Rect(0, 0, display.width, display.height), new Rect(0, 0, width, height));
                sc.getMethod("setDisplayLayerStack", IBinder.class, int.class).invoke(null, d, display.layerStack);
            } finally {
                sc.getMethod("closeTransaction").invoke(null);
            }
            mirrorKind = "SurfaceControl";
            return d;
        }

        /** The encoder's input held (frames the display sends meanwhile are not encoded) or let go. */
        void suspend(boolean on) {
            try {
                Bundle b = new Bundle();
                b.putInt(MediaCodec.PARAMETER_KEY_SUSPEND, on ? 1 : 0);
                codec.setParameters(b);
            } catch (Throwable ignored) { }
        }

        /** A fresh picture now, still or not: the mirror hands its surface back to the display. */
        void refresh() {
            if (stopping) return;
            try {
                if (mirror instanceof VirtualDisplay) {
                    VirtualDisplay vd = (VirtualDisplay) mirror;
                    vd.setSurface(null);
                    vd.setSurface(surface);
                } else if (mirror instanceof IBinder) {
                    Class<?> sc = Class.forName("android.view.SurfaceControl");
                    Method set = sc.getMethod("setDisplaySurface", IBinder.class, Surface.class);
                    for (Surface x : new Surface[] { null, surface }) {
                        sc.getMethod("openTransaction").invoke(null);
                        try { set.invoke(null, mirror, x); } finally { sc.getMethod("closeTransaction").invoke(null); }
                    }
                }
            } catch (Throwable t) {
                if (!refreshLogged) { refreshLogged = true; log("refresh: " + cause(t)); }
            }
        }

        void requestKey() {
            try {
                Bundle b = new Bundle();
                b.putInt(MediaCodec.PARAMETER_KEY_REQUEST_SYNC_FRAME, 0);
                codec.setParameters(b);
            } catch (Throwable ignored) { }
        }

        void bitrate(int bps) {
            if (bps == bitrate) return;
            bitrate = bps;
            try {
                Bundle b = new Bundle();
                b.putInt(MediaCodec.PARAMETER_KEY_VIDEO_BITRATE, bps);
                codec.setParameters(b);
            } catch (Throwable ignored) { }
        }

        void drain() {
            MediaCodec.BufferInfo info = new MediaCodec.BufferInfo();
            byte[] raw = new byte[1 << 20];
            byte[] units = new byte[1 << 20];
            try {
                while (!stopping) {
                    int i = codec.dequeueOutputBuffer(info, 100_000);
                    if (i == MediaCodec.INFO_OUTPUT_FORMAT_CHANGED) {
                        MediaFormat of = codec.getOutputFormat();
                        byte[] csd = concat(of.getByteBuffer("csd-0"), of.getByteBuffer("csd-1"), of.getByteBuffer("csd-2"));
                        if (csd.length > 0) sendConfig(csd, csd.length);
                        continue;
                    }
                    if (i < 0) { stats(); continue; }
                    ByteBuffer b = codec.getOutputBuffer(i);
                    int n = info.size;
                    if (raw.length < n) raw = new byte[n * 2];
                    if (b != null && n > 0) {
                        b.position(info.offset);
                        b.limit(info.offset + n);
                        b.get(raw, 0, n);
                    }
                    long pts = info.presentationTimeUs;
                    int flags = info.flags;
                    codec.releaseOutputBuffer(i, false);
                    if ((flags & MediaCodec.BUFFER_FLAG_END_OF_STREAM) != 0) break;
                    if (n == 0) continue;
                    if ((flags & MediaCodec.BUFFER_FLAG_CODEC_CONFIG) != 0) { sendConfig(raw, n); continue; }
                    if (units.length < n + 64) units = new byte[n * 2 + 64];
                    int m = lengthPrefixed(raw, n, units);
                    boolean key = (flags & MediaCodec.BUFFER_FLAG_KEY_FRAME) != 0;
                    long lat = System.nanoTime() / 1000 - pts;
                    if (lat >= 0 && lat < 2_000_000) { statLatencyUs += lat; statLatencyN++; }
                    statFrames++; statBytes += m; if (key) statKeys++;
                    session.video(this, key, pts, units, m);
                    stats();
                }
            } catch (Throwable t) {
                if (!stopping) {
                    log("encoder: " + t);
                    session.close();
                }
            }
        }

        void stats() {
            long now = SystemClock.uptimeMillis();
            if (now - statAt < 5000) return;
            double s = (now - statAt) / 1000.0;
            long flying, rtt, minRtt, suspends;
            int rate;
            synchronized (session) { flying = session.flight.size(); rtt = session.srtt; minRtt = session.minRtt; suspends = session.suspends; rate = session.rate; }
            log(String.format(java.util.Locale.ROOT, "%.1f fps, %.0f kbps (rate %d), %d key, encode %.1f ms, dropped %d, held %d, in flight %d, rtt %.0f ms (least %.0f)",
                    statFrames / s, statBytes * 8 / s / 1000, rate / 1000, statKeys,
                    statLatencyN > 0 ? statLatencyUs / 1000.0 / statLatencyN : -1.0, session.dropped, suspends, flying, rtt / 1e6, minRtt / 1e6));
            statFrames = 0; statBytes = 0; statKeys = 0; statLatencyUs = 0; statLatencyN = 0; statAt = now;
        }

        void sendConfig(byte[] annexB, int n) throws IOException {
            List<byte[]> nals = split(annexB, n);
            byte[] record = codecId == CODEC_HEVC ? hvcC(nals) : avcC(nals);
            if (record == null) { log("no parameter sets in " + n + " config bytes"); return; }
            session.config(this, codecId, record);
        }

        void stop() {
            stopping = true;
            try { if (thread != null && thread != Thread.currentThread()) thread.join(1000); } catch (InterruptedException ignored) { }
            try { codec.stop(); } catch (Throwable ignored) { }
            try { codec.release(); } catch (Throwable ignored) { }
            try {
                if (mirror instanceof VirtualDisplay) ((VirtualDisplay) mirror).release();
                else if (mirror instanceof IBinder) Class.forName("android.view.SurfaceControl").getMethod("destroyDisplay", IBinder.class).invoke(null, mirror);
            } catch (Throwable t) { log("mirror release: " + t); }
            try { surface.release(); } catch (Throwable ignored) { }
        }
    }

    static String cause(Throwable t) {
        while (t.getCause() != null) t = t.getCause();
        return t.toString();
    }

    static byte[] concat(ByteBuffer... bs) {
        ByteArrayOutputStream o = new ByteArrayOutputStream();
        for (ByteBuffer b : bs) {
            if (b == null) continue;
            ByteBuffer d = b.duplicate();
            byte[] x = new byte[d.remaining()];
            d.get(x);
            o.write(x, 0, x.length);
        }
        return o.toByteArray();
    }

    // ── Annex B -> length-prefixed units, decoder records ──

    /** The NAL units in an Annex B stream (start codes 00 00 01 or 00 00 00 01). */
    static List<byte[]> split(byte[] b, int n) {
        List<byte[]> out = new ArrayList<>();
        int i = 0, start = -1;
        while (i + 2 < n) {
            if (b[i] == 0 && b[i + 1] == 0 && b[i + 2] == 1) {
                if (start >= 0) out.add(Arrays.copyOfRange(b, start, trimZeros(b, start, i)));
                i += 3;
                start = i;
            } else {
                i++;
            }
        }
        if (start >= 0 && start < n) out.add(Arrays.copyOfRange(b, start, n));
        else if (start < 0 && n > 0) out.add(Arrays.copyOf(b, n));
        return out;
    }

    static int trimZeros(byte[] b, int start, int end) {
        while (end > start && b[end - 1] == 0) end--;
        return end;
    }

    /** Annex B to [length: 4][unit]...; returns the bytes written. */
    static int lengthPrefixed(byte[] b, int n, byte[] out) {
        int at = 0;
        for (byte[] u : split(b, n)) {
            int len = u.length;
            out[at++] = (byte) (len >> 24); out[at++] = (byte) (len >> 16); out[at++] = (byte) (len >> 8); out[at++] = (byte) len;
            System.arraycopy(u, 0, out, at, len);
            at += len;
        }
        return at;
    }

    static byte[] avcC(List<byte[]> nals) {
        byte[] sps = null, pps = null;
        for (byte[] u : nals) {
            if (u.length == 0) continue;
            int type = u[0] & 0x1f;
            if (type == 7 && sps == null) sps = u;
            if (type == 8 && pps == null) pps = u;
        }
        if (sps == null || pps == null || sps.length < 4) return null;
        ByteArrayOutputStream o = new ByteArrayOutputStream();
        o.write(1); o.write(sps[1]); o.write(sps[2]); o.write(sps[3]); o.write(0xff); o.write(0xe1);
        o.write(sps.length >> 8); o.write(sps.length); o.write(sps, 0, sps.length);
        o.write(1); o.write(pps.length >> 8); o.write(pps.length); o.write(pps, 0, pps.length);
        return o.toByteArray();
    }

    static byte[] hvcC(List<byte[]> nals) {
        byte[] vps = null, sps = null, pps = null;
        for (byte[] u : nals) {
            if (u.length < 2) continue;
            int type = (u[0] >> 1) & 0x3f;
            if (type == 32 && vps == null) vps = u;
            if (type == 33 && sps == null) sps = u;
            if (type == 34 && pps == null) pps = u;
        }
        if (vps == null || sps == null || pps == null) return null;
        byte[] r = unescape(sps);
        if (r.length < 15) return null;
        int maxSubLayersMinus1 = (r[2] >> 1) & 7;
        int temporalIdNesting = r[2] & 1;
        ByteArrayOutputStream o = new ByteArrayOutputStream();
        o.write(1);
        o.write(r, 3, 12); // the general profile and level fields: profile space, profile, compatibility flags, constraint flags, level
        o.write(0xf0); o.write(0x00); // min_spatial_segmentation_idc 0
        o.write(0xfc); // parallelismType 0
        o.write(0xfd); // chroma_format_idc 1 (4:2:0)
        o.write(0xf8); // bit depth luma 8
        o.write(0xf8); // bit depth chroma 8
        o.write(0); o.write(0); // avgFrameRate
        o.write(((maxSubLayersMinus1 + 1) & 7) << 3 | (temporalIdNesting << 2) | 3);
        o.write(3);
        byte[][] sets = { vps, sps, pps };
        int[] types = { 32, 33, 34 };
        for (int k = 0; k < 3; k++) {
            o.write(0x80 | types[k]);
            o.write(0); o.write(1);
            o.write(sets[k].length >> 8); o.write(sets[k].length);
            o.write(sets[k], 0, sets[k].length);
        }
        return o.toByteArray();
    }

    /** A unit without its emulation prevention bytes (00 00 03 -> 00 00). */
    static byte[] unescape(byte[] u) {
        ByteArrayOutputStream o = new ByteArrayOutputStream(u.length);
        int zeros = 0;
        for (byte b : u) {
            if (zeros >= 2 && b == 3) { zeros = 0; continue; }
            o.write(b);
            zeros = b == 0 ? zeros + 1 : 0;
        }
        return o.toByteArray();
    }

    // ── Input ──

    static final class Input {
        Object manager;
        Method inject;
        long downAt;
        boolean touching;
        int lastButtons, meta;
        final boolean[] held = new boolean[0x80];

        Input() {
            try {
                Class<?> c;
                try { c = Class.forName("android.hardware.input.InputManagerGlobal"); }
                catch (ClassNotFoundException e) { c = Class.forName("android.hardware.input.InputManager"); }
                manager = c.getMethod("getInstance").invoke(null);
                inject = c.getMethod("injectInputEvent", InputEvent.class, int.class);
            } catch (Throwable t) {
                log("input unavailable: " + cause(t));
            }
        }

        boolean ready() { return inject != null; }

        void send(InputEvent e) {
            if (inject == null) return;
            try { inject.invoke(manager, e, 0); } catch (Throwable t) { log("inject: " + cause(t)); }
        }

        void motion(int action, int x, int y, long now) {
            MotionEvent.PointerProperties[] pp = { new MotionEvent.PointerProperties() };
            pp[0].id = 0;
            pp[0].toolType = MotionEvent.TOOL_TYPE_FINGER;
            MotionEvent.PointerCoords[] pc = { new MotionEvent.PointerCoords() };
            pc[0].x = x; pc[0].y = y;
            pc[0].pressure = action == MotionEvent.ACTION_UP ? 0f : 1f;
            pc[0].size = 1f;
            MotionEvent e = MotionEvent.obtain(downAt, now, action, 1, pp, pc, 0, 0, 1f, 1f, 0, 0, InputDevice.SOURCE_TOUCHSCREEN, 0);
            send(e);
            e.recycle();
        }

        /** Left = a finger; right = Back; middle = Home. */
        void pointer(int buttons, int x, int y) {
            long now = SystemClock.uptimeMillis();
            boolean left = (buttons & 1) != 0;
            if (left && !touching) { touching = true; downAt = now; motion(MotionEvent.ACTION_DOWN, x, y, now); }
            else if (left) motion(MotionEvent.ACTION_MOVE, x, y, now);
            else if (touching) { touching = false; motion(MotionEvent.ACTION_UP, x, y, now); }
            int pressed = buttons & ~lastButtons;
            if ((pressed & 4) != 0) tap(KeyEvent.KEYCODE_BACK);
            if ((pressed & 2) != 0) tap(KeyEvent.KEYCODE_HOME);
            lastButtons = buttons;
        }

        void scroll(int dx, int dy, int x, int y) {
            long now = SystemClock.uptimeMillis();
            MotionEvent.PointerProperties[] pp = { new MotionEvent.PointerProperties() };
            pp[0].id = 0;
            pp[0].toolType = MotionEvent.TOOL_TYPE_MOUSE;
            MotionEvent.PointerCoords[] pc = { new MotionEvent.PointerCoords() };
            pc[0].x = x; pc[0].y = y;
            // The browser counts how far the content moves; Android's wheel, a notch at a time, the other way.
            pc[0].setAxisValue(MotionEvent.AXIS_VSCROLL, -dy / 50f);
            pc[0].setAxisValue(MotionEvent.AXIS_HSCROLL, -dx / 50f);
            MotionEvent e = MotionEvent.obtain(now, now, MotionEvent.ACTION_SCROLL, 1, pp, pc, 0, 0, 1f, 1f, 0, 0, InputDevice.SOURCE_MOUSE, 0);
            send(e);
            e.recycle();
        }

        void key(boolean down, int mac) {
            if (mac < 0 || mac >= held.length) return;
            int code = KEYS[mac];
            if (code == 0) return;
            int flag = metaFlag(code);
            if (flag != 0) meta = down ? meta | flag : meta & ~flag;
            if (!down && !held[mac]) return;
            held[mac] = down;
            long now = SystemClock.uptimeMillis();
            send(new KeyEvent(now, now, down ? KeyEvent.ACTION_DOWN : KeyEvent.ACTION_UP, code, 0, meta,
                    KeyCharacterMap.VIRTUAL_KEYBOARD, 0, 0, InputDevice.SOURCE_KEYBOARD));
        }

        void tap(int code) {
            long now = SystemClock.uptimeMillis();
            send(new KeyEvent(now, now, KeyEvent.ACTION_DOWN, code, 0, 0, KeyCharacterMap.VIRTUAL_KEYBOARD, 0, 0, InputDevice.SOURCE_KEYBOARD));
            send(new KeyEvent(now, now, KeyEvent.ACTION_UP, code, 0, 0, KeyCharacterMap.VIRTUAL_KEYBOARD, 0, 0, InputDevice.SOURCE_KEYBOARD));
        }

        void wake() { tap(KeyEvent.KEYCODE_WAKEUP); }

        void text(String s) {
            if (s == null || s.isEmpty()) return;
            KeyEvent[] events = KeyCharacterMap.load(KeyCharacterMap.VIRTUAL_KEYBOARD).getEvents(s.toCharArray());
            if (events == null) { log("text not typeable by keys yet (" + s.length() + " chars)"); return; }
            for (KeyEvent e : events) send(e);
        }

        /** Let go of whatever is held: a finger down, keys down. */
        void release() {
            long now = SystemClock.uptimeMillis();
            if (touching) { touching = false; motion(MotionEvent.ACTION_UP, 0, 0, now); }
            for (int mac = 0; mac < held.length; mac++) if (held[mac]) key(false, mac);
            meta = 0;
            lastButtons = 0;
        }

        static int metaFlag(int code) {
            switch (code) {
                case KeyEvent.KEYCODE_SHIFT_LEFT: return KeyEvent.META_SHIFT_ON | KeyEvent.META_SHIFT_LEFT_ON;
                case KeyEvent.KEYCODE_SHIFT_RIGHT: return KeyEvent.META_SHIFT_ON | KeyEvent.META_SHIFT_RIGHT_ON;
                case KeyEvent.KEYCODE_CTRL_LEFT: return KeyEvent.META_CTRL_ON | KeyEvent.META_CTRL_LEFT_ON;
                case KeyEvent.KEYCODE_CTRL_RIGHT: return KeyEvent.META_CTRL_ON | KeyEvent.META_CTRL_RIGHT_ON;
                case KeyEvent.KEYCODE_ALT_LEFT: return KeyEvent.META_ALT_ON | KeyEvent.META_ALT_LEFT_ON;
                case KeyEvent.KEYCODE_ALT_RIGHT: return KeyEvent.META_ALT_ON | KeyEvent.META_ALT_RIGHT_ON;
                default: return 0;
            }
        }

        /** Mac virtual key code -> Android key code. Command acts as Control, as copy and paste expect. */
        static final int[] KEYS = new int[0x80];
        static {
            int[][] m = {
                {0x00, KeyEvent.KEYCODE_A}, {0x01, KeyEvent.KEYCODE_S}, {0x02, KeyEvent.KEYCODE_D}, {0x03, KeyEvent.KEYCODE_F},
                {0x04, KeyEvent.KEYCODE_H}, {0x05, KeyEvent.KEYCODE_G}, {0x06, KeyEvent.KEYCODE_Z}, {0x07, KeyEvent.KEYCODE_X},
                {0x08, KeyEvent.KEYCODE_C}, {0x09, KeyEvent.KEYCODE_V}, {0x0b, KeyEvent.KEYCODE_B}, {0x0c, KeyEvent.KEYCODE_Q},
                {0x0d, KeyEvent.KEYCODE_W}, {0x0e, KeyEvent.KEYCODE_E}, {0x0f, KeyEvent.KEYCODE_R}, {0x10, KeyEvent.KEYCODE_Y},
                {0x11, KeyEvent.KEYCODE_T}, {0x12, KeyEvent.KEYCODE_1}, {0x13, KeyEvent.KEYCODE_2}, {0x14, KeyEvent.KEYCODE_3},
                {0x15, KeyEvent.KEYCODE_4}, {0x16, KeyEvent.KEYCODE_6}, {0x17, KeyEvent.KEYCODE_5}, {0x18, KeyEvent.KEYCODE_EQUALS},
                {0x19, KeyEvent.KEYCODE_9}, {0x1a, KeyEvent.KEYCODE_7}, {0x1b, KeyEvent.KEYCODE_MINUS}, {0x1c, KeyEvent.KEYCODE_8},
                {0x1d, KeyEvent.KEYCODE_0}, {0x1e, KeyEvent.KEYCODE_RIGHT_BRACKET}, {0x1f, KeyEvent.KEYCODE_O}, {0x20, KeyEvent.KEYCODE_U},
                {0x21, KeyEvent.KEYCODE_LEFT_BRACKET}, {0x22, KeyEvent.KEYCODE_I}, {0x23, KeyEvent.KEYCODE_P}, {0x24, KeyEvent.KEYCODE_ENTER},
                {0x25, KeyEvent.KEYCODE_L}, {0x26, KeyEvent.KEYCODE_J}, {0x27, KeyEvent.KEYCODE_APOSTROPHE}, {0x28, KeyEvent.KEYCODE_K},
                {0x29, KeyEvent.KEYCODE_SEMICOLON}, {0x2a, KeyEvent.KEYCODE_BACKSLASH}, {0x2b, KeyEvent.KEYCODE_COMMA}, {0x2c, KeyEvent.KEYCODE_SLASH},
                {0x2d, KeyEvent.KEYCODE_N}, {0x2e, KeyEvent.KEYCODE_M}, {0x2f, KeyEvent.KEYCODE_PERIOD}, {0x30, KeyEvent.KEYCODE_TAB},
                {0x31, KeyEvent.KEYCODE_SPACE}, {0x32, KeyEvent.KEYCODE_GRAVE}, {0x33, KeyEvent.KEYCODE_DEL}, {0x35, KeyEvent.KEYCODE_ESCAPE},
                {0x36, KeyEvent.KEYCODE_CTRL_RIGHT}, {0x37, KeyEvent.KEYCODE_CTRL_LEFT}, {0x38, KeyEvent.KEYCODE_SHIFT_LEFT},
                {0x39, KeyEvent.KEYCODE_CAPS_LOCK}, {0x3a, KeyEvent.KEYCODE_ALT_LEFT}, {0x3b, KeyEvent.KEYCODE_CTRL_LEFT},
                {0x3c, KeyEvent.KEYCODE_SHIFT_RIGHT}, {0x3d, KeyEvent.KEYCODE_ALT_RIGHT}, {0x3e, KeyEvent.KEYCODE_CTRL_RIGHT},
                {0x41, KeyEvent.KEYCODE_NUMPAD_DOT}, {0x43, KeyEvent.KEYCODE_NUMPAD_MULTIPLY}, {0x45, KeyEvent.KEYCODE_NUMPAD_ADD},
                {0x4b, KeyEvent.KEYCODE_NUMPAD_DIVIDE}, {0x4c, KeyEvent.KEYCODE_NUMPAD_ENTER}, {0x4e, KeyEvent.KEYCODE_NUMPAD_SUBTRACT},
                {0x51, KeyEvent.KEYCODE_NUMPAD_EQUALS}, {0x52, KeyEvent.KEYCODE_NUMPAD_0}, {0x53, KeyEvent.KEYCODE_NUMPAD_1},
                {0x54, KeyEvent.KEYCODE_NUMPAD_2}, {0x55, KeyEvent.KEYCODE_NUMPAD_3}, {0x56, KeyEvent.KEYCODE_NUMPAD_4},
                {0x57, KeyEvent.KEYCODE_NUMPAD_5}, {0x58, KeyEvent.KEYCODE_NUMPAD_6}, {0x59, KeyEvent.KEYCODE_NUMPAD_7},
                {0x5b, KeyEvent.KEYCODE_NUMPAD_8}, {0x5c, KeyEvent.KEYCODE_NUMPAD_9},
                {0x60, KeyEvent.KEYCODE_F5}, {0x61, KeyEvent.KEYCODE_F6}, {0x62, KeyEvent.KEYCODE_F7}, {0x63, KeyEvent.KEYCODE_F3},
                {0x64, KeyEvent.KEYCODE_F8}, {0x65, KeyEvent.KEYCODE_F9}, {0x67, KeyEvent.KEYCODE_F11}, {0x6d, KeyEvent.KEYCODE_F10},
                {0x6f, KeyEvent.KEYCODE_F12}, {0x72, KeyEvent.KEYCODE_INSERT}, {0x73, KeyEvent.KEYCODE_MOVE_HOME},
                {0x74, KeyEvent.KEYCODE_PAGE_UP}, {0x75, KeyEvent.KEYCODE_FORWARD_DEL}, {0x76, KeyEvent.KEYCODE_F4},
                {0x77, KeyEvent.KEYCODE_MOVE_END}, {0x78, KeyEvent.KEYCODE_F2}, {0x79, KeyEvent.KEYCODE_PAGE_DOWN},
                {0x7a, KeyEvent.KEYCODE_F1}, {0x7b, KeyEvent.KEYCODE_DPAD_LEFT}, {0x7c, KeyEvent.KEYCODE_DPAD_RIGHT},
                {0x7d, KeyEvent.KEYCODE_DPAD_DOWN}, {0x7e, KeyEvent.KEYCODE_DPAD_UP},
            };
            for (int[] p : m) KEYS[p[0]] = p[1];
        }
    }
}
