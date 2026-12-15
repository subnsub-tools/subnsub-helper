package com.subnsub.probe;

import android.content.AttributionSource;
import android.content.Context;
import android.content.ContextWrapper;
import android.location.Location;
import android.location.LocationListener;
import android.location.LocationManager;
import android.net.wifi.WifiInfo;
import android.net.wifi.WifiManager;
import android.os.Build;
import android.os.Bundle;
import android.os.HandlerThread;
import android.os.IBinder;
import android.os.Looper;
import android.os.Process;
import android.os.SystemClock;
import android.telephony.CellIdentityGsm;
import android.telephony.CellIdentityLte;
import android.telephony.CellIdentityNr;
import android.telephony.CellIdentityWcdma;
import android.telephony.CellInfo;
import android.telephony.CellInfoGsm;
import android.telephony.CellInfoLte;
import android.telephony.CellInfoNr;
import android.telephony.CellInfoWcdma;
import android.telephony.CellSignalStrength;
import android.telephony.CellSignalStrengthGsm;
import android.telephony.CellSignalStrengthLte;
import android.telephony.CellSignalStrengthNr;
import android.telephony.CellSignalStrengthWcdma;
import android.telephony.SignalStrength;
import android.telephony.SubscriptionInfo;
import android.telephony.SubscriptionManager;
import android.telephony.TelephonyManager;

import org.json.JSONArray;
import org.json.JSONObject;

import java.lang.reflect.Constructor;
import java.lang.reflect.Field;
import java.lang.reflect.Method;
import java.util.List;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.TimeUnit;

/*
 * What an Android phone says about itself that the helper's own collectors
 * cannot read from files: its SIM cards and the network they are on, the
 * cells around it, the Wi-Fi it is joined to, and where it is.
 *
 * The helper runs this with app_process as the shell user (uid 2000), the
 * user a USB install runs it as, which holds READ_PRIVILEGED_PHONE_STATE and
 * the location permissions; a root helper drops to that user to run it. It
 * prints one JSON object and exits. Each part is read on its own, and a part
 * this Android cannot give is left out rather than failing the rest.
 *
 * Usage: CLASSPATH=probe.dex app_process /system/bin com.subnsub.probe.Main [fix-seconds]
 * fix-seconds > 0 also asks for a fresh position and waits up to that long.
 */
public final class Main {
    static final String PKG = "com.android.shell";
    static final int UNAVAILABLE = Integer.MAX_VALUE;

    interface Get { Object get() throws Throwable; }

    public static void main(String[] args) {
        int asked = 0;
        try { if (args.length > 0) asked = Integer.parseInt(args[0]); } catch (NumberFormatException ignored) { }
        DEBUG = args.length > 1 && args[1].equals("debug");
        final int fix = Math.max(0, Math.min(asked, 60));
        JSONObject out = new JSONObject();
        try {
            Looper.prepareMainLooper();
            Context ctx = new Fake(systemContext());
            appIdentity(ctx);
            telephonyInit();
            put(out, "v", 1);
            put(out, "sdk", Build.VERSION.SDK_INT);
            part(out, "sims", () -> sims(ctx));
            part(out, "cells", () -> cells(ctx));
            part(out, "wifi", () -> wifi(ctx));
            part(out, "location", () -> location(ctx, fix));
            part(out, "serial", Build::getSerial);
        } catch (Throwable t) {
            put(out, "error", short_(t));
        }
        System.out.println(out.toString());
        System.out.flush();
        System.exit(0);
    }

    /* The context the managers are made with: the system's, saying it is the shell. */
    static final class Fake extends ContextWrapper {
        Fake(Context base) { super(base); }
        @Override public String getPackageName() { return PKG; }
        @Override public String getOpPackageName() { return PKG; }
        @Override public Context getApplicationContext() { return this; }
        @Override public AttributionSource getAttributionSource() {
            return new AttributionSource.Builder(Process.myUid()).setPackageName(PKG).build();
        }
    }

    static Object thread;

    /* The app this process passes for, as scrcpy's Workarounds give it one:
       the system asks a process noting an app op for its package
       (ActivityThread.currentOpPackageName), and one started by app_process
       has none, which the system answers with a NullPointerException. */
    static void appIdentity(Context ctx) {
        try {
            Class<?> at = Class.forName("android.app.ActivityThread");
            Class<?> bind = Class.forName("android.app.ActivityThread$AppBindData");
            Constructor<?> bc = bind.getDeclaredConstructor();
            bc.setAccessible(true);
            Object data = bc.newInstance();
            android.content.pm.ApplicationInfo ai = new android.content.pm.ApplicationInfo();
            ai.packageName = PKG;
            Field info = bind.getDeclaredField("appInfo");
            info.setAccessible(true);
            info.set(data, ai);
            Field bound = at.getDeclaredField("mBoundApplication");
            bound.setAccessible(true);
            bound.set(thread, data);
            android.app.Application app = new android.app.Application();
            Field base = ContextWrapper.class.getDeclaredField("mBase");
            base.setAccessible(true);
            base.set(app, ctx);
            Field initial = at.getDeclaredField("mInitialApplication");
            initial.setAccessible(true);
            initial.set(thread, app);
        } catch (Throwable t) {
            debug("appIdentity: " + short_(t));
        }
    }

    static Context systemContext() throws Exception {
        Class<?> at = Class.forName("android.app.ActivityThread");
        Constructor<?> c = at.getDeclaredConstructor();
        c.setAccessible(true);
        thread = c.newInstance();
        Field cur = at.getDeclaredField("sCurrentActivityThread");
        cur.setAccessible(true);
        cur.set(null, thread);
        Field sys = at.getDeclaredField("mSystemThread");
        sys.setAccessible(true);
        sys.setBoolean(thread, true);
        Method m = at.getDeclaredMethod("getSystemContext");
        return (Context) m.invoke(thread);
    }

    /* An app's start hands the telephony classes their service manager
       (ActivityThread, API 30+); a process started by app_process has to. */
    static void telephonyInit() {
        if (Build.VERSION.SDK_INT < 30) return;
        try {
            Class<?> tsm = Class.forName("android.os.TelephonyServiceManager");
            Constructor<?> c = tsm.getDeclaredConstructor();
            c.setAccessible(true);
            Method set = Class.forName("android.telephony.TelephonyFrameworkInitializer").getDeclaredMethod("setTelephonyServiceManager", tsm);
            set.setAccessible(true);
            set.invoke(null, c.newInstance());
        } catch (Throwable t) {
            debug("telephonyInit: " + short_(t));
        }
    }

    static boolean DEBUG = false;
    static void debug(String s) { if (DEBUG) System.err.println(s); }

    static IBinder service(String name) throws Exception {
        return (IBinder) Class.forName("android.os.ServiceManager").getMethod("getService", String.class).invoke(null, name);
    }

    static Object asInterface(String stub, IBinder b) throws Exception {
        return Class.forName(stub).getMethod("asInterface", IBinder.class).invoke(null, b);
    }

    /* SIM cards: one entry per active subscription, with its slot's IMEI. */
    static JSONArray sims(Context ctx) throws Exception {
        TelephonyManager tm = TelephonyManager.class.getConstructor(Context.class).newInstance(ctx);
        SubscriptionManager sm = SubscriptionManager.class.getConstructor(Context.class).newInstance(ctx);
        JSONArray arr = new JSONArray();
        List<SubscriptionInfo> subs = sm.getActiveSubscriptionInfoList();
        int slots = 1;
        try { slots = Build.VERSION.SDK_INT >= 30 ? tm.getActiveModemCount() : tm.getPhoneCount(); } catch (Throwable ignored) { }
        boolean[] seen = new boolean[Math.max(slots, 1)];
        if (subs != null) {
            for (SubscriptionInfo si : subs) {
                int sub = si.getSubscriptionId(), slot = si.getSimSlotIndex();
                TelephonyManager t = tm.createForSubscriptionId(sub);
                JSONObject o = new JSONObject();
                put(o, "slot", slot);
                if (slot >= 0 && slot < seen.length) seen[slot] = true;
                opt(o, "carrier", () -> str(si.getCarrierName()));
                opt(o, "sim_operator", t::getSimOperatorName);
                opt(o, "sim_mccmnc", t::getSimOperator);
                opt(o, "sim_country", t::getSimCountryIso);
                opt(o, "network_operator", t::getNetworkOperatorName);
                opt(o, "network_mccmnc", t::getNetworkOperator);
                opt(o, "network_country", t::getNetworkCountryIso);
                opt(o, "roaming", t::isNetworkRoaming);
                opt(o, "data_type", () -> netType(t.getDataNetworkType()));
                opt(o, "voice_type", () -> netType(t.getVoiceNetworkType()));
                opt(o, "sim_state", () -> simState(t.getSimState()));
                opt(o, "imei", () -> slot >= 0 ? t.getImei(slot) : t.getImei());
                opt(o, "number", () -> Build.VERSION.SDK_INT >= 33 ? sm.getPhoneNumber(sub) : t.getLine1Number());
                opt(o, "imsi", t::getSubscriberId);
                opt(o, "iccid", si::getIccId);
                opt(o, "embedded", si::isEmbedded);
                opt(o, "signal", () -> signal(t.getSignalStrength()));
                opt(o, "service", () -> {
                    android.telephony.ServiceState ss = t.getServiceState();
                    return ss == null ? null : serviceState(ss.getState());
                });
                arr.put(o);
            }
        }
        // A slot with no active SIM still has its IMEI.
        for (int s = 0; s < seen.length; s++) {
            if (seen[s]) continue;
            final int slot = s;
            JSONObject o = new JSONObject();
            put(o, "slot", slot);
            opt(o, "sim_state", () -> simState(tm.getSimState(slot)));
            opt(o, "imei", () -> tm.getImei(slot));
            if (o.length() > 1) arr.put(o);
        }
        return arr;
    }

    static JSONObject signal(SignalStrength ss) {
        if (ss == null) return null;
        JSONObject o = new JSONObject();
        opt(o, "level", ss::getLevel);
        try {
            for (CellSignalStrength c : ss.getCellSignalStrengths()) {
                opt(o, "dbm", () -> nz(c.getDbm()));
                opt(o, "kind", () -> c.getClass().getSimpleName().replace("CellSignalStrength", "").toLowerCase());
                break;
            }
        } catch (Throwable ignored) { }
        return o.length() == 0 ? null : o;
    }

    /* The cells the modem sees, the one it is on first. */
    static JSONArray cells(Context ctx) throws Exception {
        TelephonyManager tm = TelephonyManager.class.getConstructor(Context.class).newInstance(ctx);
        List<CellInfo> all = tm.getAllCellInfo();
        JSONArray arr = new JSONArray();
        if (all == null) return arr;
        for (CellInfo ci : all) {
            JSONObject o = new JSONObject();
            put(o, "registered", ci.isRegistered());
            if (ci instanceof CellInfoLte) {
                CellIdentityLte id = ((CellInfoLte) ci).getCellIdentity();
                CellSignalStrengthLte s = ((CellInfoLte) ci).getCellSignalStrength();
                put(o, "type", "lte");
                opt(o, "mcc", id::getMccString); opt(o, "mnc", id::getMncString);
                opt(o, "tac", () -> nz(id.getTac())); opt(o, "ci", () -> nz(id.getCi()));
                opt(o, "pci", () -> nz(id.getPci())); opt(o, "arfcn", () -> nz(id.getEarfcn()));
                opt(o, "bands", () -> { int[] b = id.getBands(); return b.length == 0 ? null : new JSONArray(b); });
                opt(o, "operator", () -> str(id.getOperatorAlphaShort()));
                opt(o, "dbm", () -> nz(s.getRsrp())); opt(o, "rsrq", () -> nz(s.getRsrq()));
                opt(o, "snr", () -> nz(s.getRssnr())); opt(o, "level", s::getLevel);
            } else if (Build.VERSION.SDK_INT >= 29 && ci instanceof CellInfoNr) {
                CellIdentityNr id = (CellIdentityNr) ((CellInfoNr) ci).getCellIdentity();
                CellSignalStrengthNr s = (CellSignalStrengthNr) ((CellInfoNr) ci).getCellSignalStrength();
                put(o, "type", "nr");
                opt(o, "mcc", id::getMccString); opt(o, "mnc", id::getMncString);
                opt(o, "tac", () -> nz(id.getTac())); opt(o, "ci", () -> id.getNci() == Long.MAX_VALUE ? null : id.getNci());
                opt(o, "pci", () -> nz(id.getPci())); opt(o, "arfcn", () -> nz(id.getNrarfcn()));
                opt(o, "bands", () -> { int[] b = id.getBands(); return b.length == 0 ? null : new JSONArray(b); });
                opt(o, "operator", () -> str(id.getOperatorAlphaShort()));
                opt(o, "dbm", () -> nz(s.getSsRsrp())); opt(o, "rsrq", () -> nz(s.getSsRsrq()));
                opt(o, "snr", () -> nz(s.getSsSinr())); opt(o, "level", s::getLevel);
            } else if (ci instanceof CellInfoWcdma) {
                CellIdentityWcdma id = ((CellInfoWcdma) ci).getCellIdentity();
                CellSignalStrengthWcdma s = ((CellInfoWcdma) ci).getCellSignalStrength();
                put(o, "type", "wcdma");
                opt(o, "mcc", id::getMccString); opt(o, "mnc", id::getMncString);
                opt(o, "tac", () -> nz(id.getLac())); opt(o, "ci", () -> nz(id.getCid()));
                opt(o, "pci", () -> nz(id.getPsc())); opt(o, "arfcn", () -> nz(id.getUarfcn()));
                opt(o, "operator", () -> str(id.getOperatorAlphaShort()));
                opt(o, "dbm", () -> nz(s.getDbm())); opt(o, "level", s::getLevel);
            } else if (ci instanceof CellInfoGsm) {
                CellIdentityGsm id = ((CellInfoGsm) ci).getCellIdentity();
                CellSignalStrengthGsm s = ((CellInfoGsm) ci).getCellSignalStrength();
                put(o, "type", "gsm");
                opt(o, "mcc", id::getMccString); opt(o, "mnc", id::getMncString);
                opt(o, "tac", () -> nz(id.getLac())); opt(o, "ci", () -> nz(id.getCid()));
                opt(o, "arfcn", () -> nz(id.getArfcn()));
                opt(o, "operator", () -> str(id.getOperatorAlphaShort()));
                opt(o, "dbm", () -> nz(s.getDbm())); opt(o, "level", s::getLevel);
            } else {
                put(o, "type", ci.getClass().getSimpleName().replace("CellInfo", "").toLowerCase());
            }
            arr.put(o);
        }
        return arr;
    }

    /* The Wi-Fi network this phone is joined to. */
    static JSONObject wifi(Context ctx) throws Exception {
        Object iwm = asInterface("android.net.wifi.IWifiManager$Stub", service("wifi"));
        WifiManager wm = null;
        for (Constructor<?> c : WifiManager.class.getDeclaredConstructors()) {
            Class<?>[] p = c.getParameterTypes();
            if (p.length >= 2 && p[0] == Context.class && p[1].isInstance(iwm)) {
                c.setAccessible(true);
                wm = (WifiManager) (p.length == 2 ? c.newInstance(ctx, iwm)
                        : p.length == 3 && p[2] == Looper.class ? c.newInstance(ctx, iwm, Looper.getMainLooper()) : null);
                if (wm != null) break;
            }
        }
        if (wm == null) {
            for (Constructor<?> c : WifiManager.class.getDeclaredConstructors()) debug("wifi ctor: " + java.util.Arrays.toString(c.getParameterTypes()));
            return null;
        }
        JSONObject o = new JSONObject();
        final WifiManager w = wm;
        opt(o, "enabled", w::isWifiEnabled);
        WifiInfo wi = w.getConnectionInfo();
        if (wi == null || wi.getNetworkId() == -1) return o;
        opt(o, "ssid", () -> {
            String s = wi.getSSID();
            if (s == null || s.equals(WifiManager.UNKNOWN_SSID)) return null;
            return s.length() > 1 && s.startsWith("\"") && s.endsWith("\"") ? s.substring(1, s.length() - 1) : s;
        });
        opt(o, "bssid", () -> { String b = wi.getBSSID(); return b == null || b.equals("02:00:00:00:00:00") ? null : b; });
        opt(o, "rssi", wi::getRssi);
        opt(o, "link_mbps", () -> wi.getLinkSpeed() > 0 ? wi.getLinkSpeed() : null);
        opt(o, "tx_mbps", () -> wi.getTxLinkSpeedMbps() > 0 ? wi.getTxLinkSpeedMbps() : null);
        opt(o, "rx_mbps", () -> wi.getRxLinkSpeedMbps() > 0 ? wi.getRxLinkSpeedMbps() : null);
        opt(o, "mhz", wi::getFrequency);
        opt(o, "standard", () -> wifiStandard(wi.getWifiStandard()));
        return o;
    }

    /* Where the phone is: each provider's last position, and a fresh one when asked. */
    static JSONObject location(Context ctx, int fix) throws Exception {
        Object ilm = asInterface("android.location.ILocationManager$Stub", service("location"));
        Constructor<?> c = null;
        for (Constructor<?> k : LocationManager.class.getDeclaredConstructors()) {
            Class<?>[] p = k.getParameterTypes();
            if (p.length == 2 && p[0] == Context.class) { c = k; break; }
        }
        if (c == null) return null;
        c.setAccessible(true);
        LocationManager lm = (LocationManager) c.newInstance(ctx, ilm);
        JSONObject o = new JSONObject();
        opt(o, "enabled", lm::isLocationEnabled);
        JSONArray last = new JSONArray();
        Location best = null;
        for (String p : new String[]{"gps", "network", "fused", "passive"}) {
            try {
                Location l = lm.getLastKnownLocation(p);
                debug("last " + p + ": " + (l != null));
                if (l == null) continue;
                last.put(loc(l, false));
                if (best == null || l.getTime() > best.getTime()) best = l;
            } catch (Throwable t) { debug("last " + p + ": " + short_(t)); if (DEBUG) t.printStackTrace(); }
        }
        if (last.length() > 0) put(o, "last", last);
        if (fix > 0) {
            Location fresh = freshFix(lm, fix);
            if (fresh != null) { put(o, "fix", loc(fresh, true)); best = fresh; }
        }
        if (best != null) put(o, "best", loc(best, best.getElapsedRealtimeNanos() > 0 && fix > 0));
        return o;
    }

    /* A position asked for now, from every provider that is on at once (GPS
       outdoors, the network's and the fused one indoors); the most accurate
       answer wins, and the wait ends early once GPS has answered. */
    static Location freshFix(LocationManager lm, int seconds) {
        java.util.List<String> on = new java.util.ArrayList<>();
        for (String p : new String[]{"gps", "fused", "network"}) {
            try { if (lm.getAllProviders().contains(p) && lm.isProviderEnabled(p)) on.add(p); } catch (Throwable ignored) { }
        }
        debug("fix providers: " + on);
        if (on.isEmpty()) return null;
        final int n = on.size();
        final Location[] got = new Location[n];
        final CountDownLatch done = new CountDownLatch(n);
        HandlerThread ht = new HandlerThread("fix");
        ht.start();
        LocationListener[] listeners = new LocationListener[n];
        for (int i = 0; i < n; i++) {
            final int k = i;
            final String p = on.get(i);
            try {
                java.util.function.Consumer<Location> answer = l -> { debug("fix " + p + " answered " + (l != null)); got[k] = l; done.countDown(); };
                if (Build.VERSION.SDK_INT >= 31) {
                    // High accuracy, or the provider is asked at its power-saving
                    // quality and GPS may never be switched on for it.
                    android.location.LocationRequest req = new android.location.LocationRequest.Builder(0)
                            .setQuality(android.location.LocationRequest.QUALITY_HIGH_ACCURACY)
                            .setDurationMillis(seconds * 1000L).build();
                    lm.getCurrentLocation(p, req, null, Runnable::run, answer);
                } else if (Build.VERSION.SDK_INT >= 30) {
                    lm.getCurrentLocation(p, null, Runnable::run, answer);
                } else {
                    listeners[k] = new LocationListener() {
                        public void onLocationChanged(Location l) { if (got[k] == null) { got[k] = l; done.countDown(); } }
                        public void onStatusChanged(String q, int s, Bundle b) { }
                        public void onProviderEnabled(String q) { }
                        public void onProviderDisabled(String q) { }
                    };
                    lm.requestLocationUpdates(p, 0, 0, listeners[k], ht.getLooper());
                }
            } catch (Throwable t) { debug("fix " + p + ": " + short_(t)); done.countDown(); }
        }
        long end = SystemClock.elapsedRealtime() + seconds * 1000L;
        try {
            while (done.getCount() > 0 && SystemClock.elapsedRealtime() < end) {
                done.await(250, TimeUnit.MILLISECONDS);
                if (got[0] != null && on.get(0).equals("gps")) break;
            }
        } catch (InterruptedException ignored) { }
        for (LocationListener l : listeners) if (l != null) try { lm.removeUpdates(l); } catch (Throwable ignored) { }
        ht.quitSafely();
        Location best = null;
        for (Location l : got) {
            if (l == null) continue;
            if (best == null || (l.hasAccuracy() && (!best.hasAccuracy() || l.getAccuracy() < best.getAccuracy()))) best = l;
        }
        return best;
    }

    static JSONObject loc(Location l, boolean fresh) {
        JSONObject o = new JSONObject();
        put(o, "provider", l.getProvider());
        put(o, "lat", l.getLatitude());
        put(o, "lon", l.getLongitude());
        if (l.hasAccuracy()) put(o, "acc_m", round1(l.getAccuracy()));
        if (l.hasAltitude()) put(o, "alt_m", round1(l.getAltitude()));
        if (l.hasSpeed()) put(o, "speed_ms", round1(l.getSpeed()));
        if (l.hasBearing()) put(o, "bearing", round1(l.getBearing()));
        put(o, "at", l.getTime() / 1000);
        if (fresh) put(o, "fresh", true);
        try { if (l.isFromMockProvider()) put(o, "mock", true); } catch (Throwable ignored) { }
        return o;
    }

    static double round1(double v) { return Math.round(v * 10) / 10.0; }

    static String netType(int t) {
        switch (t) {
            case TelephonyManager.NETWORK_TYPE_GPRS: return "GPRS";
            case TelephonyManager.NETWORK_TYPE_EDGE: return "EDGE";
            case TelephonyManager.NETWORK_TYPE_UMTS: return "UMTS";
            case TelephonyManager.NETWORK_TYPE_HSDPA: return "HSDPA";
            case TelephonyManager.NETWORK_TYPE_HSUPA: return "HSUPA";
            case TelephonyManager.NETWORK_TYPE_HSPA: return "HSPA";
            case TelephonyManager.NETWORK_TYPE_HSPAP: return "HSPA+";
            case TelephonyManager.NETWORK_TYPE_CDMA: return "CDMA";
            case TelephonyManager.NETWORK_TYPE_EVDO_0: case TelephonyManager.NETWORK_TYPE_EVDO_A: case TelephonyManager.NETWORK_TYPE_EVDO_B: return "EVDO";
            case TelephonyManager.NETWORK_TYPE_1xRTT: return "1xRTT";
            case TelephonyManager.NETWORK_TYPE_LTE: return "LTE";
            case TelephonyManager.NETWORK_TYPE_EHRPD: return "eHRPD";
            case TelephonyManager.NETWORK_TYPE_IDEN: return "iDEN";
            case TelephonyManager.NETWORK_TYPE_GSM: return "GSM";
            case TelephonyManager.NETWORK_TYPE_TD_SCDMA: return "TD-SCDMA";
            case TelephonyManager.NETWORK_TYPE_IWLAN: return "IWLAN";
            case 20: return "NR";
            default: return null;
        }
    }

    static String simState(int s) {
        switch (s) {
            case TelephonyManager.SIM_STATE_ABSENT: return "absent";
            case TelephonyManager.SIM_STATE_PIN_REQUIRED: return "pin";
            case TelephonyManager.SIM_STATE_PUK_REQUIRED: return "puk";
            case TelephonyManager.SIM_STATE_NETWORK_LOCKED: return "locked";
            case TelephonyManager.SIM_STATE_READY: return "ready";
            case TelephonyManager.SIM_STATE_NOT_READY: return "not-ready";
            case TelephonyManager.SIM_STATE_PERM_DISABLED: return "disabled";
            case TelephonyManager.SIM_STATE_CARD_IO_ERROR: return "error";
            case TelephonyManager.SIM_STATE_CARD_RESTRICTED: return "restricted";
            default: return null;
        }
    }

    static String serviceState(int s) {
        switch (s) {
            case 0: return "in-service";
            case 1: return "out-of-service";
            case 2: return "emergency-only";
            case 3: return "off";
            default: return null;
        }
    }

    static String wifiStandard(int s) {
        switch (s) {
            case 1: return "legacy";
            case 4: return "11n";
            case 5: return "11ac";
            case 6: return "11ax";
            case 7: return "11ad";
            case 8: return "11be";
            default: return null;
        }
    }

    static Object nz(int v) { return v == UNAVAILABLE || v == Integer.MIN_VALUE ? null : v; }

    static String str(CharSequence s) { return s == null || s.length() == 0 ? null : s.toString(); }

    static void put(JSONObject o, String k, Object v) {
        try { if (v != null) o.put(k, v); } catch (Throwable ignored) { }
    }

    static void opt(JSONObject o, String k, Get g) {
        try {
            Object v = g.get();
            if (v instanceof String && ((String) v).isEmpty()) return;
            put(o, k, v);
        } catch (Throwable ignored) { }
    }

    static void part(JSONObject o, String k, Get g) {
        try {
            Object v = g.get();
            put(o, k, v);
        } catch (Throwable t) {
            JSONObject e = o.optJSONObject("errors");
            if (e == null) { e = new JSONObject(); put(o, "errors", e); }
            put(e, k, short_(t));
        }
    }

    static String short_(Throwable t) {
        while (t.getCause() != null) t = t.getCause();
        String s = t.getClass().getSimpleName() + (t.getMessage() == null ? "" : ": " + t.getMessage());
        return s.length() > 160 ? s.substring(0, 160) : s;
    }
}
