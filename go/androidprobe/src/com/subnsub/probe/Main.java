package com.subnsub.probe;

import android.accounts.Account;
import android.accounts.AccountManager;
import android.app.AlarmManager;
import android.app.KeyguardManager;
import android.app.Notification;
import android.app.PendingIntent;
import android.app.usage.NetworkStats;
import android.app.usage.NetworkStatsManager;
import android.app.usage.UsageStats;
import android.app.usage.UsageStatsManager;
import android.bluetooth.BluetoothAdapter;
import android.bluetooth.BluetoothClass;
import android.bluetooth.BluetoothDevice;
import android.bluetooth.BluetoothManager;
import android.content.AttributionSource;
import android.content.ClipData;
import android.content.ClipDescription;
import android.content.Context;
import android.content.ContextWrapper;
import android.content.pm.ApplicationInfo;
import android.content.pm.InstallSourceInfo;
import android.content.pm.PackageInfo;
import android.content.pm.PackageManager;
import android.database.Cursor;
import android.hardware.Sensor;
import android.hardware.SensorEvent;
import android.hardware.SensorEventListener;
import android.hardware.SensorManager;
import android.hardware.camera2.CameraCharacteristics;
import android.hardware.camera2.CameraManager;
import android.hardware.display.DisplayManager;
import android.hardware.usb.UsbDevice;
import android.hardware.usb.UsbManager;
import android.location.Location;
import android.location.LocationListener;
import android.location.LocationManager;
import android.media.AudioDeviceInfo;
import android.media.AudioManager;
import android.media.MediaMetadata;
import android.media.session.MediaController;
import android.media.session.PlaybackState;
import android.net.ConnectivityManager;
import android.net.DhcpInfo;
import android.net.InetAddresses;
import android.net.LinkAddress;
import android.net.LinkProperties;
import android.net.Network;
import android.net.NetworkCapabilities;
import android.net.ProxyInfo;
import android.net.RouteInfo;
import android.net.Uri;
import android.net.wifi.ScanResult;
import android.net.wifi.WifiConfiguration;
import android.net.wifi.WifiInfo;
import android.net.wifi.WifiManager;
import android.nfc.NfcAdapter;
import android.nfc.NfcManager;
import android.os.BatteryManager;
import android.os.Binder;
import android.os.Build;
import android.os.Bundle;
import android.os.Handler;
import android.os.HandlerThread;
import android.os.IBinder;
import android.os.Looper;
import android.os.PowerManager;
import android.os.Process;
import android.os.SystemClock;
import android.provider.CallLog;
import android.provider.ContactsContract;
import android.provider.Settings;
import android.service.notification.StatusBarNotification;
import android.telephony.CellIdentityCdma;
import android.telephony.CellIdentityGsm;
import android.telephony.CellIdentityLte;
import android.telephony.CellIdentityNr;
import android.telephony.CellIdentityTdscdma;
import android.telephony.CellIdentityWcdma;
import android.telephony.CellInfo;
import android.telephony.CellInfoCdma;
import android.telephony.CellInfoGsm;
import android.telephony.CellInfoLte;
import android.telephony.CellInfoNr;
import android.telephony.CellInfoTdscdma;
import android.telephony.CellInfoWcdma;
import android.telephony.CellSignalStrength;
import android.telephony.CellSignalStrengthCdma;
import android.telephony.CellSignalStrengthGsm;
import android.telephony.CellSignalStrengthLte;
import android.telephony.CellSignalStrengthNr;
import android.telephony.CellSignalStrengthTdscdma;
import android.telephony.CellSignalStrengthWcdma;
import android.telephony.ServiceState;
import android.telephony.SignalStrength;
import android.telephony.SmsManager;
import java.io.BufferedReader;
import java.io.InputStreamReader;
import java.nio.charset.StandardCharsets;
import android.telephony.SubscriptionInfo;
import android.telephony.SubscriptionManager;
import android.telephony.TelephonyManager;
import android.telephony.euicc.EuiccManager;
import android.util.DisplayMetrics;
import android.view.Display;

import org.json.JSONArray;
import org.json.JSONObject;

import java.lang.reflect.Constructor;
import java.lang.reflect.Field;
import java.lang.reflect.Method;
import java.net.InetAddress;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Collections;
import java.util.Comparator;
import java.util.HashMap;
import java.util.HashSet;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;
import java.util.Calendar;
import java.util.TimeZone;
import java.util.regex.Matcher;
import java.util.regex.Pattern;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.TimeUnit;

/*
 * What an Android phone says about itself that the helper's file collectors
 * cannot read directly: SIMs and modem state, cells, Wi-Fi and nearby scans,
 * active networks/VPN/DNS, position, Bluetooth and paired gear, audio/media,
 * display/keyguard/alarms, sensors, cameras, USB, battery counters, accounts,
 * active notifications, clipboard, SMS/MMS, call log, contacts, calendar,
 * media counts, foreground task, app usage, and installed packages.
 *
 * Run via app_process as the shell user (uid 2000); a root helper drops to
 * uid 2000 so AppOps package checks match com.android.shell. Every section and
 * every privileged sub-field records any refusal in "errors" rather than
 * aborting the rest, so a phone that blocks certain reads reports what it
 * blocked alongside everything it allowed.
 *
 * Usage: CLASSPATH=probe.dex app_process /system/bin com.subnsub.probe.Main [fix-seconds] [full|debug]
 */
public final class Main {
    static final String PKG = "com.android.shell";
    static final int UNAVAILABLE = Integer.MAX_VALUE;
    static boolean DEBUG = false;
    static Object thread;

    interface Get { Object get() throws Throwable; }

    public static void main(String[] args) {
        if (args.length > 0 && ("sms-thread".equals(args[0]) || "send-sms".equals(args[0]))) {
            runSubcommand(args);
            return;
        }
        int asked = 0;
        try { if (args.length > 0) asked = Integer.parseInt(args[0]); } catch (NumberFormatException ignored) { }
        boolean full = false;
        for (int i = 1; i < args.length; i++) {
            if ("full".equals(args[i])) full = true;
            if ("debug".equals(args[i])) { DEBUG = true; full = true; }
        }
        final int fix = Math.max(0, Math.min(asked, 60));
        JSONObject out = new JSONObject();
        JSONObject errs = new JSONObject();
        try {
            Looper.prepareMainLooper();
            mainlineInit();
            Context ctx = shellContext();
            appIdentity(ctx);
            telephonyInit();

            put(out, "v", 2);
            put(out, "sdk", Build.VERSION.SDK_INT);
            put(out, "probe_uid", Process.myUid());

            part(out, errs, "serial", () -> {
                String s = Build.getSerial();
                if (s == null || s.isEmpty() || "UNKNOWN".equalsIgnoreCase(s)) {
                    err(errs, "serial", "UNKNOWN");
                    return null;
                }
                return s;
            });
            part(out, errs, "device", () -> device(ctx, errs));
            part(out, errs, "sims", () -> sims(ctx, errs));
            part(out, errs, "cells", () -> cells(ctx, errs));
            part(out, errs, "wifi", () -> wifi(ctx, errs));
            part(out, errs, "network", () -> network(ctx, errs));
            part(out, errs, "location", () -> location(ctx, fix, errs));
            part(out, errs, "bluetooth", () -> bluetooth(ctx, errs));
            part(out, errs, "audio", () -> audio(ctx, errs));
            part(out, errs, "display", () -> display(ctx, errs));
            part(out, errs, "battery_extra", () -> batteryExtra(ctx));
            part(out, errs, "usb", () -> usb(ctx));
            part(out, errs, "sensors", () -> sensors(ctx));
            part(out, errs, "notifications", () -> notifications(ctx, errs));
            part(out, errs, "clipboard", () -> clipboard(ctx, errs));
            part(out, errs, "accounts", () -> accounts(ctx, errs));
            part(out, errs, "sms", () -> sms(ctx, errs));
            part(out, errs, "calls", () -> calls(ctx, errs));
            final boolean wantFull = full;
            final Map<Integer, String[]> uidCache = new HashMap<>();
            part(out, errs, "apps_detail", () -> appsDetail(ctx, wantFull, errs));
            part(out, errs, "traffic", () -> traffic(ctx, wantFull, uidCache, errs));
            if (full) {
                part(out, errs, "power_use", () -> powerUse(ctx, uidCache, errs));
                part(out, errs, "contacts", () -> contacts(ctx, errs));
                part(out, errs, "calendar", () -> calendar(ctx, errs));
                part(out, errs, "media_store", () -> mediaStore(ctx, errs));
                part(out, errs, "cameras", () -> cameras(ctx, errs));
            }
        } catch (Throwable t) {
            err(errs, "fatal", short_(t));
        }
        if (errs.length() > 0) put(out, "errors", errs);
        System.out.println(out.toString());
        System.out.flush();
        System.exit(0);
    }

    static final class Fake extends ContextWrapper {
        Fake(Context base) { super(base); }
        @Override public String getPackageName() { return PKG; }
        @Override public String getOpPackageName() { return PKG; }
        @Override public Context getApplicationContext() { return this; }
        @Override public AttributionSource getAttributionSource() {
            return new AttributionSource.Builder(Process.myUid()).setPackageName(PKG).build();
        }
    }

    static Context shellContext() throws Exception {
        Class<?> at = Class.forName("android.app.ActivityThread");
        // Prefer ActivityThread.systemMain() so Android 13-15 and OEM builds
        // (such as Samsung One UI 7) initialize ConfigurationController and
        // resources managers cleanly before getSystemContext() runs.
        try {
            Method sm = at.getDeclaredMethod("systemMain");
            sm.setAccessible(true);
            thread = sm.invoke(null);
        } catch (Throwable t) {
            debug("systemMain: " + short_(t));
        }
        if (thread == null) {
            try {
                Field cur = at.getDeclaredField("sCurrentActivityThread");
                cur.setAccessible(true);
                thread = cur.get(null);
            } catch (Throwable ignored) { }
        }
        if (thread == null) {
            Constructor<?> c = at.getDeclaredConstructor();
            c.setAccessible(true);
            thread = c.newInstance();
            Field cur = at.getDeclaredField("sCurrentActivityThread");
            cur.setAccessible(true);
            cur.set(null, thread);
            Field sys = at.getDeclaredField("mSystemThread");
            sys.setAccessible(true);
            sys.setBoolean(thread, true);
        }
        try {
            Field cf = at.getDeclaredField("mConfigurationController");
            cf.setAccessible(true);
            if (cf.get(thread) == null) {
                Class<?> cc = Class.forName("android.app.ConfigurationController");
                for (Constructor<?> kc : cc.getDeclaredConstructors()) {
                    if (kc.getParameterTypes().length == 1 && kc.getParameterTypes()[0].isInstance(thread)) {
                        kc.setAccessible(true);
                        cf.set(thread, kc.newInstance(thread));
                        break;
                    }
                }
            }
        } catch (Throwable t) {
            debug("mConfigurationController: " + short_(t));
        }
        Method m = at.getDeclaredMethod("getSystemContext");
        m.setAccessible(true);
        Context base = (Context) m.invoke(thread);
        try {
            Context pkgCtx = base.createPackageContext(PKG, Context.CONTEXT_INCLUDE_CODE | Context.CONTEXT_IGNORE_SECURITY);
            if (pkgCtx != null) base = pkgCtx;
        } catch (Throwable t) {
            debug("createPackageContext: " + short_(t));
        }
        patchContextImpl(base);
        return new Fake(base);
    }

    /* SystemServiceRegistry hands managers the underlying ContextImpl rather
       than our outer ContextWrapper; make sure ContextImpl itself claims
       com.android.shell (uid 2000) instead of "android" (uid 1000). */
    static void patchContextImpl(Context base) {
        try {
            Context target = base;
            while (target instanceof ContextWrapper) {
                Context next = ((ContextWrapper) target).getBaseContext();
                if (next == null || next == target) break;
                target = next;
            }
            Class<?> ci = target.getClass();
            for (String fn : new String[]{"mBasePackageName", "mOpPackageName"}) {
                try {
                    Field f = ci.getDeclaredField(fn);
                    f.setAccessible(true);
                    f.set(target, PKG);
                } catch (Throwable ignored) { }
            }
            if (Build.VERSION.SDK_INT >= 31) {
                try {
                    Field f = ci.getDeclaredField("mAttributionSource");
                    f.setAccessible(true);
                    f.set(target, new AttributionSource.Builder(Process.myUid()).setPackageName(PKG).build());
                } catch (Throwable ignored) { }
            }
        } catch (Throwable t) {
            debug("patchContextImpl: " + short_(t));
        }
    }

    static void appIdentity(Context ctx) {
        try {
            Class<?> at = Class.forName("android.app.ActivityThread");
            Class<?> bind = Class.forName("android.app.ActivityThread$AppBindData");
            Constructor<?> bc = bind.getDeclaredConstructor();
            bc.setAccessible(true);
            Object data = bc.newInstance();
            ApplicationInfo ai = new ApplicationInfo();
            ai.packageName = PKG;
            ai.uid = Process.myUid();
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

    static void mainlineInit() {
        try {
            Method m = Class.forName("android.app.ActivityThread").getDeclaredMethod("initializeMainlineModules");
            m.setAccessible(true);
            m.invoke(null);
        } catch (Throwable t) {
            debug("mainlineInit: " + short_(t));
        }
    }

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

    static void debug(String s) { if (DEBUG) System.err.println(s); }

    static IBinder service(String name) throws Exception {
        return (IBinder) Class.forName("android.os.ServiceManager").getMethod("getService", String.class).invoke(null, name);
    }

    static Object asInterface(String stub, IBinder b) throws Exception {
        if (b == null) return null;
        return Class.forName(stub).getMethod("asInterface", IBinder.class).invoke(null, b);
    }

    static String sysprop(String... keys) {
        try {
            Method get = Class.forName("android.os.SystemProperties").getMethod("get", String.class, String.class);
            for (String k : keys) {
                String v = (String) get.invoke(null, k, "");
                if (v != null && !v.isEmpty()) return v;
            }
        } catch (Throwable ignored) { }
        return null;
    }

    /* External ContentProvider query, matching /system/bin/content so an
       unattached app_process can read content:// authorities cleanly. */
    interface CursorUse<T> { T use(Cursor c) throws Throwable; }

    static <T> T queryContent(Context ctx, String uriStr, String[] projection, String selection, String sortOrder, int limit, CursorUse<T> fn) throws Throwable {
        Uri uri = Uri.parse(uriStr);
        String auth = uri.getAuthority();
        Object am = Class.forName("android.app.ActivityManager").getMethod("getService").invoke(null);
        IBinder token = new Binder();
        Object holder = null;
        try {
            try {
                Method m = am.getClass().getMethod("getContentProviderExternal", String.class, int.class, IBinder.class, String.class);
                holder = m.invoke(am, auth, 0, token, "*cmd*");
            } catch (NoSuchMethodException e) {
                Method m = am.getClass().getMethod("getContentProviderExternal", String.class, int.class, IBinder.class);
                holder = m.invoke(am, auth, 0, token);
            }
            if (holder == null) throw new IllegalStateException("no provider for " + auth);
            Object provider = holder.getClass().getField("provider").get(holder);
            if (provider == null) throw new IllegalStateException("null provider for " + auth);

            Bundle qargs = new Bundle();
            if (selection != null) qargs.putString("android:query-arg-sql-selection", selection);
            if (sortOrder != null) qargs.putString("android:query-arg-sql-sort-order", sortOrder);
            if (limit > 0) qargs.putInt("android:query-arg-limit", limit);

            Cursor cur = invokeProviderQuery(ctx, provider, uri, projection, selection, sortOrder, qargs);
            try {
                return fn.use(cur);
            } finally {
                if (cur != null) try { cur.close(); } catch (Throwable ignored) { }
            }
        } finally {
            try {
                Method rm = am.getClass().getMethod("removeContentProviderExternalAsUser", String.class, IBinder.class, int.class);
                rm.invoke(am, auth, token, 0);
            } catch (Throwable t1) {
                try {
                    Method rm = am.getClass().getMethod("removeContentProviderExternal", String.class, IBinder.class);
                    rm.invoke(am, auth, token);
                } catch (Throwable ignored) { }
            }
        }
    }

    static Cursor invokeProviderQuery(Context ctx, Object provider, Uri uri, String[] projection, String selection, String sortOrder, Bundle qargs) throws Throwable {
        for (Method m : provider.getClass().getMethods()) {
            if (!"query".equals(m.getName())) continue;
            Class<?>[] p = m.getParameterTypes();
            // Android 12+ (API 31+): (AttributionSource, Uri, String[], Bundle, ICancellationSignal)
            if (p.length == 5 && p[0].getName().equals("android.content.AttributionSource") && p[1] == Uri.class && p[3] == Bundle.class) {
                return (Cursor) m.invoke(provider, ctx.getAttributionSource(), uri, projection, qargs, null);
            }
            // Android 11 (API 30): (String, String, Uri, String[], Bundle, ICancellationSignal)
            if (p.length == 6 && p[0] == String.class && p[1] == String.class && p[2] == Uri.class && p[4] == Bundle.class) {
                return (Cursor) m.invoke(provider, PKG, null, uri, projection, qargs, null);
            }
            // Android 8-10 (API 26-29): (String, Uri, String[], Bundle, ICancellationSignal)
            if (p.length == 5 && p[0] == String.class && p[1] == Uri.class && p[3] == Bundle.class) {
                return (Cursor) m.invoke(provider, PKG, uri, projection, qargs, null);
            }
            // Legacy SQL signature: (String, Uri, String[], String, String[], String, ICancellationSignal)
            if (p.length == 7 && p[0] == String.class && p[1] == Uri.class) {
                return (Cursor) m.invoke(provider, PKG, uri, projection, selection, null, sortOrder, null);
            }
        }
        throw new NoSuchMethodException("IContentProvider.query");
    }

    static String settingValue(Context ctx, String table, String key) {
        try {
            return queryContent(ctx, "content://settings/" + table, new String[]{"value"}, "name='" + key + "'", null, 1, c -> {
                if (c != null && c.moveToFirst()) return c.getString(0);
                return null;
            });
        } catch (Throwable ignored) {
            return null;
        }
    }

    /* 1. Device, OS, build, bootloader & OEM metadata. */
    static JSONObject device(Context ctx, JSONObject errs) {
        JSONObject o = new JSONObject();
        optErr(o, errs, "device.android_id", "android_id", () -> settingValue(ctx, "secure", Settings.Secure.ANDROID_ID));
        opt(o, "name", () -> {
            String n = settingValue(ctx, "global", Settings.Global.DEVICE_NAME);
            if (n == null || n.isEmpty()) n = settingValue(ctx, "secure", "bluetooth_name");
            return n;
        });
        put(o, "brand", str(Build.BRAND));
        put(o, "manufacturer", str(Build.MANUFACTURER));
        put(o, "model", str(Build.MODEL));
        put(o, "device", str(Build.DEVICE));
        put(o, "product", str(Build.PRODUCT));
        put(o, "hardware", str(Build.HARDWARE));
        put(o, "board", str(Build.BOARD));
        if (Build.VERSION.SDK_INT >= 31) {
            opt(o, "soc_manufacturer", () -> unknownNull(Build.SOC_MANUFACTURER));
            opt(o, "soc_model", () -> unknownNull(Build.SOC_MODEL));
        }
        if (Build.SUPPORTED_ABIS != null && Build.SUPPORTED_ABIS.length > 0) {
            put(o, "abis", new JSONArray(Arrays.asList(Build.SUPPORTED_ABIS)));
        }
        put(o, "release", str(Build.VERSION.RELEASE));
        put(o, "sdk", Build.VERSION.SDK_INT);
        put(o, "security_patch", str(Build.VERSION.SECURITY_PATCH));
        put(o, "build_id", str(Build.ID));
        put(o, "build_display", str(Build.DISPLAY));
        put(o, "fingerprint", str(Build.FINGERPRINT));
        opt(o, "baseband", () -> unknownNull(Build.getRadioVersion()));
        opt(o, "bootloader", () -> unknownNull(Build.BOOTLOADER));
        opt(o, "kernel", () -> System.getProperty("os.version"));
        opt(o, "oneui", () -> sysprop("ro.build.version.oneui", "ro.build.version.sep"));
        opt(o, "csc", () -> sysprop("ro.csc.sales_code", "ril.sales_code", "ro.boot.carrierid"));
        opt(o, "verified_boot", () -> sysprop("ro.boot.verifiedbootstate"));
        opt(o, "vbmeta_state", () -> sysprop("ro.boot.vbmeta.device_state"));
        opt(o, "encryption", () -> sysprop("ro.crypto.state"));
        opt(o, "knox_warranty", () -> sysprop("ro.boot.warranty_bit", "ro.boot.flash.locked"));
        opt(o, "timezone", () -> TimeZone.getDefault().getID());
        opt(o, "locale", () -> Locale.getDefault().toLanguageTag());
        put(o, "uptime_s", SystemClock.uptimeMillis() / 1000);
        put(o, "realtime_s", SystemClock.elapsedRealtime() / 1000);
        return o;
    }

    static String unknownNull(String s) {
        return s == null || s.isEmpty() || "unknown".equalsIgnoreCase(s) ? null : s;
    }

    /* 2. SIM cards, eSIM profiles & modem slots. */
    @SuppressWarnings("unchecked")
    static JSONArray sims(Context ctx, JSONObject errs) throws Exception {
        TelephonyManager tm = TelephonyManager.class.getConstructor(Context.class).newInstance(ctx);
        SubscriptionManager sm = SubscriptionManager.class.getConstructor(Context.class).newInstance(ctx);
        String eid = null;
        try {
            EuiccManager em = (EuiccManager) ctx.getSystemService(Context.EUICC_SERVICE);
            if (em != null && em.isEnabled()) eid = str(em.getEid());
        } catch (Throwable t) {
            err(errs, "sims.eid", short_(t));
        }

        JSONArray arr = new JSONArray();
        List<SubscriptionInfo> active = null;
        try { active = sm.getActiveSubscriptionInfoList(); } catch (Throwable t) { err(errs, "sims.active", short_(t)); }
        Set<Integer> activeIds = new HashSet<>();
        List<SubscriptionInfo> allSubs = new ArrayList<>();
        if (active != null) {
            for (SubscriptionInfo si : active) {
                activeIds.add(si.getSubscriptionId());
                allSubs.add(si);
            }
        }
        // Inactive / stored eSIM profiles if available on this device.
        for (String mname : new String[]{"getAvailableSubscriptionInfoList", "getAllSubscriptionInfoList"}) {
            try {
                Method m = SubscriptionManager.class.getDeclaredMethod(mname);
                m.setAccessible(true);
                List<SubscriptionInfo> extra = (List<SubscriptionInfo>) m.invoke(sm);
                if (extra != null) {
                    for (SubscriptionInfo si : extra) {
                        if (!activeIds.contains(si.getSubscriptionId())) {
                            activeIds.add(si.getSubscriptionId());
                            allSubs.add(si);
                        }
                    }
                    break;
                }
            } catch (Throwable ignored) { }
        }

        Set<Integer> liveSet = new HashSet<>();
        if (active != null) for (SubscriptionInfo si : active) liveSet.add(si.getSubscriptionId());

        int slots = 1;
        try { slots = Build.VERSION.SDK_INT >= 30 ? tm.getActiveModemCount() : tm.getPhoneCount(); } catch (Throwable ignored) { }
        boolean[] seen = new boolean[Math.max(slots, 1)];
        final String foundEid = eid;

        for (SubscriptionInfo si : allSubs) {
            int sub = si.getSubscriptionId(), slot = si.getSimSlotIndex();
            boolean isLive = liveSet.contains(sub);
            String pfx = "sims." + (slot >= 0 ? slot : ("sub" + sub));
            TelephonyManager t = tm.createForSubscriptionId(sub);
            JSONObject o = new JSONObject();
            put(o, "slot", slot);
            put(o, "sub_id", sub);
            put(o, "active", isLive);
            if (slot >= 0 && slot < seen.length) seen[slot] = true;
            opt(o, "carrier", () -> str(si.getCarrierName()));
            opt(o, "display_name", () -> str(si.getDisplayName()));
            if (Build.VERSION.SDK_INT >= 29) {
                opt(o, "carrier_id", () -> si.getCarrierId() >= 0 ? si.getCarrierId() : null);
                opt(o, "opportunistic", si::isOpportunistic);
            }
            opt(o, "sim_operator", t::getSimOperatorName);
            opt(o, "sim_mccmnc", t::getSimOperator);
            opt(o, "sim_country", t::getSimCountryIso);
            opt(o, "network_operator", t::getNetworkOperatorName);
            opt(o, "network_mccmnc", t::getNetworkOperator);
            opt(o, "network_country", t::getNetworkCountryIso);
            opt(o, "roaming", t::isNetworkRoaming);
            optErr(o, errs, pfx + ".data_type", "data_type", () -> netType(t.getDataNetworkType()));
            optErr(o, errs, pfx + ".voice_type", "voice_type", () -> netType(t.getVoiceNetworkType()));
            opt(o, "sim_state", () -> slot >= 0 ? simState(tm.getSimState(slot)) : simState(t.getSimState()));
            optErr(o, errs, pfx + ".imei", "imei", () -> slot >= 0 ? t.getImei(slot) : t.getImei());
            opt(o, "meid", () -> slot >= 0 ? t.getMeid(slot) : null);
            optErr(o, errs, pfx + ".number", "number", () -> {
                String n = null;
                if (Build.VERSION.SDK_INT >= 33) {
                    try { n = sm.getPhoneNumber(sub); } catch (Throwable e) { n = t.getLine1Number(); }
                } else {
                    n = t.getLine1Number();
                }
                return str(n);
            });
            optErr(o, errs, pfx + ".imsi", "imsi", t::getSubscriberId);
            optErr(o, errs, pfx + ".iccid", "iccid", () -> {
                String icc = str(si.getIccId());
                if (icc == null) icc = str(t.getSimSerialNumber());
                return icc;
            });
            opt(o, "embedded", si::isEmbedded);
            if (si.isEmbedded() && foundEid != null) put(o, "esim_eid", foundEid);
            opt(o, "call_state", () -> callState(Build.VERSION.SDK_INT >= 31 ? t.getCallStateForSubscription() : t.getCallState()));
            opt(o, "data_state", () -> dataState(t.getDataState()));
            opt(o, "voicemail", () -> str(t.getVoiceMailNumber()));
            opt(o, "signal", () -> signal(t.getSignalStrength()));
            optErr(o, errs, pfx + ".service", "service", () -> {
                ServiceState ss = t.getServiceState();
                if (ss == null) return null;
                addServiceExtras(o, ss);
                return serviceState(ss.getState());
            });
            arr.put(o);
        }
        for (int s = 0; s < seen.length; s++) {
            if (seen[s]) continue;
            final int slot = s;
            JSONObject o = new JSONObject();
            put(o, "slot", slot);
            put(o, "active", false);
            opt(o, "sim_state", () -> simState(tm.getSimState(slot)));
            optErr(o, errs, "sims." + slot + ".imei", "imei", () -> tm.getImei(slot));
            opt(o, "meid", () -> tm.getMeid(slot));
            if (foundEid != null && slot == seen.length - 1) put(o, "esim_eid", foundEid);
            if (o.length() > 2) arr.put(o);
        }
        return arr;
    }

    static void addServiceExtras(JSONObject o, ServiceState ss) {
        try {
            String raw = ss.toString();
            if (raw != null) {
                int i = raw.indexOf("nrState=");
                if (i >= 0) {
                    int j = i + 8, k = j;
                    while (k < raw.length() && ", }".indexOf(raw.charAt(k)) < 0) k++;
                    String nr = raw.substring(j, k);
                    if (!nr.isEmpty() && !"NONE".equals(nr)) put(o, "nr_state", nr);
                }
            }
        } catch (Throwable ignored) { }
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

    /* 3. Cell towers around the phone. */
    static JSONArray cells(Context ctx, JSONObject errs) throws Exception {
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
                opt(o, "bandwidth", () -> nz(id.getBandwidth()));
                if (Build.VERSION.SDK_INT >= 30) opt(o, "bands", () -> { int[] b = id.getBands(); return b.length == 0 ? null : new JSONArray(b); });
                opt(o, "operator", () -> str(id.getOperatorAlphaShort()));
                opt(o, "dbm", () -> nz(s.getRsrp())); opt(o, "rsrq", () -> nz(s.getRsrq()));
                opt(o, "snr", () -> nz(s.getRssnr())); opt(o, "ta", () -> nz(s.getTimingAdvance()));
                opt(o, "level", s::getLevel);
            } else if (Build.VERSION.SDK_INT >= 29 && ci instanceof CellInfoNr) {
                CellIdentityNr id = (CellIdentityNr) ((CellInfoNr) ci).getCellIdentity();
                CellSignalStrengthNr s = (CellSignalStrengthNr) ((CellInfoNr) ci).getCellSignalStrength();
                put(o, "type", "nr");
                opt(o, "mcc", id::getMccString); opt(o, "mnc", id::getMncString);
                opt(o, "tac", () -> nz(id.getTac())); opt(o, "ci", () -> id.getNci() == Long.MAX_VALUE ? null : id.getNci());
                opt(o, "pci", () -> nz(id.getPci())); opt(o, "arfcn", () -> nz(id.getNrarfcn()));
                if (Build.VERSION.SDK_INT >= 30) opt(o, "bands", () -> { int[] b = id.getBands(); return b.length == 0 ? null : new JSONArray(b); });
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
            } else if (Build.VERSION.SDK_INT >= 29 && ci instanceof CellInfoTdscdma) {
                CellIdentityTdscdma id = ((CellInfoTdscdma) ci).getCellIdentity();
                CellSignalStrengthTdscdma s = ((CellInfoTdscdma) ci).getCellSignalStrength();
                put(o, "type", "tdscdma");
                opt(o, "mcc", id::getMccString); opt(o, "mnc", id::getMncString);
                opt(o, "tac", () -> nz(id.getLac())); opt(o, "ci", () -> nz(id.getCid()));
                opt(o, "arfcn", () -> nz(id.getUarfcn()));
                opt(o, "dbm", () -> nz(s.getDbm())); opt(o, "level", s::getLevel);
            } else if (ci instanceof CellInfoCdma) {
                CellIdentityCdma id = ((CellInfoCdma) ci).getCellIdentity();
                CellSignalStrengthCdma s = ((CellInfoCdma) ci).getCellSignalStrength();
                put(o, "type", "cdma");
                opt(o, "tac", () -> nz(id.getNetworkId())); opt(o, "ci", () -> nz(id.getBasestationId()));
                opt(o, "pci", () -> nz(id.getSystemId()));
                opt(o, "dbm", () -> nz(s.getDbm())); opt(o, "level", s::getLevel);
            } else {
                put(o, "type", ci.getClass().getSimpleName().replace("CellInfo", "").toLowerCase());
            }
            arr.put(o);
        }
        return arr;
    }

    /* 4. Wi-Fi connection, DHCP, hotspot, nearby scan & saved networks. */
    @SuppressWarnings({"deprecation", "unchecked"})
    static JSONObject wifi(Context ctx, JSONObject errs) throws Exception {
        Object iwm = asInterface("android.net.wifi.IWifiManager$Stub", service("wifi"));
        WifiManager wm = null;
        if (iwm != null) {
            for (Constructor<?> c : WifiManager.class.getDeclaredConstructors()) {
                Class<?>[] p = c.getParameterTypes();
                if (p.length >= 2 && p[0] == Context.class && p[1].isInstance(iwm)) {
                    c.setAccessible(true);
                    wm = (WifiManager) (p.length == 2 ? c.newInstance(ctx, iwm)
                            : p.length == 3 && p[2] == Looper.class ? c.newInstance(ctx, iwm, Looper.getMainLooper()) : null);
                    if (wm != null) break;
                }
            }
        }
        if (wm == null) wm = (WifiManager) ctx.getSystemService(Context.WIFI_SERVICE);
        if (wm == null) return null;

        JSONObject o = new JSONObject();
        final WifiManager w = wm;
        opt(o, "enabled", w::isWifiEnabled);
        opt(o, "hotspot", () -> {
            Method m = WifiManager.class.getDeclaredMethod("getWifiApState");
            m.setAccessible(true);
            int st = (Integer) m.invoke(w);
            return st == 13 ? "on" : st == 11 ? "off" : st == 12 ? "starting" : null;
        });

        try {
            WifiInfo wi = w.getConnectionInfo();
            if (wi != null && wi.getNetworkId() != -1) {
                opt(o, "ssid", () -> unquoteSSID(wi.getSSID()));
                opt(o, "bssid", () -> validMac(wi.getBSSID()));
                opt(o, "mac", () -> validMac(wi.getMacAddress()));
                opt(o, "ip", () -> ipv4Int(wi.getIpAddress()));
                opt(o, "hidden", wi::getHiddenSSID);
                opt(o, "rssi", wi::getRssi);
                opt(o, "link_mbps", () -> wi.getLinkSpeed() > 0 ? wi.getLinkSpeed() : null);
                if (Build.VERSION.SDK_INT >= 29) {
                    opt(o, "tx_mbps", () -> wi.getTxLinkSpeedMbps() > 0 ? wi.getTxLinkSpeedMbps() : null);
                    opt(o, "rx_mbps", () -> wi.getRxLinkSpeedMbps() > 0 ? wi.getRxLinkSpeedMbps() : null);
                }
                opt(o, "mhz", () -> wi.getFrequency() > 0 ? wi.getFrequency() : null);
                if (Build.VERSION.SDK_INT >= 30) opt(o, "standard", () -> wifiStandard(wi.getWifiStandard()));
                if (Build.VERSION.SDK_INT >= 31) opt(o, "security", () -> wifiSecurity(wi.getCurrentSecurityType()));
            }
        } catch (Throwable t) {
            err(errs, "wifi.info", short_(t));
        }

        try {
            DhcpInfo d = w.getDhcpInfo();
            if (d != null && (d.gateway != 0 || d.ipAddress != 0)) {
                opt(o, "gateway", () -> ipv4Int(d.gateway));
                opt(o, "netmask", () -> ipv4Int(d.netmask));
                opt(o, "dhcp_server", () -> ipv4Int(d.serverAddress));
                if (d.leaseDuration > 0) put(o, "lease_sec", d.leaseDuration);
                JSONArray dns = new JSONArray();
                String d1 = ipv4Int(d.dns1), d2 = ipv4Int(d.dns2);
                if (d1 != null) dns.put(d1);
                if (d2 != null) dns.put(d2);
                if (dns.length() > 0) put(o, "dns", dns);
            }
        } catch (Throwable ignored) { }

        // Nearby Wi-Fi scan results cached by the system.
        try {
            List<ScanResult> scan = w.getScanResults();
            if (scan != null) {
                put(o, "scan_count", scan.size());
                List<ScanResult> copy = new ArrayList<>(scan);
                Collections.sort(copy, (a, b) -> Integer.compare(b.level, a.level));
                JSONArray sarr = new JSONArray();
                long nowUs = SystemClock.elapsedRealtime() * 1000L;
                for (int i = 0; i < Math.min(copy.size(), 30); i++) {
                    ScanResult sr = copy.get(i);
                    JSONObject so = new JSONObject();
                    put(so, "ssid", str(sr.SSID));
                    put(so, "bssid", validMac(sr.BSSID));
                    put(so, "rssi", sr.level);
                    if (sr.frequency > 0) put(so, "mhz", sr.frequency);
                    put(so, "width_mhz", scanWidthMhz(sr.channelWidth));
                    if (Build.VERSION.SDK_INT >= 30) opt(so, "standard", () -> wifiStandard(sr.getWifiStandard()));
                    put(so, "security", scanCaps(sr.capabilities));
                    if (sr.timestamp > 0 && nowUs >= sr.timestamp) put(so, "age_s", (nowUs - sr.timestamp) / 1_000_000L);
                    sarr.put(so);
                }
                if (sarr.length() > 0) put(o, "scan", sarr);
            }
        } catch (Throwable t) {
            err(errs, "wifi.scan", short_(t));
        }

        // Saved Wi-Fi configurations.
        try {
            List<WifiConfiguration> cfgs = null;
            try {
                Method pm = WifiManager.class.getDeclaredMethod("getPrivilegedConfiguredNetworks");
                pm.setAccessible(true);
                cfgs = (List<WifiConfiguration>) pm.invoke(w);
            } catch (Throwable ignored) { }
            if (cfgs == null) cfgs = w.getConfiguredNetworks();
            if (cfgs != null) {
                put(o, "saved_count", cfgs.size());
                JSONArray saved = new JSONArray();
                Set<String> seenSsid = new HashSet<>();
                for (WifiConfiguration cfg : cfgs) {
                    if (saved.length() >= 50) break;
                    String s = unquoteSSID(cfg.SSID);
                    if (s == null || !seenSsid.add(s)) continue;
                    JSONObject co = new JSONObject();
                    put(co, "ssid", s);
                    if (cfg.allowedKeyManagement != null) {
                        String sec = cfg.allowedKeyManagement.get(WifiConfiguration.KeyMgmt.SAE) ? "wpa3"
                                : cfg.allowedKeyManagement.get(WifiConfiguration.KeyMgmt.WPA_PSK) ? "wpa2"
                                : cfg.allowedKeyManagement.get(WifiConfiguration.KeyMgmt.WPA_EAP) ? "eap"
                                : cfg.allowedKeyManagement.get(WifiConfiguration.KeyMgmt.OWE) ? "owe"
                                : cfg.allowedKeyManagement.get(WifiConfiguration.KeyMgmt.NONE) ? "open" : null;
                        put(co, "security", sec);
                    }
                    saved.put(co);
                }
                if (saved.length() > 0) put(o, "saved", saved);
            }
        } catch (Throwable t) {
            err(errs, "wifi.saved", short_(t));
        }
        return o;
    }

    static String unquoteSSID(String s) {
        if (s == null || s.isEmpty() || s.equals(WifiManager.UNKNOWN_SSID)) return null;
        return s.length() > 1 && s.startsWith("\"") && s.endsWith("\"") ? s.substring(1, s.length() - 1) : s;
    }

    static String validMac(String m) {
        return m == null || m.isEmpty() || "02:00:00:00:00:00".equals(m) || "00:00:00:00:00:00".equals(m) ? null : m;
    }

    static String ipv4Int(int ip) {
        if (ip == 0) return null;
        return (ip & 0xff) + "." + ((ip >> 8) & 0xff) + "." + ((ip >> 16) & 0xff) + "." + ((ip >> 24) & 0xff);
    }

    /* 5. Active networks, interfaces, DNS, routes, private DNS, proxy & VPN. */
    static JSONObject network(Context ctx, JSONObject errs) throws Exception {
        ConnectivityManager cm = null;
        try {
            Object icm = asInterface("android.net.IConnectivityManager$Stub", service("connectivity"));
            if (icm != null) {
                for (Constructor<?> c : ConnectivityManager.class.getDeclaredConstructors()) {
                    Class<?>[] p = c.getParameterTypes();
                    if (p.length == 2 && p[0] == Context.class && p[1].isInstance(icm)) {
                        c.setAccessible(true);
                        cm = (ConnectivityManager) c.newInstance(ctx, icm);
                        break;
                    }
                }
            }
        } catch (Throwable ignored) { }
        if (cm == null) {
            try { cm = (ConnectivityManager) ctx.getSystemService(Context.CONNECTIVITY_SERVICE); } catch (Throwable ignored) { }
        }
        JSONObject o = new JSONObject();
        opt(o, "default_data_sub", () -> validSub(SubscriptionManager.getDefaultDataSubscriptionId()));
        opt(o, "default_voice_sub", () -> validSub(SubscriptionManager.getDefaultVoiceSubscriptionId()));
        opt(o, "default_sms_sub", () -> validSub(SubscriptionManager.getDefaultSmsSubscriptionId()));
        opt(o, "private_dns_mode", () -> settingValue(ctx, "global", "private_dns_mode"));

        if (cm == null) return o;
        final ConnectivityManager c = cm;
        Network active = null;
        try { active = c.getActiveNetwork(); } catch (Throwable t) { err(errs, "network.active", short_(t)); }
        if (active != null) {
            LinkProperties alp = c.getLinkProperties(active);
            NetworkCapabilities anc = c.getNetworkCapabilities(active);
            if (alp != null) {
                put(o, "active_iface", alp.getInterfaceName());
                if (Build.VERSION.SDK_INT >= 28) {
                    if (alp.isPrivateDnsActive() && alp.getPrivateDnsServerName() != null) {
                        put(o, "private_dns_host", alp.getPrivateDnsServerName());
                    }
                }
                ProxyInfo px = alp.getHttpProxy();
                if (px != null && px.getHost() != null) put(o, "proxy", px.getHost() + ":" + px.getPort());
            }
            if (anc != null) {
                put(o, "active_transports", transports(anc));
                put(o, "validated", anc.hasCapability(NetworkCapabilities.NET_CAPABILITY_VALIDATED));
                put(o, "metered", !anc.hasCapability(NetworkCapabilities.NET_CAPABILITY_NOT_METERED));
            }
        }

        boolean vpn = false;
        JSONArray links = new JSONArray();
        try {
            Network[] nets = c.getAllNetworks();
            if (nets != null) {
                for (Network n : nets) {
                    if (links.length() >= 12) break;
                    LinkProperties lp = c.getLinkProperties(n);
                    NetworkCapabilities nc = c.getNetworkCapabilities(n);
                    JSONObject lo = new JSONObject();
                    if (lp != null) {
                        put(lo, "iface", lp.getInterfaceName());
                        JSONArray addrs = new JSONArray();
                        for (LinkAddress la : lp.getLinkAddresses()) addrs.put(la.toString());
                        if (addrs.length() > 0) put(lo, "addrs", addrs);
                        for (RouteInfo r : lp.getRoutes()) {
                            if (r.isDefaultRoute() && r.getGateway() != null && !r.getGateway().isAnyLocalAddress()) {
                                put(lo, "gateway", r.getGateway().getHostAddress());
                                break;
                            }
                        }
                        JSONArray dns = new JSONArray();
                        for (InetAddress d : lp.getDnsServers()) dns.put(d.getHostAddress());
                        if (dns.length() > 0) put(lo, "dns", dns);
                        put(lo, "domains", str(lp.getDomains()));
                        if (Build.VERSION.SDK_INT >= 29 && lp.getMtu() > 0) put(lo, "mtu", lp.getMtu());
                    }
                    if (nc != null) {
                        if (nc.hasTransport(NetworkCapabilities.TRANSPORT_VPN)) vpn = true;
                        put(lo, "transports", transports(nc));
                        put(lo, "validated", nc.hasCapability(NetworkCapabilities.NET_CAPABILITY_VALIDATED));
                        put(lo, "metered", !nc.hasCapability(NetworkCapabilities.NET_CAPABILITY_NOT_METERED));
                        if (Build.VERSION.SDK_INT >= 28) put(lo, "roaming", !nc.hasCapability(NetworkCapabilities.NET_CAPABILITY_NOT_ROAMING));
                        if (nc.getLinkDownstreamBandwidthKbps() > 0) put(lo, "down_kbps", nc.getLinkDownstreamBandwidthKbps());
                        if (nc.getLinkUpstreamBandwidthKbps() > 0) put(lo, "up_kbps", nc.getLinkUpstreamBandwidthKbps());
                    }
                    if (lo.length() > 0) links.put(lo);
                }
            }
        } catch (Throwable t) {
            err(errs, "network.links", short_(t));
        }
        put(o, "vpn_active", vpn);
        if (links.length() > 0) put(o, "links", links);
        return o;
    }

    static Integer validSub(int id) {
        return id == SubscriptionManager.INVALID_SUBSCRIPTION_ID ? null : id;
    }

    static JSONArray transports(NetworkCapabilities nc) {
        JSONArray a = new JSONArray();
        if (nc.hasTransport(NetworkCapabilities.TRANSPORT_WIFI)) a.put("wifi");
        if (nc.hasTransport(NetworkCapabilities.TRANSPORT_CELLULAR)) a.put("cellular");
        if (nc.hasTransport(NetworkCapabilities.TRANSPORT_VPN)) a.put("vpn");
        if (nc.hasTransport(NetworkCapabilities.TRANSPORT_BLUETOOTH)) a.put("bluetooth");
        if (nc.hasTransport(NetworkCapabilities.TRANSPORT_ETHERNET)) a.put("ethernet");
        if (Build.VERSION.SDK_INT >= 31 && nc.hasTransport(NetworkCapabilities.TRANSPORT_USB)) a.put("usb");
        return a;
    }

    /* 6. Location & GNSS hardware. */
    static JSONObject location(Context ctx, int fix, JSONObject errs) throws Exception {
        Object ilm = asInterface("android.location.ILocationManager$Stub", service("location"));
        LocationManager lm = null;
        if (ilm != null) {
            for (Constructor<?> k : LocationManager.class.getDeclaredConstructors()) {
                Class<?>[] p = k.getParameterTypes();
                if (p.length == 2 && p[0] == Context.class) {
                    k.setAccessible(true);
                    lm = (LocationManager) k.newInstance(ctx, ilm);
                    break;
                }
            }
        }
        if (lm == null) lm = (LocationManager) ctx.getSystemService(Context.LOCATION_SERVICE);
        if (lm == null) return null;

        JSONObject o = new JSONObject();
        final LocationManager lmf = lm;
        if (Build.VERSION.SDK_INT >= 28) {
            opt(o, "enabled", lmf::isLocationEnabled);
            opt(o, "gnss_model", () -> str(lmf.getGnssHardwareModelName()));
            opt(o, "gnss_year", () -> lmf.getGnssYearOfHardware() > 0 ? lmf.getGnssYearOfHardware() : null);
        }
        opt(o, "providers", () -> {
            List<String> ps = lmf.getProviders(true);
            return ps == null || ps.isEmpty() ? null : new JSONArray(ps);
        });

        JSONArray last = new JSONArray();
        Location best = null;
        for (String p : new String[]{"gps", "network", "fused", "passive"}) {
            try {
                Location l = lm.getLastKnownLocation(p);
                if (l == null) continue;
                last.put(loc(l, false));
                if (best == null || l.getTime() > best.getTime()) best = l;
            } catch (Throwable t) {
                // Record SecurityException so S25 permission denials show up clearly.
                if (t instanceof SecurityException || (t.getCause() instanceof SecurityException)) {
                    err(errs, "location." + p, short_(t));
                }
            }
        }
        if (last.length() > 0) put(o, "last", last);
        if (fix > 0) {
            Location fresh = freshFix(lm, fix, errs);
            if (fresh != null) { put(o, "fix", loc(fresh, true)); best = fresh; }
        }
        if (best != null) put(o, "best", loc(best, best.getElapsedRealtimeNanos() > 0 && fix > 0));
        return o;
    }

    static Location freshFix(LocationManager lm, int seconds, JSONObject errs) {
        List<String> on = new ArrayList<>();
        for (String p : new String[]{"gps", "fused", "network"}) {
            try { if (lm.getAllProviders().contains(p) && lm.isProviderEnabled(p)) on.add(p); } catch (Throwable ignored) { }
        }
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
                java.util.function.Consumer<Location> answer = l -> { got[k] = l; done.countDown(); };
                if (Build.VERSION.SDK_INT >= 31) {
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
            } catch (Throwable t) { err(errs, "location.fix." + p, short_(t)); done.countDown(); }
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

    /* 7. Bluetooth adapter & paired/connected devices (including headset battery). */
    static JSONObject bluetooth(Context ctx, JSONObject errs) {
        BluetoothAdapter ba = null;
        try {
            BluetoothManager bm = (BluetoothManager) ctx.getSystemService(Context.BLUETOOTH_SERVICE);
            if (bm != null) ba = bm.getAdapter();
        } catch (Throwable ignored) { }
        if (ba == null) try { ba = BluetoothAdapter.getDefaultAdapter(); } catch (Throwable ignored) { }
        if (ba == null) return null;

        final BluetoothAdapter a = ba;
        JSONObject o = new JSONObject();
        opt(o, "enabled", a::isEnabled);
        opt(o, "state", () -> btState(a.getState()));
        optErr(o, errs, "bluetooth.name", "name", () -> str(a.getName()));
        optErr(o, errs, "bluetooth.address", "address", () -> validMac(a.getAddress()));

        try {
            Set<BluetoothDevice> bonded = a.getBondedDevices();
            if (bonded != null) {
                put(o, "bonded_count", bonded.size());
                int connectedCount = 0;
                JSONArray devs = new JSONArray();
                Method isConn = null, getBatt = null;
                try { isConn = BluetoothDevice.class.getDeclaredMethod("isConnected"); isConn.setAccessible(true); } catch (Throwable ignored) { }
                try { getBatt = BluetoothDevice.class.getDeclaredMethod("getBatteryLevel"); getBatt.setAccessible(true); } catch (Throwable ignored) { }
                for (BluetoothDevice d : bonded) {
                    if (devs.length() >= 40) break;
                    JSONObject item = new JSONObject();
                    opt(item, "name", () -> str(d.getName()));
                    if (Build.VERSION.SDK_INT >= 30) opt(item, "alias", () -> str(d.getAlias()));
                    opt(item, "address", () -> validMac(d.getAddress()));
                    opt(item, "type", () -> btType(d.getType()));
                    opt(item, "class", () -> {
                        BluetoothClass bc = d.getBluetoothClass();
                        return bc == null ? null : btMajorClass(bc.getMajorDeviceClass());
                    });
                    if (isConn != null) {
                        try {
                            boolean c = (Boolean) isConn.invoke(d);
                            put(item, "connected", c);
                            if (c) connectedCount++;
                        } catch (Throwable ignored) { }
                    }
                    if (getBatt != null) {
                        try {
                            int b = (Integer) getBatt.invoke(d);
                            if (b >= 0 && b <= 100) put(item, "battery", b);
                        } catch (Throwable ignored) { }
                    }
                    devs.put(item);
                }
                put(o, "connected_count", connectedCount);
                if (devs.length() > 0) put(o, "devices", devs);
            }
        } catch (Throwable t) {
            err(errs, "bluetooth.bonded", short_(t));
        }
        return o;
    }

    /* 8. Audio streams, connected outputs/inputs & active media sessions. */
    @SuppressWarnings("unchecked")
    static JSONObject audio(Context ctx, JSONObject errs) {
        AudioManager am = (AudioManager) ctx.getSystemService(Context.AUDIO_SERVICE);
        if (am == null) return null;
        JSONObject o = new JSONObject();
        opt(o, "mode", () -> audioMode(am.getMode()));
        opt(o, "ringer", () -> am.getRingerMode() == AudioManager.RINGER_MODE_SILENT ? "silent"
                : am.getRingerMode() == AudioManager.RINGER_MODE_VIBRATE ? "vibrate" : "normal");
        opt(o, "music_active", am::isMusicActive);
        opt(o, "speakerphone", am::isSpeakerphoneOn);
        opt(o, "mic_muted", am::isMicrophoneMute);

        JSONObject vols = new JSONObject();
        int[] streams = {AudioManager.STREAM_MUSIC, AudioManager.STREAM_RING, AudioManager.STREAM_NOTIFICATION,
                AudioManager.STREAM_ALARM, AudioManager.STREAM_VOICE_CALL, AudioManager.STREAM_SYSTEM};
        String[] snames = {"music", "ring", "notification", "alarm", "voice_call", "system"};
        for (int i = 0; i < streams.length; i++) {
            try {
                int max = am.getStreamMaxVolume(streams[i]);
                int cur = am.getStreamVolume(streams[i]);
                if (max > 0) put(vols, snames[i], Math.round(cur * 100f / max));
            } catch (Throwable ignored) { }
        }
        if (vols.length() > 0) put(o, "volumes", vols);

        try {
            Set<String> outs = new LinkedHashSet<>(), ins = new LinkedHashSet<>();
            for (AudioDeviceInfo d : am.getDevices(AudioManager.GET_DEVICES_ALL)) {
                String kind = audioDeviceType(d.getType());
                CharSequence pn = d.getProductName();
                String label = pn != null && pn.length() > 0 && !pn.toString().equalsIgnoreCase(Build.MODEL)
                        ? kind + ":" + pn : kind;
                if (d.isSink()) outs.add(label);
                if (d.isSource()) ins.add(label);
            }
            if (!outs.isEmpty()) put(o, "outputs", new JSONArray(outs));
            if (!ins.isEmpty()) put(o, "inputs", new JSONArray(ins));
        } catch (Throwable ignored) { }

        // Active media sessions via ISessionManager binder.
        try {
            Object ism = asInterface("android.media.session.ISessionManager$Stub", service("media_session"));
            if (ism != null) {
                List<IBinder> tokens = null;
                for (Method m : ism.getClass().getMethods()) {
                    if ("getSessions".equals(m.getName()) && m.getParameterTypes().length == 2) {
                        tokens = (List<IBinder>) m.invoke(ism, null, 0);
                        break;
                    }
                }
                if (tokens != null && !tokens.isEmpty()) {
                    JSONArray media = new JSONArray();
                    Constructor<?> mcc = null;
                    for (Constructor<?> c : MediaController.class.getDeclaredConstructors()) {
                        if (c.getParameterTypes().length == 2 && c.getParameterTypes()[0] == Context.class) {
                            c.setAccessible(true);
                            mcc = c;
                            break;
                        }
                    }
                    if (mcc != null) {
                        for (IBinder b : tokens) {
                            if (media.length() >= 8) break;
                            Object ctrlBinder = asInterface("android.media.session.ISessionController$Stub", b);
                            if (ctrlBinder == null) continue;
                            MediaController mc = (MediaController) mcc.newInstance(ctx, ctrlBinder);
                            JSONObject mo = new JSONObject();
                            put(mo, "pkg", mc.getPackageName());
                            PlaybackState ps = mc.getPlaybackState();
                            if (ps != null) put(mo, "state", playbackState(ps.getState()));
                            MediaMetadata md = mc.getMetadata();
                            if (md != null) {
                                put(mo, "title", str(md.getText(MediaMetadata.METADATA_KEY_TITLE)));
                                put(mo, "artist", str(md.getText(MediaMetadata.METADATA_KEY_ARTIST)));
                                put(mo, "album", str(md.getText(MediaMetadata.METADATA_KEY_ALBUM)));
                            }
                            media.put(mo);
                        }
                    }
                    if (media.length() > 0) put(o, "media", media);
                }
            }
        } catch (Throwable t) {
            err(errs, "audio.media", short_(t));
        }
        return o;
    }

    /* 9. Display, lockscreen/keyguard, power/thermal headroom, NFC & next alarm. */
    static JSONObject display(Context ctx, JSONObject errs) {
        JSONObject o = new JSONObject();
        try {
            DisplayManager dm = (DisplayManager) ctx.getSystemService(Context.DISPLAY_SERVICE);
            Display d = dm != null ? dm.getDisplay(Display.DEFAULT_DISPLAY) : null;
            if (d != null) {
                Display.Mode mode = d.getMode();
                if (mode != null) {
                    put(o, "width", mode.getPhysicalWidth());
                    put(o, "height", mode.getPhysicalHeight());
                    put(o, "fps", round1(mode.getRefreshRate()));
                }
                float maxFps = 0;
                Display.Mode[] modes = d.getSupportedModes();
                if (modes != null) for (Display.Mode m : modes) if (m.getRefreshRate() > maxFps) maxFps = m.getRefreshRate();
                if (maxFps > 0) put(o, "max_fps", round1(maxFps));
                DisplayMetrics metrics = new DisplayMetrics();
                d.getRealMetrics(metrics);
                if (metrics.densityDpi > 0) put(o, "dpi", metrics.densityDpi);
                put(o, "rotation", d.getRotation() * 90);
                put(o, "state", displayState(d.getState()));
                Display.HdrCapabilities hdr = d.getHdrCapabilities();
                if (hdr != null && hdr.getSupportedHdrTypes() != null && hdr.getSupportedHdrTypes().length > 0) {
                    JSONArray ha = new JSONArray();
                    for (int ht : hdr.getSupportedHdrTypes()) {
                        ha.put(ht == 1 ? "dolby-vision" : ht == 2 ? "hdr10" : ht == 3 ? "hlg" : ht == 4 ? "hdr10+" : ("hdr-" + ht));
                    }
                    put(o, "hdr", ha);
                }
            }
        } catch (Throwable t) { err(errs, "display.info", short_(t)); }

        try {
            KeyguardManager km = (KeyguardManager) ctx.getSystemService(Context.KEYGUARD_SERVICE);
            if (km != null) {
                put(o, "locked", km.isKeyguardLocked());
                put(o, "device_locked", km.isDeviceLocked());
                put(o, "device_secure", km.isDeviceSecure());
            }
        } catch (Throwable ignored) { }

        try {
            PowerManager pm = (PowerManager) ctx.getSystemService(Context.POWER_SERVICE);
            if (pm != null) {
                put(o, "interactive", pm.isInteractive());
                if (Build.VERSION.SDK_INT >= 30) {
                    float th = pm.getThermalHeadroom(0);
                    if (!Float.isNaN(th) && th > 0) put(o, "thermal_headroom", Math.round(th * 100.0) / 100.0);
                }
            }
        } catch (Throwable ignored) { }

        try {
            AlarmManager alm = (AlarmManager) ctx.getSystemService(Context.ALARM_SERVICE);
            AlarmManager.AlarmClockInfo ac = alm != null ? alm.getNextAlarmClock() : null;
            if (ac != null) {
                put(o, "next_alarm_at", ac.getTriggerTime() / 1000);
                PendingIntent pi = ac.getShowIntent();
                if (pi != null) put(o, "next_alarm_pkg", pi.getCreatorPackage());
            }
        } catch (Throwable ignored) { }

        try {
            NfcManager nm = (NfcManager) ctx.getSystemService(Context.NFC_SERVICE);
            NfcAdapter na = nm != null ? nm.getDefaultAdapter() : null;
            if (na != null) put(o, "nfc", na.isEnabled());
        } catch (Throwable ignored) { }
        return o;
    }

    /* 10. BatteryManager live counters. */
    static JSONObject batteryExtra(Context ctx) {
        BatteryManager bm = (BatteryManager) ctx.getSystemService(Context.BATTERY_SERVICE);
        if (bm == null) return null;
        JSONObject o = new JSONObject();
        int cap = bm.getIntProperty(BatteryManager.BATTERY_PROPERTY_CAPACITY);
        if (cap >= 0 && cap <= 100) put(o, "capacity_pct", cap);
        int chg = bm.getIntProperty(BatteryManager.BATTERY_PROPERTY_CHARGE_COUNTER);
        if (chg > 0 && chg != Integer.MIN_VALUE) put(o, "charge_uah", chg);
        int cur = bm.getIntProperty(BatteryManager.BATTERY_PROPERTY_CURRENT_NOW);
        if (cur != Integer.MIN_VALUE && cur != 0) put(o, "current_now_ua", cur);
        int avg = bm.getIntProperty(BatteryManager.BATTERY_PROPERTY_CURRENT_AVERAGE);
        if (avg != Integer.MIN_VALUE && avg != 0) put(o, "current_avg_ua", avg);
        long en = bm.getLongProperty(BatteryManager.BATTERY_PROPERTY_ENERGY_COUNTER);
        if (en > 0 && en != Long.MIN_VALUE) put(o, "energy_nwh", en);
        int st = bm.getIntProperty(BatteryManager.BATTERY_PROPERTY_STATUS);
        if (st > 0) put(o, "charging_status", batteryStatus(st));
        return o.length() == 0 ? null : o;
    }

    /* 11. USB state & attached OTG devices. */
    static JSONObject usb(Context ctx) {
        JSONObject o = new JSONObject();
        opt(o, "state", () -> sysprop("sys.usb.state"));
        opt(o, "config", () -> sysprop("persist.sys.usb.config"));
        try {
            UsbManager um = (UsbManager) ctx.getSystemService(Context.USB_SERVICE);
            if (um != null) {
                HashMap<String, UsbDevice> map = um.getDeviceList();
                if (map != null && !map.isEmpty()) {
                    JSONArray arr = new JSONArray();
                    for (UsbDevice d : map.values()) {
                        if (arr.length() >= 12) break;
                        JSONObject item = new JSONObject();
                        put(item, "name", d.getDeviceName());
                        put(item, "vendor_id", d.getVendorId());
                        put(item, "product_id", d.getProductId());
                        put(item, "product", str(d.getProductName()));
                        arr.put(item);
                    }
                    put(o, "devices", arr);
                }
            }
        } catch (Throwable ignored) { }
        return o.length() == 0 ? null : o;
    }

    /* 12. Hardware sensors & 200ms ambient/step snapshot. */
    static JSONObject sensors(Context ctx) {
        SensorManager sm = (SensorManager) ctx.getSystemService(Context.SENSOR_SERVICE);
        if (sm == null) return null;
        List<Sensor> list = sm.getSensorList(Sensor.TYPE_ALL);
        JSONObject o = new JSONObject();
        put(o, "count", list != null ? list.size() : 0);
        if (list != null && !list.isEmpty()) {
            Set<String> types = new LinkedHashSet<>();
            for (Sensor s : list) {
                if (types.size() >= 32) break;
                String t = s.getStringType();
                if (t != null) types.add(t.startsWith("android.sensor.") ? t.substring(15) : t);
            }
            put(o, "types", new JSONArray(types));
        }

        int[] watch = {Sensor.TYPE_STEP_COUNTER, Sensor.TYPE_LIGHT, Sensor.TYPE_PRESSURE,
                Sensor.TYPE_AMBIENT_TEMPERATURE, Sensor.TYPE_RELATIVE_HUMIDITY};
        String[] keys = {"steps", "light_lux", "pressure_hpa", "ambient_c", "humidity_pct"};
        List<Sensor> active = new ArrayList<>();
        Map<Integer, String> keyMap = new HashMap<>();
        for (int i = 0; i < watch.length; i++) {
            Sensor s = sm.getDefaultSensor(watch[i]);
            if (s != null) {
                active.add(s);
                keyMap.put(watch[i], keys[i]);
            }
        }
        if (!active.isEmpty()) {
            final CountDownLatch latch = new CountDownLatch(active.size());
            final Map<String, Float> vals = Collections.synchronizedMap(new HashMap<>());
            HandlerThread ht = new HandlerThread("sens");
            ht.start();
            Handler h = new Handler(ht.getLooper());
            SensorEventListener sel = new SensorEventListener() {
                public void onSensorChanged(SensorEvent ev) {
                    if (ev != null && ev.sensor != null && ev.values != null && ev.values.length > 0) {
                        String k = keyMap.get(ev.sensor.getType());
                        if (k != null && vals.putIfAbsent(k, ev.values[0]) == null) latch.countDown();
                    }
                }
                public void onAccuracyChanged(Sensor s, int a) { }
            };
            for (Sensor s : active) {
                try { sm.registerListener(sel, s, SensorManager.SENSOR_DELAY_FASTEST, h); } catch (Throwable ignored) { latch.countDown(); }
            }
            try { latch.await(220, TimeUnit.MILLISECONDS); } catch (InterruptedException ignored) { }
            try { sm.unregisterListener(sel); } catch (Throwable ignored) { }
            ht.quitSafely();
            for (Map.Entry<String, Float> e : vals.entrySet()) {
                if ("steps".equals(e.getKey())) put(o, e.getKey(), Math.round(e.getValue()));
                else put(o, e.getKey(), round1(e.getValue()));
            }
        }
        return o;
    }

    /* 13. Active notifications & Do Not Disturb (Zen) mode. */
    static JSONObject notifications(Context ctx, JSONObject errs) throws Exception {
        Object inm = asInterface("android.app.INotificationManager$Stub", service("notification"));
        if (inm == null) return null;
        JSONObject o = new JSONObject();
        opt(o, "zen", () -> {
            int z = (Integer) inm.getClass().getMethod("getZenMode").invoke(inm);
            return z == 0 ? "off" : z == 1 ? "priority" : z == 2 ? "none" : z == 3 ? "alarms" : String.valueOf(z);
        });

        StatusBarNotification[] sbns = null;
        Throwable lastErr = null;
        try {
            for (Method m : inm.getClass().getMethods()) {
                String n = m.getName();
                Class<?>[] p = m.getParameterTypes();
                if ("getActiveNotificationsWithAttribution".equals(n) && p.length == 2 && p[0] == String.class && p[1] == String.class) {
                    Object res = m.invoke(inm, PKG, null);
                    if (res instanceof StatusBarNotification[]) sbns = (StatusBarNotification[]) res;
                    break;
                }
                if ("getActiveNotifications".equals(n) && p.length == 1 && p[0] == String.class) {
                    Object res = m.invoke(inm, PKG);
                    if (res instanceof StatusBarNotification[]) sbns = (StatusBarNotification[]) res;
                }
            }
            // Fallback: getAppActiveNotifications or historical / system active list if offered
            if (sbns == null) {
                for (Method m : inm.getClass().getMethods()) {
                    if ("getHistoricalNotificationsWithAttribution".equals(m.getName()) && m.getParameterTypes().length == 4) {
                        // Do not use historical as active; leave null.
                        break;
                    }
                }
            }
        } catch (Throwable t) {
            lastErr = t;
        }
        if (sbns == null) {
            // Binder getActiveNotifications requires SystemUI's ACCESS_NOTIFICATIONS,
            // whereas com.android.shell holds DUMP and can read Notification List
            // directly from the notification binder's --noredact dump.
            try {
                JSONArray dumped = dumpNotifications(service("notification"));
                if (dumped != null) {
                    put(o, "count", dumped.length());
                    if (dumped.length() > 0) {
                        JSONArray capped = new JSONArray();
                        for (int i = 0; i < Math.min(dumped.length(), 30); i++) capped.put(dumped.get(i));
                        put(o, "items", capped);
                    }
                    return o;
                }
            } catch (Throwable dt) {
                lastErr = dt;
            }
        }
        if (sbns == null && lastErr != null) {
            err(errs, "notifications.active", short_(lastErr));
            return o;
        }
        if (sbns != null) {
            put(o, "count", sbns.length);
            List<StatusBarNotification> list = new ArrayList<>(Arrays.asList(sbns));
            Collections.sort(list, (a, b) -> Long.compare(b.getPostTime(), a.getPostTime()));
            JSONArray items = new JSONArray();
            for (int i = 0; i < Math.min(list.size(), 30); i++) {
                StatusBarNotification sbn = list.get(i);
                JSONObject item = new JSONObject();
                put(item, "pkg", sbn.getPackageName());
                put(item, "at", sbn.getPostTime() / 1000);
                put(item, "ongoing", sbn.isOngoing());
                put(item, "clearable", sbn.isClearable());
                Notification n = sbn.getNotification();
                if (n != null) {
                    put(item, "channel", str(n.getChannelId()));
                    put(item, "category", str(n.category));
                    if (n.extras != null) {
                        put(item, "title", cut(str(n.extras.getCharSequence(Notification.EXTRA_TITLE)), 160));
                        CharSequence body = n.extras.getCharSequence(Notification.EXTRA_BIG_TEXT);
                        if (body == null || body.length() == 0) body = n.extras.getCharSequence(Notification.EXTRA_TEXT);
                        put(item, "text", cut(str(body), 300));
                        put(item, "sub_text", cut(str(n.extras.getCharSequence(Notification.EXTRA_SUB_TEXT)), 120));
                    }
                }
                items.put(item);
            }
            if (items.length() > 0) put(o, "items", items);
        }
        return o;
    }

    static JSONArray dumpNotifications(IBinder b) throws Throwable {
        if (b == null) return null;
        android.os.ParcelFileDescriptor[] pipe = android.os.ParcelFileDescriptor.createPipe();
        final StringBuilder sb = new StringBuilder();
        Thread reader = new Thread(() -> {
            try (java.io.BufferedReader br = new java.io.BufferedReader(
                    new java.io.InputStreamReader(new android.os.ParcelFileDescriptor.AutoCloseInputStream(pipe[0]), java.nio.charset.StandardCharsets.UTF_8))) {
                char[] buf = new char[4096];
                int n;
                while ((n = br.read(buf)) > 0 && sb.length() < (512 << 10)) {
                    sb.append(buf, 0, n);
                }
            } catch (Throwable ignored) { }
        });
        reader.start();
        try {
            b.dump(pipe[1].getFileDescriptor(), new String[]{"--noredact"});
        } finally {
            try { pipe[1].close(); } catch (Throwable ignored) { }
        }
        reader.join(3000);
        String text = sb.toString();
        if (text.startsWith("Permission Denial")) throw new SecurityException(text.trim());
        int idx = text.indexOf("Notification List:");
        if (idx < 0) return null;
        String[] lines = text.substring(idx + "Notification List:".length()).split("\n");
        JSONArray list = new JSONArray();
        JSONObject cur = null;
        boolean inPublic = false;
        for (String raw : lines) {
            if (raw.startsWith("  ") && !raw.startsWith("    ") && raw.trim().length() > 0) break;
            String s = raw.trim();
            if (s.startsWith("NotificationRecord(")) {
                if (cur != null) list.put(cur);
                cur = new JSONObject();
                inPublic = false;
                int pi = s.indexOf("pkg=");
                if (pi >= 0) {
                    int pj = pi + 4, pk = pj;
                    while (pk < s.length() && s.charAt(pk) != ' ' && s.charAt(pk) != ')') pk++;
                    put(cur, "pkg", s.substring(pj, pk));
                }
                continue;
            }
            if (cur == null) continue;
            if (s.startsWith("publicNotification=")) { inPublic = true; continue; }
            if (s.startsWith("stats=") || s.startsWith("mRankingTimeMs=") || s.startsWith("mCreationTimeMs=")) inPublic = false;
            if (s.startsWith("flags=")) {
                try {
                    String fv = s.substring(6).trim();
                    int fl = fv.startsWith("0x") ? Integer.parseUnsignedInt(fv.substring(2), 16) : Integer.parseInt(fv);
                    put(cur, "ongoing", (fl & Notification.FLAG_ONGOING_EVENT) != 0);
                    put(cur, "clearable", (fl & Notification.FLAG_NO_CLEAR) == 0 && (fl & Notification.FLAG_ONGOING_EVENT) == 0);
                } catch (Throwable ignored) { }
            } else if (s.startsWith("category=")) {
                String cv = s.substring(9).trim();
                if (!"null".equals(cv) && !cv.isEmpty()) put(cur, "category", cv);
            } else if ((s.startsWith("mUpdateTimeMs=") || s.startsWith("mCreationTimeMs=")) && !cur.has("at")) {
                try {
                    long ms = Long.parseLong(s.substring(s.indexOf('=') + 1).trim());
                    if (ms > 0) put(cur, "at", ms / 1000);
                } catch (Throwable ignored) { }
            } else if (s.startsWith("effectiveNotificationChannel=")) {
                int ci = s.indexOf("mId='");
                if (ci >= 0) {
                    int cj = s.indexOf('\'', ci + 5);
                    if (cj > ci + 5) put(cur, "channel", s.substring(ci + 5, cj));
                }
            } else if (!inPublic && s.startsWith("android.title=")) {
                put(cur, "title", cut(unwrapExtra(s.substring(14)), 160));
            } else if (!inPublic && s.startsWith("android.bigText=")) {
                String bt = cut(unwrapExtra(s.substring(16)), 300);
                if (bt != null) put(cur, "text", bt);
            } else if (!inPublic && s.startsWith("android.text=") && !cur.has("text")) {
                put(cur, "text", cut(unwrapExtra(s.substring(13)), 300));
            } else if (!inPublic && s.startsWith("android.subText=")) {
                put(cur, "sub_text", cut(unwrapExtra(s.substring(16)), 120));
            }
        }
        if (cur != null) list.put(cur);
        return list;
    }

    static String unwrapExtra(String v) {
        if (v == null) return null;
        v = v.trim();
        if ("null".equals(v) || v.isEmpty()) return null;
        int lp = v.indexOf(" (");
        if (lp > 0 && v.endsWith(")")) {
            v = v.substring(lp + 2, v.length() - 1);
        }
        return v.isEmpty() || "null".equals(v) ? null : v;
    }

    /* 14. Primary clipboard contents. */
    static JSONObject clipboard(Context ctx, JSONObject errs) throws Throwable {
        Object icb = asInterface("android.content.IClipboard$Stub", service("clipboard"));
        if (icb == null) return null;
        JSONObject o = new JSONObject();
        Boolean has = (Boolean) invokeClipboard(ctx, icb, "hasPrimaryClip");
        put(o, "has", has);
        if (Boolean.TRUE.equals(has)) {
            ClipData cd = (ClipData) invokeClipboard(ctx, icb, "getPrimaryClip");
            if (cd != null) {
                ClipDescription desc = cd.getDescription();
                if (desc != null) {
                    JSONArray mimes = new JSONArray();
                    for (int i = 0; i < desc.getMimeTypeCount(); i++) mimes.put(desc.getMimeType(i));
                    if (mimes.length() > 0) put(o, "mimes", mimes);
                    if (Build.VERSION.SDK_INT >= 26 && desc.getTimestamp() > 0) put(o, "at", desc.getTimestamp() / 1000);
                }
                if (cd.getItemCount() > 0 && cd.getItemAt(0) != null) {
                    CharSequence cs = cd.getItemAt(0).getText();
                    if (cs == null) {
                        try { cs = cd.getItemAt(0).coerceToText(ctx); } catch (Throwable ignored) { }
                    }
                    if (cs != null) {
                        String s = cs.toString();
                        put(o, "length", s.length());
                        put(o, "text", cut(s, 1024));
                    }
                }
            }
        }
        return o;
    }

    static Object invokeClipboard(Context ctx, Object icb, String methodName) throws Throwable {
        Method best = null;
        for (Method m : icb.getClass().getMethods()) {
            if (!methodName.equals(m.getName())) continue;
            if (best == null || m.getParameterTypes().length < best.getParameterTypes().length) best = m;
        }
        if (best == null) throw new NoSuchMethodException("IClipboard." + methodName);
        Class<?>[] p = best.getParameterTypes();
        Object[] args = new Object[p.length];
        int strSeen = 0;
        for (int i = 0; i < p.length; i++) {
            if (p[i] == String.class) {
                args[i] = (strSeen++ == 0) ? PKG : null;
            } else if (p[i].getName().equals("android.content.AttributionSource")) {
                args[i] = ctx.getAttributionSource();
            } else if (p[i] == int.class) {
                args[i] = 0;
            } else if (p[i] == boolean.class) {
                args[i] = false;
            }
        }
        return best.invoke(icb, args);
    }

    /* 15. Registered accounts on the device. */
    static JSONObject accounts(Context ctx, JSONObject errs) throws Exception {
        Account[] accs = null;
        Object iam = asInterface("android.accounts.IAccountManager$Stub", service("account"));
        if (iam != null) {
            for (Method m : iam.getClass().getMethods()) {
                if ("getAccountsAsUser".equals(m.getName()) && m.getParameterTypes().length == 3) {
                    accs = (Account[]) m.invoke(iam, null, 0, PKG);
                    break;
                }
            }
        }
        if (accs == null) {
            AccountManager am = AccountManager.get(ctx);
            if (am != null) accs = am.getAccounts();
        }
        JSONObject o = new JSONObject();
        put(o, "count", accs != null ? accs.length : 0);
        if (accs != null && accs.length > 0) {
            JSONArray items = new JSONArray();
            for (int i = 0; i < Math.min(accs.length, 40); i++) {
                JSONObject item = new JSONObject();
                put(item, "type", accs[i].type);
                put(item, "name", accs[i].name);
                items.put(item);
            }
            put(o, "items", items);
        }
        return o;
    }

    static void runSubcommand(String[] args) {
        JSONObject res = new JSONObject();
        try {
            Looper.prepareMainLooper();
            mainlineInit();
            Context ctx = shellContext();
            appIdentity(ctx);
            telephonyInit();
            if ("sms-thread".equals(args[0])) {
                long beforeSec = 0;
                int limit = 60;
                long beforeId = 0;
                if (args.length > 1) try { beforeSec = Long.parseLong(args[1]); } catch (NumberFormatException ignored) { }
                if (args.length > 2) try { limit = Integer.parseInt(args[2]); } catch (NumberFormatException ignored) { }
                if (args.length > 3) try { beforeId = Long.parseLong(args[3]); } catch (NumberFormatException ignored) { }
                limit = Math.max(1, Math.min(limit, 200));
                String stdin = readStdin(512);
                int nl = stdin.indexOf('\n');
                String addr = (nl >= 0 ? stdin.substring(0, nl) : stdin).trim();
                res = smsThread(ctx, addr, beforeSec, beforeId, limit);
            } else if ("send-sms".equals(args[0])) {
                int subId = 0;
                if (args.length > 1) try { subId = Integer.parseInt(args[1]); } catch (NumberFormatException ignored) { }
                String stdin = readStdin(16384);
                int nl = stdin.indexOf('\n');
                String to = (nl >= 0 ? stdin.substring(0, nl) : stdin).trim();
                String body = nl >= 0 ? stdin.substring(nl + 1) : "";
                if (body.endsWith("\n")) body = body.substring(0, body.length() - 1);
                res = sendSms(ctx, subId, to, body);
            }
        } catch (Throwable t) {
            Throwable root = t;
            while (root.getCause() != null && root.getCause() != root) root = root.getCause();
            put(res, "ok", false);
            put(res, "error", (root instanceof SecurityException) ? "permission-denied" : "probe-failed");
            put(res, "detail", short_(root).replaceAll("\\d{7,}", "<digits>"));
        }
        System.out.println(res.toString());
        System.out.flush();
        System.exit(0);
    }

    static String readStdin(int maxChars) throws Exception {
        BufferedReader br = new BufferedReader(new InputStreamReader(System.in, StandardCharsets.UTF_8));
        StringBuilder sb = new StringBuilder();
        char[] buf = new char[1024];
        int n;
        while ((n = br.read(buf)) > 0 && sb.length() < maxChars) {
            sb.append(buf, 0, Math.min(n, maxChars - sb.length()));
        }
        return sb.toString();
    }

    static boolean smsAddrMatch(String a, String b) {
        if (a == null || b == null) return false;
        String ta = a.trim(), tb = b.trim();
        if (ta.isEmpty() || tb.isEmpty()) return false;
        if (ta.equalsIgnoreCase(tb)) return true;
        String na = stripPhoneSep(ta), nb = stripPhoneSep(tb);
        if (na.equalsIgnoreCase(nb)) return true;
        String da = digitsOnly(na), db = digitsOnly(nb);
        if (da == null || db == null) return false;
        if (da.equals(db)) return true;
        boolean intlA = na.startsWith("+") || na.startsWith("00");
        boolean intlB = nb.startsWith("+") || nb.startsWith("00");
        if (intlA && intlB) return false;
        int minLen = Math.min(da.length(), db.length());
        if (minLen >= 8) {
            int cmp = Math.min(10, minLen);
            return da.regionMatches(da.length() - cmp, db, db.length() - cmp, cmp);
        }
        return false;
    }

    static String stripPhoneSep(String s) {
        StringBuilder sb = new StringBuilder(s.length());
        for (int i = 0; i < s.length(); i++) {
            char c = s.charAt(i);
            if (c != ' ' && c != '-' && c != '(' && c != ')' && c != '.' && c != '\u00a0') sb.append(c);
        }
        return sb.toString();
    }

    static String digitsOnly(String s) {
        if (s.isEmpty()) return null;
        int i = 0;
        if (s.charAt(0) == '+') i = 1;
        while (i < s.length() && s.charAt(i) == '0') i++;
        if (i >= s.length()) return null;
        StringBuilder sb = new StringBuilder(s.length() - i);
        for (; i < s.length(); i++) {
            char c = s.charAt(i);
            if (c < '0' || c > '9') return null;
            sb.append(c);
        }
        return sb.length() > 0 ? sb.toString() : null;
    }

    static JSONObject smsThread(Context ctx, final String addr, final long beforeSec, final long beforeId, final int limit) throws Throwable {
        if (addr == null || addr.isEmpty()) {
            JSONObject r = new JSONObject();
            put(r, "ok", false);
            put(r, "error", "bad-address");
            return r;
        }
        return queryContent(ctx, "content://sms",
                new String[]{"_id", "address", "date", "type", "read", "sub_id", "body", "thread_id"},
                null, "date DESC, _id DESC", 0, c -> {
                    JSONObject res = new JSONObject();
                    if (c == null) {
                        put(res, "ok", false);
                        put(res, "error", "null-cursor");
                        return res;
                    }
                    put(res, "ok", true);
                    JSONArray items = new JSONArray();
                    boolean more = false;
                    Set<Long> tids = new HashSet<>();
                    while (c.moveToNext()) {
                        String rowAddr = str(c.getString(1));
                        long tid = c.isNull(7) ? -1L : c.getLong(7);
                        if (tid > 0 && smsAddrMatch(addr, rowAddr)) tids.add(tid);
                    }
                    c.moveToPosition(-1);
                    int estBytes = 64;
                    while (c.moveToNext()) {
                        String rowAddr = str(c.getString(1));
                        long tid = c.isNull(7) ? -1L : c.getLong(7);
                        if (smsAddrMatch(addr, rowAddr) || (tid > 0 && tids.contains(tid))) {
                            long rowId = c.getLong(0);
                            long atSec = c.getLong(2) / 1000;
                            if (beforeSec > 0) {
                                if (beforeId > 0) {
                                    if (atSec > beforeSec || (atSec == beforeSec && rowId >= beforeId)) continue;
                                } else if (atSec >= beforeSec) {
                                    continue;
                                }
                            }
                            String body = cut(c.getString(6), 4000);
                            int rowBytes = 180 + (body != null ? body.length() * 3 : 0);
                            if (items.length() >= limit || (items.length() > 0 && estBytes + rowBytes > 650_000)) {
                                more = true;
                                break;
                            }
                            JSONObject m = new JSONObject();
                            put(m, "id", rowId);
                            put(m, "address", rowAddr);
                            put(m, "at", atSec);
                            int tp = c.getInt(3);
                            put(m, "kind", tp == 1 ? "inbox" : tp == 2 ? "sent" : tp == 3 ? "draft" : tp == 4 ? "outbox" : String.valueOf(tp));
                            put(m, "read", c.getInt(4) != 0);
                            if (!c.isNull(5)) put(m, "sub_id", c.getInt(5));
                            put(m, "body", body);
                            if (tid > 0) put(m, "thread_id", tid);
                            items.put(m);
                            estBytes += rowBytes;
                        }
                    }
                    put(res, "items", items);
                    if (more) put(res, "has_more", true);
                    return res;
                });
    }

    @SuppressWarnings("deprecation")
    static JSONObject sendSms(Context ctx, int askedSubId, String to, String body) throws Throwable {
        JSONObject res = new JSONObject();
        if (to == null || to.isEmpty()) {
            put(res, "ok", false);
            put(res, "error", "bad-address");
            return res;
        }
        if (body == null || body.trim().isEmpty()) {
            put(res, "ok", false);
            put(res, "error", "empty-body");
            return res;
        }
        int subId = askedSubId;
        if (subId <= 0) {
            try {
                int def = SubscriptionManager.getDefaultSmsSubscriptionId();
                if (def != SubscriptionManager.INVALID_SUBSCRIPTION_ID && def > 0) subId = def;
            } catch (Throwable ignored) { }
        }
        if (subId <= 0) {
            try {
                SubscriptionManager smgr = SubscriptionManager.class.getConstructor(Context.class).newInstance(ctx);
                List<SubscriptionInfo> subs = smgr.getActiveSubscriptionInfoList();
                if (subs != null && !subs.isEmpty()) subId = subs.get(0).getSubscriptionId();
            } catch (Throwable ignored) { }
        }

        // Pre-check radio and SIM state so offline slots fail fast and honestly.
        try {
            TelephonyManager tm = TelephonyManager.class.getConstructor(Context.class).newInstance(ctx);
            if (subId > 0) tm = tm.createForSubscriptionId(subId);
            int simSt = tm.getSimState();
            if (simSt == TelephonyManager.SIM_STATE_ABSENT) {
                put(res, "ok", false);
                put(res, "error", "no-sim");
                return res;
            }
            ServiceState ss = tm.getServiceState();
            if (ss != null) {
                int vst = ss.getState();
                if (vst == ServiceState.STATE_POWER_OFF) {
                    put(res, "ok", false);
                    put(res, "error", "radio-off");
                    return res;
                }
                if (vst == ServiceState.STATE_OUT_OF_SERVICE) {
                    boolean dataIn = false;
                    try {
                        Method dr = ServiceState.class.getMethod("getDataRegState");
                        dataIn = ((Integer) dr.invoke(ss)) == ServiceState.STATE_IN_SERVICE;
                    } catch (Throwable ignored) { }
                    if (!dataIn) {
                        put(res, "ok", false);
                        put(res, "error", "no-service");
                        return res;
                    }
                }
            }
        } catch (Throwable ignored) { }

        SmsManager smsMgr = null;
        if (Build.VERSION.SDK_INT >= 31) {
            try {
                smsMgr = ctx.getSystemService(SmsManager.class);
                if (smsMgr != null && subId > 0) smsMgr = smsMgr.createForSubscriptionId(subId);
            } catch (Throwable ignored) { }
        }
        if (smsMgr == null) {
            if (subId > 0) smsMgr = SmsManager.getSmsManagerForSubscriptionId(subId);
            else smsMgr = SmsManager.getDefault();
        }
        if (smsMgr == null) {
            put(res, "ok", false);
            put(res, "error", "sms-unavailable");
            return res;
        }
        ArrayList<String> parts = smsMgr.divideMessage(body);
        int n = (parts == null || parts.isEmpty()) ? 1 : parts.size();
        if (n <= 1) {
            smsMgr.sendTextMessage(to, null, body, null, null);
        } else {
            smsMgr.sendMultipartTextMessage(to, null, parts, null, null);
        }
        put(res, "ok", true);
        put(res, "parts", n);
        if (subId > 0) put(res, "sub_id", subId);
        return res;
    }

    /* 16. SMS & MMS messages via ContentProvider. */
    static JSONObject sms(Context ctx, JSONObject errs) throws Throwable {
        JSONObject o = queryContent(ctx, "content://sms",
                new String[]{"_id", "address", "date", "type", "read", "sub_id", "body"},
                null, "date DESC", 0, c -> {
                    JSONObject res = new JSONObject();
                    if (c == null) return res;
                    int total = 0, unread = 0;
                    JSONArray items = new JSONArray();
                    while (c.moveToNext()) {
                        total++;
                        boolean isRead = c.getInt(4) != 0;
                        if (!isRead) unread++;
                        if (items.length() < 25) {
                            JSONObject m = new JSONObject();
                            put(m, "id", c.getLong(0));
                            put(m, "address", str(c.getString(1)));
                            put(m, "at", c.getLong(2) / 1000);
                            int tp = c.getInt(3);
                            put(m, "kind", tp == 1 ? "inbox" : tp == 2 ? "sent" : tp == 3 ? "draft" : tp == 4 ? "outbox" : String.valueOf(tp));
                            put(m, "read", isRead);
                            if (!c.isNull(5)) put(m, "sub_id", c.getInt(5));
                            put(m, "body", cut(c.getString(6), 300));
                            items.put(m);
                        }
                    }
                    put(res, "count", total);
                    put(res, "unread", unread);
                    if (items.length() > 0) put(res, "items", items);
                    return res;
                });
        try {
            Integer mms = queryContent(ctx, "content://mms", new String[]{"_id"}, null, null, 0,
                    c -> c == null ? null : c.getCount());
            if (mms != null) put(o, "mms_count", mms);
        } catch (Throwable t) {
            err(errs, "sms.mms", short_(t));
        }
        return o;
    }

    /* 17. Call log via ContentProvider. */
    static JSONObject calls(Context ctx, JSONObject errs) throws Throwable {
        return queryContent(ctx, "content://call_log/calls",
                new String[]{CallLog.Calls.NUMBER, CallLog.Calls.CACHED_NAME, CallLog.Calls.TYPE,
                        CallLog.Calls.DATE, CallLog.Calls.DURATION, CallLog.Calls.GEOCODED_LOCATION,
                        CallLog.Calls.PHONE_ACCOUNT_ID, CallLog.Calls.IS_READ},
                null, CallLog.Calls.DATE + " DESC", 0, c -> {
                    JSONObject res = new JSONObject();
                    if (c == null) return res;
                    int total = 0, missed = 0;
                    JSONArray items = new JSONArray();
                    while (c.moveToNext()) {
                        total++;
                        int tp = c.getInt(2);
                        if (tp == CallLog.Calls.MISSED_TYPE && c.getInt(7) == 0) missed++;
                        if (items.length() < 25) {
                            JSONObject m = new JSONObject();
                            put(m, "number", str(c.getString(0)));
                            put(m, "name", str(c.getString(1)));
                            put(m, "kind", tp == 1 ? "incoming" : tp == 2 ? "outgoing" : tp == 3 ? "missed"
                                    : tp == 4 ? "voicemail" : tp == 5 ? "rejected" : tp == 6 ? "blocked" : String.valueOf(tp));
                            put(m, "at", c.getLong(3) / 1000);
                            put(m, "duration_s", c.getLong(4));
                            put(m, "location", str(c.getString(5)));
                            put(m, "account", str(c.getString(6)));
                            items.put(m);
                        }
                    }
                    put(res, "count", total);
                    put(res, "missed", missed);
                    if (items.length() > 0) put(res, "items", items);
                    return res;
                });
    }

    /* 18. Contacts (full mode: startup, every 10 min, CLI). */
    static JSONObject contacts(Context ctx, JSONObject errs) throws Throwable {
        JSONObject o = new JSONObject();
        queryContent(ctx, "content://com.android.contacts/contacts",
                new String[]{ContactsContract.Contacts._ID, ContactsContract.Contacts.STARRED},
                null, null, 0, c -> {
                    int total = 0, starred = 0;
                    if (c != null) {
                        while (c.moveToNext()) {
                            total++;
                            if (c.getInt(1) != 0) starred++;
                        }
                    }
                    put(o, "count", total);
                    put(o, "starred", starred);
                    return null;
                });
        queryContent(ctx, "content://com.android.contacts/data/phones",
                new String[]{ContactsContract.CommonDataKinds.Phone.DISPLAY_NAME,
                        ContactsContract.CommonDataKinds.Phone.NUMBER,
                        ContactsContract.CommonDataKinds.Phone.STARRED,
                        "times_contacted", "last_time_contacted"},
                null, ContactsContract.CommonDataKinds.Phone.STARRED + " DESC, " + ContactsContract.CommonDataKinds.Phone.DISPLAY_NAME + " ASC", 0, c -> {
                    int phones = 0;
                    JSONArray items = new JSONArray();
                    if (c != null) {
                        while (c.moveToNext()) {
                            phones++;
                            if (items.length() < 150) {
                                JSONObject m = new JSONObject();
                                put(m, "name", cut(c.getString(0), 80));
                                put(m, "number", cut(c.getString(1), 48));
                                if (c.getInt(2) != 0) put(m, "starred", true);
                                if (c.getInt(3) > 0) put(m, "times_contacted", c.getInt(3));
                                if (c.getLong(4) > 0) put(m, "last_contacted_at", c.getLong(4) / 1000);
                                items.put(m);
                            }
                        }
                    }
                    put(o, "phones_count", phones);
                    if (items.length() > 0) put(o, "items", items);
                    return null;
                });
        return o;
    }

    /* 19. Calendar events (full mode). */
    static JSONObject calendar(Context ctx, JSONObject errs) throws Throwable {
        return queryContent(ctx, "content://com.android.calendar/events",
                new String[]{"title", "dtstart", "dtend", "allDay", "eventLocation", "organizer"},
                "deleted=0", "dtstart DESC", 0, c -> {
                    JSONObject o = new JSONObject();
                    int total = 0;
                    JSONArray items = new JSONArray();
                    if (c != null) {
                        while (c.moveToNext()) {
                            total++;
                            if (items.length() < 25) {
                                JSONObject ev = new JSONObject();
                                put(ev, "title", cut(c.getString(0), 120));
                                if (!c.isNull(1)) put(ev, "start_at", c.getLong(1) / 1000);
                                if (!c.isNull(2)) put(ev, "end_at", c.getLong(2) / 1000);
                                if (c.getInt(3) != 0) put(ev, "all_day", true);
                                put(ev, "location", cut(c.getString(4), 120));
                                put(ev, "organizer", cut(c.getString(5), 80));
                                items.put(ev);
                            }
                        }
                    }
                    put(o, "count", total);
                    if (items.length() > 0) put(o, "items", items);
                    return o;
                });
    }

    /* 20. MediaStore external counts (full mode). */
    static JSONObject mediaStore(Context ctx, JSONObject errs) {
        JSONObject o = new JSONObject();
        String[][] kinds = {
                {"images", "content://media/external/images/media", "latest_image_at"},
                {"videos", "content://media/external/video/media", "latest_video_at"},
                {"audio", "content://media/external/audio/media", null},
                {"downloads", "content://media/external/downloads", null},
        };
        for (String[] k : kinds) {
            try {
                final String latestKey = k[2];
                queryContent(ctx, k[1], new String[]{"date_added"}, null, "date_added DESC", 0, c -> {
                    if (c != null) {
                        put(o, k[0], c.getCount());
                        if (latestKey != null && c.moveToFirst() && c.getLong(0) > 0) {
                            put(o, latestKey, c.getLong(0));
                        }
                    }
                    return null;
                });
            } catch (Throwable t) {
                err(errs, "media_store." + k[0], short_(t));
            }
        }
        return o.length() == 0 ? null : o;
    }

    /* 21. Cameras & lenses (full mode). */
    static JSONObject cameras(Context ctx, JSONObject errs) throws Exception {
        CameraManager cm = (CameraManager) ctx.getSystemService(Context.CAMERA_SERVICE);
        if (cm == null) return null;
        String[] ids = cm.getCameraIdList();
        JSONObject o = new JSONObject();
        put(o, "count", ids != null ? ids.length : 0);
        if (ids != null && ids.length > 0) {
            JSONArray items = new JSONArray();
            for (String id : ids) {
                if (items.length() >= 16) break;
                CameraCharacteristics cc = cm.getCameraCharacteristics(id);
                JSONObject item = new JSONObject();
                put(item, "id", id);
                Integer facing = cc.get(CameraCharacteristics.LENS_FACING);
                if (facing != null) {
                    put(item, "facing", facing == CameraCharacteristics.LENS_FACING_FRONT ? "front"
                            : facing == CameraCharacteristics.LENS_FACING_BACK ? "back" : "external");
                }
                Boolean flash = cc.get(CameraCharacteristics.FLASH_INFO_AVAILABLE);
                if (flash != null) put(item, "flash", flash);
                float[] focals = cc.get(CameraCharacteristics.LENS_INFO_AVAILABLE_FOCAL_LENGTHS);
                if (focals != null && focals.length > 0) {
                    JSONArray fa = new JSONArray();
                    for (float f : focals) fa.put(round1(f));
                    put(item, "focal_mm", fa);
                }
                if (Build.VERSION.SDK_INT >= 28) {
                    Set<String> phys = cc.getPhysicalCameraIds();
                    if (phys != null && !phys.isEmpty()) put(item, "physical_ids", new JSONArray(phys));
                }
                items.put(item);
            }
            put(o, "items", items);
        }
        return o;
    }

    /* 22. Foreground activity, 24h app usage & installed user packages. */
    @SuppressWarnings({"deprecation", "unchecked"})
    static JSONObject appsDetail(Context ctx, boolean includePackages, JSONObject errs) {
        JSONObject o = new JSONObject();

        // Foreground / focused activity via ActivityTaskManager.
        try {
            Object iatm = asInterface("android.app.IActivityTaskManager$Stub", service("activity_task"));
            if (iatm != null) {
                for (Method m : iatm.getClass().getMethods()) {
                    if ("getFocusedRootTaskInfo".equals(m.getName()) && m.getParameterTypes().length == 0) {
                        Object ti = m.invoke(iatm);
                        if (ti != null) {
                            Field top = ti.getClass().getField("topActivity");
                            Object cn = top.get(ti);
                            if (cn instanceof android.content.ComponentName) {
                                android.content.ComponentName comp = (android.content.ComponentName) cn;
                                put(o, "foreground_pkg", comp.getPackageName());
                                put(o, "foreground_activity", comp.getShortClassName());
                            }
                        }
                        break;
                    }
                }
            }
        } catch (Throwable t) {
            err(errs, "apps.foreground", short_(t));
        }

        // Last 24h foreground usage via UsageStatsManager.
        try {
            UsageStatsManager usm = (UsageStatsManager) ctx.getSystemService(Context.USAGE_STATS_SERVICE);
            if (usm != null) {
                long now = System.currentTimeMillis();
                List<UsageStats> stats = usm.queryUsageStats(UsageStatsManager.INTERVAL_DAILY, now - 86_400_000L, now);
                if (stats != null && !stats.isEmpty()) {
                    Map<String, long[]> byPkg = new HashMap<>();
                    for (UsageStats u : stats) {
                        long fg = u.getTotalTimeInForeground();
                        long last = u.getLastTimeUsed();
                        if (fg <= 0 && last <= 0) continue;
                        long[] cur = byPkg.get(u.getPackageName());
                        if (cur == null) byPkg.put(u.getPackageName(), new long[]{fg, last});
                        else {
                            cur[0] += fg;
                            if (last > cur[1]) cur[1] = last;
                        }
                    }
                    List<Map.Entry<String, long[]>> sorted = new ArrayList<>(byPkg.entrySet());
                    Collections.sort(sorted, (a, b) -> Long.compare(b.getValue()[0], a.getValue()[0]));
                    JSONArray top = new JSONArray();
                    for (int i = 0; i < Math.min(sorted.size(), 15); i++) {
                        Map.Entry<String, long[]> e = sorted.get(i);
                        if (e.getValue()[0] < 1000) break;
                        JSONObject uo = new JSONObject();
                        put(uo, "pkg", e.getKey());
                        put(uo, "foreground_s", e.getValue()[0] / 1000);
                        if (e.getValue()[1] > 0) put(uo, "last_used_at", e.getValue()[1] / 1000);
                        top.put(uo);
                    }
                    if (top.length() > 0) put(o, "top_usage", top);
                }
            }
        } catch (Throwable t) {
            err(errs, "apps.usage", short_(t));
        }

        if (includePackages) {
            try {
                PackageManager pm = ctx.getPackageManager();
                List<PackageInfo> pkgs = pm.getInstalledPackages(0);
                if (pkgs != null) {
                    int total = pkgs.size(), userCount = 0;
                    List<PackageInfo> userPkgs = new ArrayList<>();
                    for (PackageInfo pi : pkgs) {
                        ApplicationInfo ai = pi.applicationInfo;
                        boolean sys = ai != null && ((ai.flags & ApplicationInfo.FLAG_SYSTEM) != 0
                                && (ai.flags & ApplicationInfo.FLAG_UPDATED_SYSTEM_APP) == 0);
                        if (!sys) {
                            userCount++;
                            userPkgs.add(pi);
                        }
                    }
                    Collections.sort(userPkgs, (a, b) -> Long.compare(b.lastUpdateTime, a.lastUpdateTime));
                    put(o, "total", total);
                    put(o, "user", userCount);
                    JSONArray items = new JSONArray();
                    for (int i = 0; i < Math.min(userPkgs.size(), 250); i++) {
                        PackageInfo pi = userPkgs.get(i);
                        JSONObject item = new JSONObject();
                        put(item, "pkg", pi.packageName);
                        if (pi.applicationInfo != null) {
                            try {
                                CharSequence lbl = pm.getApplicationLabel(pi.applicationInfo);
                                if (lbl != null && !lbl.toString().equals(pi.packageName)) put(item, "label", cut(lbl.toString(), 64));
                            } catch (Throwable ignored) { }
                            put(item, "target_sdk", pi.applicationInfo.targetSdkVersion);
                            put(item, "enabled", pi.applicationInfo.enabled);
                        }
                        put(item, "version", cut(pi.versionName, 40));
                        if (Build.VERSION.SDK_INT >= 30) {
                            try {
                                InstallSourceInfo isi = pm.getInstallSourceInfo(pi.packageName);
                                if (isi != null && isi.getInstallingPackageName() != null) {
                                    put(item, "installer", isi.getInstallingPackageName());
                                }
                            } catch (Throwable ignored) { }
                        } else {
                            try { put(item, "installer", pm.getInstallerPackageName(pi.packageName)); } catch (Throwable ignored) { }
                        }
                        if (pi.firstInstallTime > 0) put(item, "installed_at", pi.firstInstallTime / 1000);
                        if (pi.lastUpdateTime > 0) put(item, "updated_at", pi.lastUpdateTime / 1000);
                        items.put(item);
                    }
                    if (items.length() > 0) put(o, "items", items);
                }
            } catch (Throwable t) {
                err(errs, "apps.packages", short_(t));
            }
        }
        return o;
    }

    /* 23. Per-app cellular & Wi-Fi data traffic (foreground vs background). */
    static String[] resolveUid(PackageManager pm, Map<Integer, String[]> cache, int uid) {
        String[] hit = cache.get(uid);
        if (hit != null) return hit;
        String pkg = null, label = null;
        switch (uid) {
            case 0: pkg = "root"; label = "Root / Kernel"; break;
            case 1000: pkg = "android"; label = "Android System"; break;
            case 1001: pkg = "com.android.phone"; label = "Phone / Modem"; break;
            case 1002: pkg = "com.android.bluetooth"; label = "Bluetooth"; break;
            case 1010: pkg = "wifi"; label = "Wi-Fi"; break;
            case 1041: pkg = "audioserver"; label = "Audio Server"; break;
            case 1046: pkg = "mediaserver"; label = "Media Server"; break;
            case 1051: pkg = "netd"; label = "Network Daemon"; break;
            case 2000: pkg = "com.android.shell"; label = "Shell / Helper"; break;
            case NetworkStats.Bucket.UID_REMOVED: pkg = "removed"; label = "Removed apps"; break;
            case NetworkStats.Bucket.UID_TETHERING: pkg = "tethering"; label = "Hotspot"; break;
            default: break;
        }
        if (pkg == null && pm != null && uid > 0) {
            try {
                String[] pkgs = pm.getPackagesForUid(uid);
                if (pkgs != null && pkgs.length > 0) {
                    String best = pkgs[0];
                    for (String cand : pkgs) {
                        if (cand != null && cand.length() < best.length()) best = cand;
                    }
                    pkg = best;
                    try {
                        ApplicationInfo ai = pm.getApplicationInfo(best, 0);
                        if (ai != null) {
                            CharSequence cs = pm.getApplicationLabel(ai);
                            if (cs != null && cs.length() > 0) label = cut(cs.toString(), 64);
                        }
                    } catch (Throwable ignored) { }
                }
            } catch (Throwable ignored) { }
        }
        if (pkg == null) {
            if (uid >= 10000) {
                int u = uid / 100000;
                int a = (uid % 100000) - 10000;
                pkg = a >= 0 ? ("u" + u + "a" + a) : ("uid:" + uid);
            } else {
                pkg = "uid:" + uid;
            }
        }
        if (label == null || label.isEmpty()) label = pkg;
        String[] res = new String[]{pkg, label};
        cache.put(uid, res);
        return res;
    }

    static NetworkStatsManager getNetworkStatsManager(Context ctx) {
        try {
            NetworkStatsManager m = (NetworkStatsManager) ctx.getSystemService(Context.NETWORK_STATS_SERVICE);
            if (m != null) return m;
        } catch (Throwable ignored) { }
        try {
            Object inss = asInterface("android.net.INetworkStatsService$Stub", service("netstats"));
            if (inss != null) {
                for (Constructor<?> c : NetworkStatsManager.class.getDeclaredConstructors()) {
                    Class<?>[] p = c.getParameterTypes();
                    if (p.length == 2 && p[0] == Context.class && p[1].isInstance(inss)) {
                        c.setAccessible(true);
                        return (NetworkStatsManager) c.newInstance(ctx, inss);
                    }
                }
            }
        } catch (Throwable ignored) { }
        return null;
    }

    @SuppressWarnings("deprecation")
    static JSONObject trafficWindow(NetworkStatsManager nsm, PackageManager pm, Map<Integer, String[]> uidCache,
                                    long startMs, long endMs, String errTag, JSONObject errs) {
        Map<Integer, long[]> byUid = new HashMap<>();
        long totCellRx = 0, totCellTx = 0, totCellBg = 0;
        long totWifiRx = 0, totWifiTx = 0, totWifiBg = 0;
        boolean anyOk = false;
        int[] types = {ConnectivityManager.TYPE_MOBILE, ConnectivityManager.TYPE_WIFI};
        for (int nt : types) {
            NetworkStats stats = null;
            try {
                stats = nsm.querySummary(nt, null, startMs, endMs);
                if (stats != null) {
                    anyOk = true;
                    NetworkStats.Bucket b = new NetworkStats.Bucket();
                    while (stats.hasNextBucket()) {
                        if (!stats.getNextBucket(b)) break;
                        if (b.getTag() != NetworkStats.Bucket.TAG_NONE) continue;
                        long rx = Math.max(0L, b.getRxBytes());
                        long tx = Math.max(0L, b.getTxBytes());
                        if (rx == 0 && tx == 0) continue;
                        boolean bg = b.getState() == NetworkStats.Bucket.STATE_DEFAULT;
                        long sum = rx + tx;
                        int uid = b.getUid();
                        long[] cur = byUid.get(uid);
                        if (cur == null) { cur = new long[6]; byUid.put(uid, cur); }
                        if (nt == ConnectivityManager.TYPE_MOBILE) {
                            cur[0] += rx; cur[1] += tx; if (bg) cur[2] += sum;
                            totCellRx += rx; totCellTx += tx; if (bg) totCellBg += sum;
                        } else {
                            cur[3] += rx; cur[4] += tx; if (bg) cur[5] += sum;
                            totWifiRx += rx; totWifiTx += tx; if (bg) totWifiBg += sum;
                        }
                    }
                }
            } catch (Throwable t) {
                Throwable root = t;
                while (root.getCause() != null && root.getCause() != root) root = root.getCause();
                if (root instanceof SecurityException) {
                    err(errs, "traffic." + errTag + (nt == ConnectivityManager.TYPE_MOBILE ? ".cell" : ".wifi"), short_(root));
                }
            } finally {
                if (stats != null) try { stats.close(); } catch (Throwable ignored) { }
            }
            try {
                NetworkStats.Bucket dev = nsm.querySummaryForDevice(nt, null, startMs, endMs);
                if (dev != null) {
                    anyOk = true;
                    long drx = Math.max(0L, dev.getRxBytes()), dtx = Math.max(0L, dev.getTxBytes());
                    if (nt == ConnectivityManager.TYPE_MOBILE) {
                        if (drx > totCellRx) totCellRx = drx;
                        if (dtx > totCellTx) totCellTx = dtx;
                    } else {
                        if (drx > totWifiRx) totWifiRx = drx;
                        if (dtx > totWifiTx) totWifiTx = dtx;
                    }
                }
            } catch (Throwable ignored) { }
        }

        if (!anyOk) return null;

        List<Map.Entry<Integer, long[]>> nonZero = new ArrayList<>();
        for (Map.Entry<Integer, long[]> e : byUid.entrySet()) {
            long[] v = e.getValue();
            if ((v[0] + v[1] + v[3] + v[4]) >= 1024L) nonZero.add(e);
        }
        List<Map.Entry<Integer, long[]>> byCell = new ArrayList<>(nonZero);
        Collections.sort(byCell, (a, z) -> Long.compare(z.getValue()[0] + z.getValue()[1], a.getValue()[0] + a.getValue()[1]));
        List<Map.Entry<Integer, long[]>> byTot = new ArrayList<>(nonZero);
        Collections.sort(byTot, (a, z) -> Long.compare(
                z.getValue()[0] + z.getValue()[1] + z.getValue()[3] + z.getValue()[4],
                a.getValue()[0] + a.getValue()[1] + a.getValue()[3] + a.getValue()[4]));

        Set<Integer> keepUids = new LinkedHashSet<>();
        for (int i = 0; i < Math.min(12, byCell.size()); i++) {
            long[] v = byCell.get(i).getValue();
            if (v[0] + v[1] > 0) keepUids.add(byCell.get(i).getKey());
        }
        for (int i = 0; i < byTot.size() && keepUids.size() < 20; i++) {
            keepUids.add(byTot.get(i).getKey());
        }
        List<Map.Entry<Integer, long[]>> picked = new ArrayList<>();
        for (Map.Entry<Integer, long[]> e : byTot) {
            if (keepUids.contains(e.getKey())) picked.add(e);
        }

        JSONObject w = new JSONObject();
        put(w, "since", startMs / 1000);
        put(w, "cell_rx", totCellRx);
        put(w, "cell_tx", totCellTx);
        if (totCellBg > 0) put(w, "cell_bg", totCellBg);
        put(w, "wifi_rx", totWifiRx);
        put(w, "wifi_tx", totWifiTx);
        if (totWifiBg > 0) put(w, "wifi_bg", totWifiBg);
        if (!picked.isEmpty()) {
            JSONArray items = new JSONArray();
            for (Map.Entry<Integer, long[]> e : picked) {
                int uid = e.getKey();
                long[] v = e.getValue();
                String[] id = resolveUid(pm, uidCache, uid);
                JSONObject it = new JSONObject();
                put(it, "uid", uid);
                put(it, "pkg", id[0]);
                if (!id[1].equals(id[0])) put(it, "label", id[1]);
                if (v[0] > 0) put(it, "cell_rx", v[0]);
                if (v[1] > 0) put(it, "cell_tx", v[1]);
                if (v[2] > 0) put(it, "cell_bg", v[2]);
                if (v[3] > 0) put(it, "wifi_rx", v[3]);
                if (v[4] > 0) put(it, "wifi_tx", v[4]);
                if (v[5] > 0) put(it, "wifi_bg", v[5]);
                items.put(it);
            }
            put(w, "items", items);
        }
        return w;
    }

    static JSONObject traffic(Context ctx, boolean includeMonth, Map<Integer, String[]> uidCache, JSONObject errs) {
        NetworkStatsManager nsm = getNetworkStatsManager(ctx);
        if (nsm == null) return null;
        PackageManager pm = null;
        try { pm = ctx.getPackageManager(); } catch (Throwable ignored) { }
        long now = System.currentTimeMillis();
        Calendar cal = Calendar.getInstance();
        cal.setTimeInMillis(now);
        cal.set(Calendar.HOUR_OF_DAY, 0);
        cal.set(Calendar.MINUTE, 0);
        cal.set(Calendar.SECOND, 0);
        cal.set(Calendar.MILLISECOND, 0);
        long todayStart = cal.getTimeInMillis();

        JSONObject o = new JSONObject();
        JSONObject today = trafficWindow(nsm, pm, uidCache, todayStart, now + 60_000L, "today", errs);
        if (today != null) put(o, "today", today);
        if (includeMonth) {
            cal.set(Calendar.DAY_OF_MONTH, 1);
            long monthStart = cal.getTimeInMillis();
            JSONObject month = trafficWindow(nsm, pm, uidCache, monthStart, now + 60_000L, "month", errs);
            if (month != null) put(o, "month", month);
        }
        return o.length() > 0 ? o : null;
    }

    /* 24. Battery drain & partial wakelock ranking since last charge (full mode). */
    static final Pattern DUR_PART_RE = Pattern.compile("(\\d+)\\s*(d|h|m(?!s)|s|ms)");
    static final Pattern UID_POWER_RE = Pattern.compile("^(?:Uid|UID)\\s+([A-Za-z0-9_]+)\\s*:\\s*([0-9]+(?:\\.[0-9]+)?)(.*)$");
    static final Pattern KV_FLOAT_RE = Pattern.compile("([A-Za-z_]+)=([0-9]+(?:\\.[0-9]+)?)");
    static final Pattern WAKELOCK_END_RE = Pattern.compile(":\\s*([^:()]+?)\\s*\\((\\d+)\\s+times\\)");

    static long parseLeadingBattDurSec(String s) {
        if (s == null || s.isEmpty()) return 0;
        int comma = s.indexOf(',');
        if (comma >= 0) s = s.substring(0, comma);
        int paren = s.indexOf('(');
        if (paren >= 0) s = s.substring(0, paren);
        return parseBattDurSec(s);
    }

    static long parseBattDurSec(String s) {
        if (s == null || s.isEmpty()) return 0;
        Matcher m = DUR_PART_RE.matcher(s);
        long sec = 0, ms = 0;
        boolean hit = false;
        while (m.find()) {
            hit = true;
            long v = Long.parseLong(m.group(1));
            String u = m.group(2);
            if ("d".equals(u)) sec += v * 86400L;
            else if ("h".equals(u)) sec += v * 3600L;
            else if ("m".equals(u)) sec += v * 60L;
            else if ("s".equals(u)) sec += v;
            else if ("ms".equals(u)) ms += v;
        }
        if (!hit) return 0;
        return sec + (ms >= 500 ? 1 : 0);
    }

    static Integer parseBattUid(String tok) {
        if (tok == null || tok.isEmpty()) return null;
        try {
            if (tok.charAt(0) >= '0' && tok.charAt(0) <= '9') return Integer.parseInt(tok);
            if (tok.startsWith("u")) {
                int ai = tok.indexOf('a', 1);
                if (ai > 1) {
                    int user = Integer.parseInt(tok.substring(1, ai));
                    int app = Integer.parseInt(tok.substring(ai + 1));
                    return user * 100000 + 10000 + app;
                }
                int si = tok.indexOf('s', 1);
                if (si > 1) {
                    int user = Integer.parseInt(tok.substring(1, si));
                    int sys = Integer.parseInt(tok.substring(si + 1));
                    return user * 100000 + sys;
                }
                int ii = tok.indexOf('i', 1);
                if (ii > 1) {
                    int user = Integer.parseInt(tok.substring(1, ii));
                    int iso = Integer.parseInt(tok.substring(ii + 1));
                    return user * 100000 + 99000 + iso;
                }
            }
        } catch (Throwable ignored) { }
        return null;
    }

    static String dumpBinderService(IBinder b, String[] args, int maxChars) throws Throwable {
        if (b == null) return null;
        android.os.ParcelFileDescriptor[] pipe = android.os.ParcelFileDescriptor.createPipe();
        final StringBuilder sb = new StringBuilder();
        Thread reader = new Thread(() -> {
            try (BufferedReader br = new BufferedReader(
                    new InputStreamReader(new android.os.ParcelFileDescriptor.AutoCloseInputStream(pipe[0]), StandardCharsets.UTF_8))) {
                char[] buf = new char[8192];
                int n;
                while ((n = br.read(buf)) > 0) {
                    int room = maxChars - sb.length();
                    if (room > 0) sb.append(buf, 0, Math.min(n, room));
                }
            } catch (Throwable ignored) { }
        });
        reader.start();
        try {
            b.dump(pipe[1].getFileDescriptor(), args);
        } finally {
            try { pipe[1].close(); } catch (Throwable ignored) { }
        }
        reader.join(5000);
        String text = sb.toString();
        if (text.startsWith("Permission Denial")) throw new SecurityException(text.trim());
        return text;
    }

    static final class UidDrain {
        final int uid;
        double mah, bgMah, cpuMah, wakeMah, mobileMah, wifiMah, gpsMah;
        long wakeS, topWakeS;
        int wakeCount;
        String topWake;
        UidDrain(int uid) { this.uid = uid; }
    }

    static JSONObject powerUse(Context ctx, Map<Integer, String[]> uidCache, JSONObject errs) throws Throwable {
        String text = dumpBinderService(service("batterystats"), new String[]{"--charged"}, 2 << 20);
        if (text == null || text.isEmpty()) return null;

        PackageManager pm = null;
        try { pm = ctx.getPackageManager(); } catch (Throwable ignored) { }

        long onBatteryS = 0, screenOnS = 0;
        double capacityMah = 0, computedMah = 0, screenMah = 0, idleMah = 0;
        Map<Integer, UidDrain> drains = new HashMap<>();

        int section = 0;
        String[] lines = text.split("\n");
        for (String rawLine : lines) {
            String s = rawLine.trim();
            if (s.isEmpty()) continue;

            if (s.startsWith("Time on battery:")) {
                onBatteryS = parseLeadingBattDurSec(s.substring("Time on battery:".length()));
                continue;
            }
            if (s.startsWith("Screen on:") && screenOnS == 0) {
                screenOnS = parseLeadingBattDurSec(s.substring("Screen on:".length()));
                continue;
            }
            if (s.startsWith("Estimated power use (mAh):")) {
                section = 1;
                continue;
            }
            if (s.startsWith("All partial wake locks:")) {
                section = 2;
                continue;
            }
            if (!rawLine.startsWith("  ") && !s.startsWith("Uid ") && !s.startsWith("UID ") && !s.startsWith("Wake lock ")) {
                section = 0;
            }

            if (section == 1) {
                if (s.startsWith("Capacity:")) {
                    for (String part : s.split(",")) {
                        String p = part.trim();
                        int ci = p.indexOf(':');
                        if (ci < 0) continue;
                        String k = p.substring(0, ci).trim().toLowerCase(Locale.US);
                        String v = p.substring(ci + 1).trim();
                        int sp = v.indexOf('-');
                        if (sp > 0) v = v.substring(0, sp).trim();
                        try {
                            double dv = Double.parseDouble(v);
                            if (k.equals("capacity")) capacityMah = dv;
                            else if (k.contains("computed drain")) computedMah = dv;
                        } catch (Throwable ignored) { }
                    }
                    continue;
                }
                String low = s.toLowerCase(Locale.US);
                if (low.startsWith("screen:")) {
                    try { screenMah = Double.parseDouble(s.substring(7).trim().split("\\s+")[0]); } catch (Throwable ignored) { }
                    continue;
                }
                if (low.startsWith("idle:")) {
                    try { idleMah = Double.parseDouble(s.substring(5).trim().split("\\s+")[0]); } catch (Throwable ignored) { }
                    continue;
                }
                Matcher um = UID_POWER_RE.matcher(s);
                if (um.matches()) {
                    Integer uid = parseBattUid(um.group(1));
                    if (uid == null) continue;
                    double mah = Double.parseDouble(um.group(2));
                    if (mah <= 0.01) continue;
                    UidDrain d = drains.get(uid);
                    if (d == null) { d = new UidDrain(uid); drains.put(uid, d); }
                    d.mah += mah;
                    String rest = um.group(3);
                    if (rest != null && !rest.isEmpty()) {
                        Matcher km = KV_FLOAT_RE.matcher(rest);
                        while (km.find()) {
                            String kk = km.group(1).toLowerCase(Locale.US);
                            double kv = Double.parseDouble(km.group(2));
                            if ("cpu".equals(kk)) d.cpuMah += kv;
                            else if ("wake".equals(kk) || "wakelock".equals(kk)) d.wakeMah += kv;
                            else if ("mobile".equals(kk) || "radio".equals(kk) || "cellular".equals(kk)) d.mobileMah += kv;
                            else if ("wifi".equals(kk)) d.wifiMah += kv;
                            else if ("gps".equals(kk) || "gnss".equals(kk)) d.gpsMah += kv;
                            else if ("bg".equals(kk) || "background".equals(kk)) d.bgMah += kv;
                        }
                    }
                }
            } else if (section == 2) {
                if (s.startsWith("Wake lock ")) {
                    String rest = s.substring("Wake lock ".length()).trim();
                    int sp = rest.indexOf(' ');
                    if (sp <= 0) continue;
                    Integer uid = parseBattUid(rest.substring(0, sp));
                    if (uid == null) continue;
                    String afterUid = rest.substring(sp + 1);
                    Matcher wm = WAKELOCK_END_RE.matcher(afterUid);
                    int lastStart = -1;
                    String durStr = null, cntStr = null;
                    while (wm.find()) {
                        lastStart = wm.start();
                        durStr = wm.group(1);
                        cntStr = wm.group(2);
                    }
                    if (lastStart <= 0 || durStr == null) continue;
                    String tag = afterUid.substring(0, lastStart).trim();
                    long ws = parseBattDurSec(durStr);
                    int wc = 0;
                    try { wc = Integer.parseInt(cntStr); } catch (Throwable ignored) { }
                    if (ws <= 0 && wc <= 0) continue;
                    UidDrain d = drains.get(uid);
                    if (d == null) { d = new UidDrain(uid); drains.put(uid, d); }
                    d.wakeS += ws;
                    d.wakeCount += wc;
                    if (ws > d.topWakeS || d.topWake == null) {
                        d.topWakeS = ws;
                        String cleanTag = tag.replaceAll("[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+", "<acct>")
                                .replaceAll("\\d{7,}", "<id>");
                        d.topWake = cut(cleanTag, 72);
                    }
                }
            }
        }

        Map<String, Long> fgByPkg = new HashMap<>();
        try {
            UsageStatsManager usm = (UsageStatsManager) ctx.getSystemService(Context.USAGE_STATS_SERVICE);
            if (usm != null) {
                long now = System.currentTimeMillis();
                long spanMs = onBatteryS > 0 ? Math.min(onBatteryS * 1000L, 7L * 86_400_000L) : 86_400_000L;
                List<UsageStats> stats = usm.queryUsageStats(UsageStatsManager.INTERVAL_DAILY, now - Math.max(spanMs, 86_400_000L), now);
                if (stats != null) {
                    for (UsageStats u : stats) {
                        long fg = u.getTotalTimeInForeground() / 1000L;
                        if (fg > 0) {
                            Long cur = fgByPkg.get(u.getPackageName());
                            fgByPkg.put(u.getPackageName(), (cur == null ? 0L : cur) + fg);
                        }
                    }
                }
            }
        } catch (Throwable ignored) { }

        List<UidDrain> all = new ArrayList<>();
        for (UidDrain d : drains.values()) {
            if (d.mah >= 0.1 || d.wakeS >= 5) all.add(d);
        }
        List<UidDrain> byMah = new ArrayList<>(all);
        Collections.sort(byMah, (a, z) -> Double.compare(z.mah, a.mah));
        List<UidDrain> byWake = new ArrayList<>(all);
        Collections.sort(byWake, (a, z) -> Long.compare(z.wakeS, a.wakeS));

        Set<Integer> keep = new LinkedHashSet<>();
        for (int i = 0; i < Math.min(14, byMah.size()); i++) {
            if (byMah.get(i).mah >= 0.1) keep.add(byMah.get(i).uid);
        }
        for (int i = 0; i < byWake.size() && keep.size() < 20; i++) {
            if (byWake.get(i).wakeS >= 5) keep.add(byWake.get(i).uid);
        }
        List<UidDrain> picked = new ArrayList<>();
        for (UidDrain d : all) if (keep.contains(d.uid)) picked.add(d);
        Collections.sort(picked, (a, z) -> {
            int c = Double.compare(z.mah, a.mah);
            return c != 0 ? c : Long.compare(z.wakeS, a.wakeS);
        });

        JSONObject o = new JSONObject();
        if (onBatteryS > 0) put(o, "on_battery_s", onBatteryS);
        if (screenOnS > 0) put(o, "screen_on_s", screenOnS);
        if (capacityMah > 0) put(o, "capacity_mah", round1(capacityMah));
        if (computedMah > 0) put(o, "computed_mah", round1(computedMah));
        if (screenMah > 0) put(o, "screen_mah", round1(screenMah));
        if (idleMah > 0) put(o, "idle_mah", round1(idleMah));
        if (!picked.isEmpty()) {
            JSONArray items = new JSONArray();
            for (UidDrain d : picked) {
                String[] id = resolveUid(pm, uidCache, d.uid);
                JSONObject it = new JSONObject();
                put(it, "uid", d.uid);
                put(it, "pkg", id[0]);
                if (!id[1].equals(id[0])) put(it, "label", id[1]);
                if (d.mah > 0) put(it, "mah", round1(d.mah));
                if (d.bgMah > 0) put(it, "bg_mah", round1(d.bgMah));
                if (d.cpuMah > 0) put(it, "cpu_mah", round1(d.cpuMah));
                if (d.wakeMah > 0) put(it, "wake_mah", round1(d.wakeMah));
                if (d.mobileMah > 0) put(it, "mobile_mah", round1(d.mobileMah));
                if (d.wifiMah > 0) put(it, "wifi_mah", round1(d.wifiMah));
                if (d.gpsMah > 0) put(it, "gps_mah", round1(d.gpsMah));
                if (d.wakeS > 0) put(it, "wake_s", d.wakeS);
                if (d.wakeCount > 0) put(it, "wake_count", d.wakeCount);
                if (d.topWake != null) put(it, "top_wake", d.topWake);
                Long fg = fgByPkg.get(id[0]);
                if (fg != null && fg > 0) put(it, "fg_s", fg);
                items.put(it);
            }
            put(o, "items", items);
        }
        return o;
    }

    /* Enum & string helpers. */
    static double round1(double v) { return Math.round(v * 10.0) / 10.0; }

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

    static String callState(int s) {
        switch (s) {
            case TelephonyManager.CALL_STATE_IDLE: return "idle";
            case TelephonyManager.CALL_STATE_RINGING: return "ringing";
            case TelephonyManager.CALL_STATE_OFFHOOK: return "offhook";
            default: return null;
        }
    }

    static String dataState(int s) {
        switch (s) {
            case TelephonyManager.DATA_DISCONNECTED: return "disconnected";
            case TelephonyManager.DATA_CONNECTING: return "connecting";
            case TelephonyManager.DATA_CONNECTED: return "connected";
            case TelephonyManager.DATA_SUSPENDED: return "suspended";
            case 4: return "disconnecting";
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

    static String wifiSecurity(int s) {
        switch (s) {
            case 0: return "open";
            case 1: return "wep";
            case 2: return "wpa2";
            case 3: return "eap";
            case 4: return "wpa3";
            case 5: return "eap-b";
            case 6: return "owe";
            default: return null;
        }
    }

    static Integer scanWidthMhz(int w) {
        switch (w) {
            case 0: return 20;
            case 1: return 40;
            case 2: return 80;
            case 3: case 4: return 160;
            case 5: return 320;
            default: return null;
        }
    }

    static String scanCaps(String c) {
        if (c == null) return null;
        if (c.contains("SAE")) return "wpa3";
        if (c.contains("EAP")) return "eap";
        if (c.contains("PSK")) return "wpa2";
        if (c.contains("OWE")) return "owe";
        if (c.contains("WEP")) return "wep";
        return "open";
    }

    static String btState(int s) {
        switch (s) {
            case BluetoothAdapter.STATE_OFF: return "off";
            case BluetoothAdapter.STATE_ON: return "on";
            case BluetoothAdapter.STATE_TURNING_ON: return "turning-on";
            case BluetoothAdapter.STATE_TURNING_OFF: return "turning-off";
            default: return null;
        }
    }

    static String btType(int t) {
        switch (t) {
            case BluetoothDevice.DEVICE_TYPE_CLASSIC: return "classic";
            case BluetoothDevice.DEVICE_TYPE_LE: return "le";
            case BluetoothDevice.DEVICE_TYPE_DUAL: return "dual";
            default: return null;
        }
    }

    static String btMajorClass(int c) {
        switch (c) {
            case BluetoothClass.Device.Major.AUDIO_VIDEO: return "audio";
            case BluetoothClass.Device.Major.COMPUTER: return "computer";
            case BluetoothClass.Device.Major.PHONE: return "phone";
            case BluetoothClass.Device.Major.PERIPHERAL: return "peripheral";
            case BluetoothClass.Device.Major.WEARABLE: return "wearable";
            case BluetoothClass.Device.Major.HEALTH: return "health";
            case BluetoothClass.Device.Major.IMAGING: return "imaging";
            default: return null;
        }
    }

    static String audioMode(int m) {
        switch (m) {
            case AudioManager.MODE_NORMAL: return "normal";
            case AudioManager.MODE_RINGTONE: return "ringtone";
            case AudioManager.MODE_IN_CALL: return "in-call";
            case AudioManager.MODE_IN_COMMUNICATION: return "in-communication";
            case 4: return "call-screening";
            default: return null;
        }
    }

    static String audioDeviceType(int t) {
        switch (t) {
            case AudioDeviceInfo.TYPE_BUILTIN_EARPIECE: return "earpiece";
            case AudioDeviceInfo.TYPE_BUILTIN_SPEAKER: return "speaker";
            case AudioDeviceInfo.TYPE_WIRED_HEADSET: return "wired-headset";
            case AudioDeviceInfo.TYPE_WIRED_HEADPHONES: return "wired-headphones";
            case AudioDeviceInfo.TYPE_BLUETOOTH_SCO: return "bt-sco";
            case AudioDeviceInfo.TYPE_BLUETOOTH_A2DP: return "bt-a2dp";
            case AudioDeviceInfo.TYPE_USB_DEVICE: case AudioDeviceInfo.TYPE_USB_HEADSET: return "usb";
            case AudioDeviceInfo.TYPE_BUILTIN_MIC: return "mic";
            case AudioDeviceInfo.TYPE_TELEPHONY: return "telephony";
            case 26: return "ble-headset";
            case 27: return "ble-speaker";
            default: return "dev-" + t;
        }
    }

    static String playbackState(int s) {
        switch (s) {
            case PlaybackState.STATE_PLAYING: return "playing";
            case PlaybackState.STATE_PAUSED: return "paused";
            case PlaybackState.STATE_STOPPED: return "stopped";
            case PlaybackState.STATE_BUFFERING: return "buffering";
            default: return "other";
        }
    }

    static String displayState(int s) {
        switch (s) {
            case Display.STATE_OFF: return "off";
            case Display.STATE_ON: return "on";
            case Display.STATE_DOZE: case Display.STATE_DOZE_SUSPEND: return "doze";
            case Display.STATE_ON_SUSPEND: return "suspend";
            default: return null;
        }
    }

    static String batteryStatus(int s) {
        switch (s) {
            case BatteryManager.BATTERY_STATUS_CHARGING: return "charging";
            case BatteryManager.BATTERY_STATUS_DISCHARGING: return "discharging";
            case BatteryManager.BATTERY_STATUS_NOT_CHARGING: return "not-charging";
            case BatteryManager.BATTERY_STATUS_FULL: return "full";
            default: return null;
        }
    }

    static Object nz(int v) { return v == UNAVAILABLE || v == Integer.MIN_VALUE ? null : v; }

    static String str(CharSequence s) { return s == null || s.length() == 0 ? null : s.toString(); }

    static String cut(String s, int max) {
        if (s == null || s.isEmpty()) return null;
        return s.length() > max ? s.substring(0, max) : s;
    }

    static void put(JSONObject o, String k, Object v) {
        try { if (v != null) o.put(k, v); } catch (Throwable ignored) { }
    }

    static void err(JSONObject errs, String k, String msg) {
        if (errs == null || msg == null || msg.isEmpty()) return;
        // Scrub any 7+ digit sequences so an exception never echoes an ID or number.
        String safe = msg.replaceAll("\\d{7,}", "<digits>");
        put(errs, k, safe);
    }

    static void opt(JSONObject o, String k, Get g) {
        try {
            Object v = g.get();
            if (v instanceof String && ((String) v).isEmpty()) return;
            put(o, k, v);
        } catch (Throwable ignored) { }
    }

    static void optErr(JSONObject o, JSONObject errs, String errKey, String k, Get g) {
        try {
            Object v = g.get();
            if (v instanceof String && ((String) v).isEmpty()) return;
            put(o, k, v);
        } catch (Throwable t) {
            err(errs, errKey, short_(t));
        }
    }

    static void part(JSONObject o, JSONObject errs, String k, Get g) {
        try {
            Object v = g.get();
            put(o, k, v);
        } catch (Throwable t) {
            err(errs, k, short_(t));
        }
    }

    static String short_(Throwable t) {
        while (t.getCause() != null && t.getCause() != t) t = t.getCause();
        String s = t.getClass().getSimpleName() + (t.getMessage() == null ? "" : ": " + t.getMessage());
        return s.length() > 160 ? s.substring(0, 160) : s;
    }
}
