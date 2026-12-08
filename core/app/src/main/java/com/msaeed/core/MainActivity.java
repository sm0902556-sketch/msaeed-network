package com.msaeed.core;

// Abo Jaser Core — تطبيق الموبايل
// M saeed — واتساب 01123840671

import android.app.Activity;
import android.content.Context;
import android.content.Intent;
import android.content.SharedPreferences;
import android.net.Uri;
import android.os.Bundle;
import android.webkit.CookieManager;
import android.webkit.JavascriptInterface;
import android.webkit.ValueCallback;
import android.webkit.WebChromeClient;
import android.webkit.WebResourceError;
import android.webkit.WebResourceRequest;
import android.webkit.WebSettings;
import android.webkit.WebView;
import android.webkit.WebViewClient;
import java.io.BufferedReader;
import java.io.InputStreamReader;
import java.net.HttpURLConnection;
import java.net.Inet4Address;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.net.NetworkInterface;
import java.net.Socket;
import java.net.URL;
import java.util.ArrayList;
import java.util.Collections;
import java.util.List;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.TimeUnit;
import org.json.JSONArray;
import org.json.JSONObject;

public class MainActivity extends Activity {
    private WebView web;
    private SharedPreferences prefs;
    private Native nat;
    private Alerts alerts;
    private ValueCallback<Uri[]> fileCb;

    @Override
    protected void onActivityResult(int req, int res, Intent data) {
        if (req == 77 && fileCb != null) { Uri u = (res == RESULT_OK && data != null) ? data.getData() : null; fileCb.onReceiveValue(u == null ? null : new Uri[]{u}); fileCb = null; return; }
        super.onActivityResult(req, res, data);
    }

    @Override
    protected void onCreate(Bundle b) {
        super.onCreate(b);
        prefs = getSharedPreferences("msc", Context.MODE_PRIVATE);
        nat = new Native(this);
        alerts = new Alerts(this);
        // إذن الإشعارات (أندرويد 13 وطالع)
        if (android.os.Build.VERSION.SDK_INT >= 33 && checkSelfPermission("android.permission.POST_NOTIFICATIONS") != android.content.pm.PackageManager.PERMISSION_GRANTED) requestPermissions(new String[]{"android.permission.POST_NOTIFICATIONS"}, 5);
        web = new WebView(this);
        web.setBackgroundColor(0xFF0B0F17);
        setContentView(web);
        WebSettings s = web.getSettings();
        s.setJavaScriptEnabled(true);
        s.setDomStorageEnabled(true);
        s.setDatabaseEnabled(true);
        s.setMixedContentMode(WebSettings.MIXED_CONTENT_ALWAYS_ALLOW);
        s.setAllowFileAccess(true);
        s.setAllowFileAccessFromFileURLs(true);
        CookieManager.getInstance().setAcceptCookie(true);
        web.addJavascriptInterface(new Bridge(), "MSC");
        web.setWebChromeClient(new WebChromeClient() {
            // اختيار ملف (استرجاع الباك أب)
            @Override
            public boolean onShowFileChooser(WebView v, ValueCallback<Uri[]> cb, FileChooserParams p) {
                if (fileCb != null) fileCb.onReceiveValue(null);
                fileCb = cb;
                try { Intent i = new Intent(Intent.ACTION_GET_CONTENT); i.addCategory(Intent.CATEGORY_OPENABLE); i.setType("*/*"); startActivityForResult(Intent.createChooser(i, "اختار ملف الباك أب"), 77); }
                catch (Exception e) { fileCb = null; return false; }
                return true;
            }
        });
        web.setWebViewClient(new WebViewClient() {
            @Override
            public boolean shouldOverrideUrlLoading(WebView v, WebResourceRequest r) {
                Uri u = r.getUrl();
                String server = prefs.getString("server", "");
                String scheme = u.getScheme();
                // روابط واتساب والروابط الخارجية تفتح برا التطبيق
                if ("file".equals(scheme)) return false;
                if (!server.isEmpty() && u.toString().startsWith(server)) return false;
                try { startActivity(new Intent(Intent.ACTION_VIEW, u)); } catch (Exception e) { }
                return true;
            }
            @Override
            public void onReceivedError(WebView v, WebResourceRequest r, WebResourceError e) {
                if (r.isForMainFrame() && !"local".equals(prefs.getString("mode", ""))) showSetup("offline");
            }
        });
        // قبل الفتح: يشيّك على تحديث للتطبيق الأول
        web.loadUrl("file:///android_asset/setup.html?mode=check");
        new Thread(this::checkAppUpdate).start();
    }

    static final String APP_VERSION = "1.8.11";
    static int verNum(String v) { int n = 0; for (String p : v.replaceAll("[^0-9.]", "").split("\\.")) { try { n = n * 1000 + Integer.parseInt(p); } catch (Exception e) { n *= 1000; } } return n; }

    private void checkAppUpdate() {
        String newVer = null, url = null;
        try {
            HttpURLConnection c = (HttpURLConnection) new URL("https://api.github.com/repos/sm0902556-sketch/amana-feed/releases/tags/core-apk-latest").openConnection();
            c.setConnectTimeout(6000); c.setReadTimeout(8000); c.setRequestProperty("User-Agent", "msaeed-core-app");
            BufferedReader r = new BufferedReader(new InputStreamReader(c.getInputStream()));
            StringBuilder sb = new StringBuilder(); String l; while ((l = r.readLine()) != null) sb.append(l);
            // ريليس ثابت اسمه core-apk-latest فيه آخر APK، واسم الملف فيه رقم النسخة
            JSONArray as = new JSONObject(sb.toString()).getJSONArray("assets");
            for (int k = 0; k < as.length(); k++) {
                String n = as.getJSONObject(k).optString("name");
                java.util.regex.Matcher m = java.util.regex.Pattern.compile("([0-9]+\\.[0-9]+\\.[0-9]+)\\.apk$").matcher(n);
                if (m.find() && (newVer == null || verNum(m.group(1)) > verNum(newVer))) { newVer = m.group(1); url = as.getJSONObject(k).optString("browser_download_url"); }
            }
        } catch (Exception e) { }
        final String nv = newVer, nu = url;
        runOnUiThread(() -> {
            if (nv != null && nu != null && verNum(nv) > verNum(APP_VERSION)) {
                web.loadUrl("file:///android_asset/setup.html?mode=update&v=" + Uri.encode(nv) + "&u=" + Uri.encode(nu) + "&cur=" + APP_VERSION);
            } else route();
        });
    }

    // بعد التأكد من تحديث التطبيق: يفتح حسب الوضع (الموبايل لوحده / الكمبيوتر)
    private void route() {
        String mode = prefs.getString("mode", "");
        if ("local".equals(mode)) {
            web.loadUrl("file:///android_asset/setup.html?mode=check&t=www");
            new Thread(() -> {
                String bundled = bundledWww(), have = nat.wwwVersion();
                String cur = (have != null && verNum(have) > verNum(bundled)) ? have : bundled;
                nat.updateWww(cur); // قبل الفتح: ينزّل آخر نسخة من البرنامج
                have = nat.wwwVersion();
                final String url = (have != null && verNum(have) >= verNum(bundled)) ? "file://" + new java.io.File(nat.www, "index.html").getPath() : "file:///android_asset/www/index.html";
                runOnUiThread(() -> web.loadUrl(url));
            }).start();
        } else if ("server".equals(mode) || !prefs.getString("server", "").isEmpty()) {
            String server = prefs.getString("server", "");
            if (server.isEmpty()) showSetup(""); else web.loadUrl(server);
        } else showSetup("");
    }
    private String bundledWww() {
        try { return new String(Native.readAll(getAssets().open("www/www.version")), "UTF-8").trim(); } catch (Exception e) { return "0.0.0"; }
    }

    private void showSetup(String reason) {
        String server = prefs.getString("server", "");
        web.loadUrl("file:///android_asset/setup.html?r=" + Uri.encode(reason) + "&s=" + Uri.encode(server));
    }

    class Bridge {
        @JavascriptInterface
        public void setServer(final String url) {
            prefs.edit().putString("server", url).putString("mode", "server").apply();
            runOnUiThread(() -> web.loadUrl(url));
        }
        @JavascriptInterface
        public String server() { return prefs.getString("server", ""); }
        @JavascriptInterface
        public String mode() { return prefs.getString("mode", ""); }
        @JavascriptInterface
        public void setMode(final String m) { prefs.edit().putString("mode", m).apply(); runOnUiThread(MainActivity.this::route); }

        /* ---- ملفات البرنامج ---- */
        @JavascriptInterface public boolean fsExists(String p) { return nat.exists(p); }
        @JavascriptInterface public String fsRead(String p) { return nat.read(p); }
        @JavascriptInterface public void fsWrite(String p, String t) { nat.write(p, t); }
        @JavascriptInterface public void fsRename(String a, String b) { nat.rename(a, b); }
        @JavascriptInterface public void fsDelete(String p) { nat.delete(p); }
        @JavascriptInterface public String fsList(String p) { return nat.list(p); }

        /* ---- شبكة (بترجع النتيجة لـ __msnCb) ---- */
        @JavascriptInterface public void tcpAsync(final String id, final String host, final int port, final int to) {
            nat.pool.submit(() -> { try { cb(id, true, String.valueOf(nat.tcp(host, port, to))); } catch (Exception e) { cb(id, false, String.valueOf(e.getMessage())); } });
        }
        @JavascriptInterface public void pingAsync(final String id, final String host, final int to) {
            nat.pool.submit(() -> cb(id, true, nat.ping(host, to)));
        }
        @JavascriptInterface public void httpProbeAsync(final String id, final String url, final int to) {
            nat.pool.submit(() -> { try { cb(id, true, nat.httpProbe(url, to)); } catch (Exception e) { cb(id, false, String.valueOf(e.getMessage())); } });
        }
        @JavascriptInterface public void telnetAsync(final String id, final String host, final String user, final String pass, final String cmd, final int to) {
            nat.pool.submit(() -> { try { cb(id, true, nat.telnet(host, user, pass, cmd, to)); } catch (Exception e) { cb(id, false, String.valueOf(e.getMessage())); } });
        }
        @JavascriptInterface public void rosAsync(final String id, final String host, final int port, final String user, final String pass, final String cmds, final int to) {
            nat.pool.submit(() -> { try { cb(id, true, nat.ros(host, port, user, pass, cmds, to)); } catch (Exception e) { cb(id, false, String.valueOf(e.getMessage())); } });
        }
        /* ---- الإشعارات الصوتية ---- */
        @JavascriptInterface public void notify(String title, String body, String lvl) { alerts.notify(title, body, lvl); }
        @JavascriptInterface public void speak(String text) { alerts.speak(text); }
        @JavascriptInterface public void alarm() { alerts.alarm(); }
        @JavascriptInterface public void keepAlive(boolean on) {
            Intent i = new Intent(MainActivity.this, KeepAlive.class);
            try { if (on) startForegroundService(i); else stopService(i); } catch (Exception e) { }
        }
        @JavascriptInterface public String saveFile(String name, String text) { return nat.saveDownload(name, text); }

        @JavascriptInterface public void sshAsync(final String id, final String host, final String user, final String pass, final String cmd, final int to, final int port) {
            nat.pool.submit(() -> { try { cb(id, true, nat.ssh(host, user, pass, cmd, to, port)); } catch (Exception e) { cb(id, false, String.valueOf(e.getMessage())); } });
        }
        @JavascriptInterface public void httpAsync(final String id, final String method, final String url, final String headers, final String body) {
            nat.pool.submit(() -> { try { cb(id, true, Native.http(method, url, headers, body)); } catch (Exception e) { cb(id, false, String.valueOf(e.getMessage())); } });
        }
        @JavascriptInterface
        public void changeServer() { runOnUiThread(() -> web.loadUrl("file:///android_asset/setup.html?mode=choose")); }
        @JavascriptInterface
        public String version() { return APP_VERSION; }
        @JavascriptInterface
        public void openUrl(final String u) { runOnUiThread(() -> { try { startActivity(new Intent(Intent.ACTION_VIEW, Uri.parse(u))); } catch (Exception e) { } }); }

        // عناوين الموبايل على كل الشبكات (واي فاي / VPN)
        @JavascriptInterface
        public String myIps() {
            JSONArray a = new JSONArray();
            try {
                for (NetworkInterface ni : Collections.list(NetworkInterface.getNetworkInterfaces())) {
                    if (!ni.isUp() || ni.isLoopback()) continue;
                    for (InetAddress ad : Collections.list(ni.getInetAddresses()))
                        if (ad instanceof Inet4Address) { JSONObject o = new JSONObject(); o.put("ip", ad.getHostAddress()); o.put("iface", ni.getName()); a.put(o); }
                }
            } catch (Exception e) { }
            return a.toString();
        }

        // بيدور على البرنامج (بورت 8585) في كل الشبكات اللي الموبايل عليها
        @JavascriptInterface
        public void discover(final String extra) {
            new Thread(() -> {
                JSONArray found = new JSONArray();
                try {
                    List<String> prefixes = new ArrayList<>();
                    JSONArray ips = new JSONArray(myIps());
                    for (int i = 0; i < ips.length(); i++) {
                        String ip = ips.getJSONObject(i).getString("ip");
                        String p = ip.substring(0, ip.lastIndexOf('.') + 1);
                        if (!prefixes.contains(p)) prefixes.add(p);
                    }
                    if (extra != null) for (String e : extra.split(",")) { e = e.trim(); if (e.matches("\\d+\\.\\d+\\.\\d+\\.") && !prefixes.contains(e)) prefixes.add(e); }
                    ExecutorService ex = Executors.newFixedThreadPool(64);
                    final List<String> hits = Collections.synchronizedList(new ArrayList<>());
                    for (String p : prefixes) for (int h = 1; h < 255; h++) {
                        final String host = p + h;
                        ex.submit(() -> {
                            try (Socket so = new Socket()) { so.connect(new InetSocketAddress(host, 8585), 700); } catch (Exception e) { return; }
                            try {
                                HttpURLConnection c = (HttpURLConnection) new URL("http://" + host + ":8585/api/license").openConnection();
                                c.setConnectTimeout(1500); c.setReadTimeout(2000);
                                BufferedReader r = new BufferedReader(new InputStreamReader(c.getInputStream()));
                                StringBuilder sb = new StringBuilder(); String l; while ((l = r.readLine()) != null) sb.append(l);
                                if (sb.toString().contains("msaeed") || sb.toString().contains("Abo Jaser Core")) hits.add(host);
                            } catch (Exception e) { }
                        });
                    }
                    ex.shutdown(); ex.awaitTermination(40, TimeUnit.SECONDS);
                    for (String h : hits) found.put(h);
                    JSONObject res = new JSONObject(); res.put("found", found); res.put("ips", new JSONArray(myIps())); res.put("scanned", new JSONArray(prefixes));
                    final String js = "window.onDiscover(" + res.toString() + ")";
                    runOnUiThread(() -> web.evaluateJavascript(js, null));
                } catch (Exception e) {
                    runOnUiThread(() -> web.evaluateJavascript("window.onDiscover({found:[],ips:[],scanned:[],error:true})", null));
                }
            }).start();
        }

        // بيجرب عنوان معين ويقول المشكلة فين
        @JavascriptInterface
        public void test(final String url) {
            new Thread(() -> {
                String msg;
                try {
                    URL u = new URL(url + "api/hello");
                    try (Socket so = new Socket()) { so.connect(new InetSocketAddress(u.getHost(), u.getPort() > 0 ? u.getPort() : 80), 3000); }
                    catch (Exception e) { msg = "noport"; final String j = "window.onTest('" + msg + "')"; runOnUiThread(() -> web.evaluateJavascript(j, null)); return; }
                    HttpURLConnection c = (HttpURLConnection) u.openConnection(); c.setConnectTimeout(3000); c.setReadTimeout(4000);
                    int code = c.getResponseCode();
                    BufferedReader r = new BufferedReader(new InputStreamReader(code < 400 ? c.getInputStream() : c.getErrorStream()));
                    StringBuilder sb = new StringBuilder(); String l; while ((l = r.readLine()) != null) sb.append(l);
                    msg = sb.toString().contains("msaeed") || sb.toString().contains("Abo Jaser Core") ? "ok" : (sb.toString().toLowerCase().contains("hotspot") || sb.toString().toLowerCase().contains("login") ? "hotspot" : "other");
                } catch (Exception e) { msg = "error"; }
                final String j = "window.onTest('" + msg + "')";
                runOnUiThread(() -> web.evaluateJavascript(j, null));
            }).start();
        }
    }

    void cb(String id, boolean ok, String data) {
        final String js = "window.__mscCb&&__mscCb(" + JSONObject.quote(id) + "," + ok + "," + JSONObject.quote(data == null ? "" : data) + ")";
        runOnUiThread(() -> web.evaluateJavascript(js, null));
    }

    @Override
    public void onBackPressed() {
        if (web.canGoBack()) web.goBack(); else super.onBackPressed();
    }
}
