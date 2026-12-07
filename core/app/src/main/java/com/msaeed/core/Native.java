package com.msaeed.core;

// الحاجات اللي محرك M saeed Core (engine.js) محتاجها من الموبايل:
// ملفات، Ping، فحص بورت، HTTP، SSH، تلنت، RouterOS API، وتحديث الواجهة
// المبرمج محمد سعيد — واتساب 01123840671

import android.content.ContentValues;
import android.content.Context;
import android.net.Uri;
import android.os.Build;
import android.os.Environment;
import android.provider.MediaStore;
import com.jcraft.jsch.ChannelExec;
import com.jcraft.jsch.JSch;
import com.jcraft.jsch.Session;
import com.jcraft.jsch.UIKeyboardInteractive;
import com.jcraft.jsch.UserInfo;
import java.io.BufferedReader;
import java.io.ByteArrayOutputStream;
import java.io.File;
import java.io.FileInputStream;
import java.io.FileOutputStream;
import java.io.InputStream;
import java.io.InputStreamReader;
import java.io.OutputStream;
import java.net.HttpURLConnection;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.net.Socket;
import java.net.URL;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.cert.X509Certificate;
import java.util.ArrayList;
import java.util.Iterator;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.regex.Matcher;
import java.util.regex.Pattern;
import javax.net.ssl.HostnameVerifier;
import javax.net.ssl.HttpsURLConnection;
import javax.net.ssl.SSLContext;
import javax.net.ssl.TrustManager;
import javax.net.ssl.X509TrustManager;
import org.json.JSONArray;
import org.json.JSONObject;

public class Native {
    final Context ctx;
    final File root;   // داتا البرنامج
    final File www;    // نسخة الواجهة المحدّثة
    final ExecutorService pool = Executors.newFixedThreadPool(64);

    static {
        // أجهزة قديمة (dropbear / airOS / DD-WRT) محتاجة خوارزميات قديمة
        JSch.setConfig("kex", JSch.getConfig("kex") + ",diffie-hellman-group14-sha1,diffie-hellman-group-exchange-sha1,diffie-hellman-group1-sha1");
        JSch.setConfig("server_host_key", JSch.getConfig("server_host_key") + ",ssh-rsa,ssh-dss");
        JSch.setConfig("cipher.s2c", JSch.getConfig("cipher.s2c") + ",aes128-cbc,aes256-cbc,3des-cbc");
        JSch.setConfig("cipher.c2s", JSch.getConfig("cipher.c2s") + ",aes128-cbc,aes256-cbc,3des-cbc");
        JSch.setConfig("StrictHostKeyChecking", "no");
    }

    Native(Context c) { ctx = c; root = new File(c.getFilesDir(), "core"); www = new File(c.getFilesDir(), "www"); root.mkdirs(); www.mkdirs(); }

    File f(String p) {
        String s = p.replace('\\', '/');
        if (s.contains("..")) throw new RuntimeException("bad path");
        File x = new File(root, s.replaceAll("^/+", ""));
        x.getParentFile().mkdirs();
        return x;
    }

    /* ---------- ملفات ---------- */
    boolean exists(String p) { return f(p).exists(); }
    String read(String p) {
        try { File x = f(p); if (!x.exists() || x.isDirectory()) return null; return new String(readAll(new FileInputStream(x)), StandardCharsets.UTF_8); } catch (Exception e) { return null; }
    }
    void write(String p, String t) {
        try { File x = f(p); File tmp = new File(x.getPath() + ".tmp"); try (OutputStream o = new FileOutputStream(tmp)) { o.write(t.getBytes(StandardCharsets.UTF_8)); } if (!tmp.renameTo(x)) { x.delete(); tmp.renameTo(x); } } catch (Exception e) { }
    }
    void rename(String a, String b) { File x = f(a), y = f(b); y.delete(); x.renameTo(y); }
    void delete(String p) { f(p).delete(); }
    String list(String p) { JSONArray a = new JSONArray(); String[] n = f(p).list(); if (n != null) for (String s : n) a.put(s); return a.toString(); }

    static byte[] readAll(InputStream in) throws Exception {
        ByteArrayOutputStream b = new ByteArrayOutputStream(); byte[] buf = new byte[16384]; int n;
        while ((n = in.read(buf)) > 0) b.write(buf, 0, n); in.close(); return b.toByteArray();
    }

    // بيحفظ ملف (باك أب / إعدادات) في التنزيلات
    String saveDownload(String name, String text) {
        try {
            name = name.replaceAll("[^A-Za-z0-9._-]", "_");
            byte[] data = text.getBytes(StandardCharsets.UTF_8);
            if (Build.VERSION.SDK_INT >= 29) {
                ContentValues v = new ContentValues();
                v.put(MediaStore.Downloads.DISPLAY_NAME, name);
                v.put(MediaStore.Downloads.MIME_TYPE, "application/octet-stream");
                v.put(MediaStore.Downloads.RELATIVE_PATH, Environment.DIRECTORY_DOWNLOADS + "/MSaeedCore");
                Uri u = ctx.getContentResolver().insert(MediaStore.Downloads.EXTERNAL_CONTENT_URI, v);
                try (OutputStream o = ctx.getContentResolver().openOutputStream(u)) { o.write(data); }
                return "Download/MSaeedCore/" + name;
            }
            File d = ctx.getExternalFilesDir(Environment.DIRECTORY_DOWNLOADS); d.mkdirs();
            File x = new File(d, name); try (OutputStream o = new FileOutputStream(x)) { o.write(data); }
            return x.getPath();
        } catch (Exception e) { return null; }
    }

    /* ---------- Ping ---------- */
    // بيرجع زمن الرد بالـ ms أو "" لو مفيش رد
    String ping(String host, int timeout) {
        int sec = Math.max(1, (int) Math.ceil(timeout / 1000.0));
        try {
            long t0 = System.currentTimeMillis();
            Process p = new ProcessBuilder("/system/bin/ping", "-c", "1", "-W", String.valueOf(sec), host).redirectErrorStream(true).start();
            String out = new String(readAll(p.getInputStream()), StandardCharsets.UTF_8);
            int code = p.waitFor();
            if (code == 0 && out.toLowerCase().contains("ttl=")) {
                Matcher m = Pattern.compile("time[=<]\\s*([\\d.]+)").matcher(out);
                return m.find() ? m.group(1) : String.valueOf(Math.max(1, System.currentTimeMillis() - t0));
            }
            if (code == 1 || code == 2) return "";
        } catch (Exception e) { }
        try { long t0 = System.currentTimeMillis(); if (InetAddress.getByName(host).isReachable(timeout)) return String.valueOf(Math.max(1, System.currentTimeMillis() - t0)); } catch (Exception e) { }
        return "";
    }

    /* ---------- فحص بورت ---------- */
    long tcp(String host, int port, int timeout) throws Exception {
        long t0 = System.currentTimeMillis();
        try (Socket s = new Socket()) { s.connect(new InetSocketAddress(host, port), Math.max(300, timeout)); }
        return Math.max(1, System.currentTimeMillis() - t0);
    }

    /* ---------- HTTP لبصمة الجهاز (بيقبل الشهادات الذاتية ومش بيتبع التحويل) ---------- */
    static SSLContext trustAll;
    static {
        try {
            trustAll = SSLContext.getInstance("TLS");
            trustAll.init(null, new TrustManager[]{ new X509TrustManager() {
                public void checkClientTrusted(X509Certificate[] c, String a) { }
                public void checkServerTrusted(X509Certificate[] c, String a) { }
                public X509Certificate[] getAcceptedIssuers() { return new X509Certificate[0]; }
            } }, new java.security.SecureRandom());
        } catch (Exception e) { trustAll = null; }
    }
    String httpProbe(String url, int timeout) throws Exception {
        long t0 = System.currentTimeMillis();
        HttpURLConnection c = (HttpURLConnection) new URL(url).openConnection();
        if (c instanceof HttpsURLConnection && trustAll != null) {
            ((HttpsURLConnection) c).setSSLSocketFactory(trustAll.getSocketFactory());
            ((HttpsURLConnection) c).setHostnameVerifier((HostnameVerifier) (h, s) -> true);
        }
        c.setInstanceFollowRedirects(false); c.setConnectTimeout(timeout); c.setReadTimeout(timeout);
        c.setRequestProperty("User-Agent", "Mozilla/5.0 msaeed-core");
        int code = c.getResponseCode();
        JSONObject h = new JSONObject();
        for (Map.Entry<String, List<String>> e : c.getHeaderFields().entrySet()) if (e.getKey() != null && !e.getValue().isEmpty()) h.put(e.getKey().toLowerCase(), e.getValue().get(0));
        String body = "";
        try {
            InputStream in = code < 400 ? c.getInputStream() : c.getErrorStream();
            if (in != null) { ByteArrayOutputStream b = new ByteArrayOutputStream(); byte[] buf = new byte[8192]; int n; while (b.size() < 65536 && (n = in.read(buf)) > 0) b.write(buf, 0, n); in.close(); body = new String(b.toByteArray(), StandardCharsets.ISO_8859_1); }
        } catch (Exception e) { }
        c.disconnect();
        JSONObject r = new JSONObject(); r.put("status", code); r.put("headers", h); r.put("body", body); r.put("rtt", System.currentTimeMillis() - t0);
        return r.toString();
    }

    /* ---------- SSH ---------- */
    String ssh(String host, String user, final String pass, String cmd, int timeout, int port) throws Exception {
        JSch j = new JSch();
        Session s = j.getSession(user, host, port > 0 ? port : 22);
        s.setPassword(pass);
        s.setUserInfo(new KI(pass));
        s.setConfig("PreferredAuthentications", "password,keyboard-interactive");
        s.setTimeout(Math.max(5000, timeout));
        s.connect(8000);
        try {
            ChannelExec ch = (ChannelExec) s.openChannel("exec");
            ch.setCommand(cmd);
            ByteArrayOutputStream err = new ByteArrayOutputStream();
            ch.setErrStream(err);
            InputStream in = ch.getInputStream();
            ch.connect(8000);
            ByteArrayOutputStream out = new ByteArrayOutputStream(); byte[] buf = new byte[8192];
            long end = System.currentTimeMillis() + timeout;
            while (true) {
                while (in.available() > 0) { int n = in.read(buf); if (n < 0) break; out.write(buf, 0, n); }
                if (ch.isClosed()) { while (in.available() > 0) { int n = in.read(buf); if (n < 0) break; out.write(buf, 0, n); } break; }
                if (System.currentTimeMillis() > end) { ch.disconnect(); throw new Exception("timeout"); }
                if (out.size() > 4000000) break;
                Thread.sleep(30);
            }
            ch.disconnect();
            String r = out.toString("UTF-8"), e = err.toString("UTF-8");
            return e.isEmpty() ? r : r + "\n" + e;
        } finally { s.disconnect(); }
    }
    static class KI implements UserInfo, UIKeyboardInteractive {
        final String p; KI(String p) { this.p = p; }
        public String getPassphrase() { return null; } public String getPassword() { return p; }
        public boolean promptPassword(String m) { return true; } public boolean promptPassphrase(String m) { return false; }
        public boolean promptYesNo(String m) { return true; } public void showMessage(String m) { }
        public String[] promptKeyboardInteractive(String d, String n, String i, String[] pr, boolean[] e) { String[] r = new String[pr.length]; for (int k = 0; k < r.length; k++) r[k] = p; return r; }
    }

    /* ---------- تلنت (Realtek القديم) ---------- */
    String telnet(String host, String user, String pass, String cmd, int timeout) throws Exception {
        try (Socket s = new Socket()) {
            s.connect(new InetSocketAddress(host, 23), 4000); s.setSoTimeout(400);
            InputStream in = s.getInputStream(); OutputStream o = s.getOutputStream();
            StringBuilder buf = new StringBuilder(), out = new StringBuilder(); int stage = 0;
            long end = System.currentTimeMillis() + timeout; byte[] b = new byte[4096];
            while (System.currentTimeMillis() < end) {
                int n; try { n = in.read(b); } catch (java.net.SocketTimeoutException e) { n = 0; }
                if (n < 0) break;
                for (int i = 0; i < n; i++) {
                    int x = b[i] & 255;
                    if (x == 255 && i + 2 < n) { int verb = b[i + 1] & 255, opt = b[i + 2] & 255; if (verb == 253) o.write(new byte[]{(byte) 255, (byte) 252, (byte) opt}); else if (verb == 251) o.write(new byte[]{(byte) 255, (byte) 254, (byte) opt}); i += 2; continue; }
                    buf.append((char) x); if (stage >= 3) out.append((char) x);
                }
                String t = buf.toString().replaceAll("\\s+$", "");
                if (stage == 0 && t.toLowerCase().matches("(?s).*(login|username)\\s*:$")) { stage = 1; buf.setLength(0); o.write((user + "\r\n").getBytes()); }
                else if (stage <= 1 && t.toLowerCase().matches("(?s).*password\\s*:$")) { stage = 2; buf.setLength(0); o.write((pass + "\r\n").getBytes()); }
                else if (stage == 2 && t.matches("(?s).*[#$>]$")) { if (t.toLowerCase().matches("(?s).*(incorrect|fail|denied).*")) throw new Exception("auth failed"); stage = 3; buf.setLength(0); o.write((cmd + "\r\n").getBytes()); }
                else if (stage == 3 && t.matches("(?s).*[#$>]$") && out.length() > cmd.length() + 2) { try { o.write("exit\r\n".getBytes()); } catch (Exception e) { } return out.toString(); }
                o.flush();
            }
            if (stage >= 3) return out.toString();
            throw new Exception(stage == 0 ? "timeout" : "auth failed");
        }
    }

    /* ---------- MikroTik RouterOS API ---------- */
    static void rosWord(OutputStream o, String w) throws Exception {
        byte[] b = w.getBytes(StandardCharsets.UTF_8); int l = b.length;
        if (l < 0x80) o.write(l);
        else if (l < 0x4000) { l |= 0x8000; o.write((l >> 8) & 255); o.write(l & 255); }
        else if (l < 0x200000) { l |= 0xC00000; o.write((l >> 16) & 255); o.write((l >> 8) & 255); o.write(l & 255); }
        else { l |= 0xE0000000; o.write((l >> 24) & 255); o.write((l >> 16) & 255); o.write((l >> 8) & 255); o.write(l & 255); }
        o.write(b);
    }
    static int rd(InputStream in) throws Exception { int c = in.read(); if (c < 0) throw new Exception("connection closed"); return c; }
    static String rosRead(InputStream in) throws Exception {
        int c = rd(in), l;
        if ((c & 0x80) == 0) l = c;
        else if ((c & 0xC0) == 0x80) l = ((c & 0x3F) << 8) | rd(in);
        else if ((c & 0xE0) == 0xC0) l = ((c & 0x1F) << 16) | (rd(in) << 8) | rd(in);
        else if ((c & 0xF0) == 0xE0) l = ((c & 0x0F) << 24) | (rd(in) << 16) | (rd(in) << 8) | rd(in);
        else l = (rd(in) << 24) | (rd(in) << 16) | (rd(in) << 8) | rd(in);
        byte[] b = new byte[l]; int off = 0; while (off < l) { int n = in.read(b, off, l - off); if (n < 0) throw new Exception("connection closed"); off += n; }
        return new String(b, StandardCharsets.UTF_8);
    }
    // بيبعت جملة ويرجع الردود (!re) لحد !done — ولو !trap يرمي خطأ
    static JSONArray rosTalk(InputStream in, OutputStream o, List<String> words) throws Exception {
        for (String w : words) rosWord(o, w); o.write(0); o.flush();
        JSONArray rows = new JSONArray(); String trap = null; boolean fatal = false;
        while (true) {
            List<String> s = new ArrayList<>(); String w; while (!(w = rosRead(in)).isEmpty()) s.add(w);
            if (s.isEmpty()) continue;
            String type = s.get(0); JSONObject row = new JSONObject();
            for (int i = 1; i < s.size(); i++) { String x = s.get(i); if (x.startsWith("=")) { int k = x.indexOf('=', 1); if (k > 0) row.put(x.substring(1, k), x.substring(k + 1)); } }
            if (type.equals("!re")) rows.put(row);
            else if (type.equals("!trap")) trap = row.optString("message", "error");
            else if (type.equals("!fatal")) { fatal = true; trap = s.size() > 1 ? s.get(1) : "fatal"; break; }
            else if (type.equals("!done")) { if (row.has("ret")) { JSONObject r = new JSONObject(); r.put("ret", row.getString("ret")); rows.put(r); } break; }
        }
        if (trap != null) throw new Exception(fatal ? trap : trap);
        return rows;
    }
    String ros(String host, int port, String user, String pass, String cmdsJson, int timeout) throws Exception {
        JSONArray cmds = new JSONArray(cmdsJson);
        try (Socket s = new Socket()) {
            s.connect(new InetSocketAddress(host, port > 0 ? port : 8728), Math.max(2000, Math.min(timeout, 8000)));
            s.setSoTimeout(Math.max(3000, timeout));
            InputStream in = s.getInputStream(); OutputStream o = s.getOutputStream();
            List<String> login = new ArrayList<>(); login.add("/login"); login.add("=name=" + user); login.add("=password=" + pass);
            JSONArray lr;
            try { lr = rosTalk(in, o, login); } catch (Exception e) { throw new Exception("cannot log in: " + e.getMessage()); }
            // RouterOS قديم (قبل 6.43) بيرجع challenge
            if (lr.length() > 0 && lr.getJSONObject(0).has("ret")) {
                String ch = lr.getJSONObject(0).getString("ret");
                byte[] chb = new byte[ch.length() / 2]; for (int i = 0; i < chb.length; i++) chb[i] = (byte) Integer.parseInt(ch.substring(i * 2, i * 2 + 2), 16);
                MessageDigest md = MessageDigest.getInstance("MD5"); md.update((byte) 0); md.update(pass.getBytes(StandardCharsets.UTF_8)); md.update(chb);
                StringBuilder hx = new StringBuilder("00"); for (byte x : md.digest()) hx.append(String.format("%02x", x));
                List<String> l2 = new ArrayList<>(); l2.add("/login"); l2.add("=name=" + user); l2.add("=response=" + hx);
                try { rosTalk(in, o, l2); } catch (Exception e) { throw new Exception("cannot log in: " + e.getMessage()); }
            }
            JSONArray out = new JSONArray();
            for (int i = 0; i < cmds.length(); i++) {
                JSONArray c = cmds.getJSONArray(i); List<String> w = new ArrayList<>();
                for (int k = 0; k < c.length(); k++) w.add(c.getString(k));
                if (w.get(0).equals("/system/reboot")) { for (String x : w) rosWord(o, x); o.write(0); o.flush(); out.put(new JSONArray()); continue; }
                out.put(rosTalk(in, o, w));
            }
            return out.toString();
        }
    }

    /* ---------- HTTP عام (تليجرام وغيره) ---------- */
    static String http(String method, String url, String headers, String body) throws Exception {
        HttpURLConnection c = (HttpURLConnection) new URL(url).openConnection();
        c.setRequestMethod(method); c.setConnectTimeout(15000); c.setReadTimeout(40000);
        c.setRequestProperty("User-Agent", "msaeed-core-app");
        JSONObject h = new JSONObject(headers == null || headers.isEmpty() ? "{}" : headers);
        for (Iterator<String> it = h.keys(); it.hasNext(); ) { String k = it.next(); c.setRequestProperty(k, h.getString(k)); }
        if (body != null && !body.isEmpty() && !"GET".equals(method)) { c.setDoOutput(true); try (OutputStream o = c.getOutputStream()) { o.write(body.getBytes(StandardCharsets.UTF_8)); } }
        int code = c.getResponseCode();
        InputStream in = code < 400 ? c.getInputStream() : c.getErrorStream();
        String txt = in == null ? "" : new String(readAll(in), StandardCharsets.UTF_8);
        JSONObject r = new JSONObject(); r.put("status", code); r.put("body", txt);
        return r.toString();
    }
    static byte[] httpBytes(String url) throws Exception {
        HttpURLConnection c = (HttpURLConnection) new URL(url).openConnection();
        c.setConnectTimeout(15000); c.setReadTimeout(60000); c.setRequestProperty("User-Agent", "msaeed-core-app");
        if (c.getResponseCode() != 200) throw new Exception("HTTP " + c.getResponseCode());
        return readAll(c.getInputStream());
    }
    static String sha256(byte[] b) throws Exception {
        StringBuilder s = new StringBuilder(); for (byte x : MessageDigest.getInstance("SHA-256").digest(b)) s.append(String.format("%02x", x)); return s.toString();
    }

    /* ---------- تحديث الواجهة والمحرك من GitHub (نفس version.json بتاع الكمبيوتر) ---------- */
    static final String REPO = "sm0902556-sketch/msaeed-network";
    static final String DIR = "core/";
    String updateWww(String currentVer) {
        try {
            String sha = "main";
            try { HttpURLConnection c = (HttpURLConnection) new URL("https://api.github.com/repos/" + REPO + "/commits/main").openConnection();
                c.setRequestProperty("Accept", "application/vnd.github.sha"); c.setRequestProperty("User-Agent", "msaeed-core-app"); c.setConnectTimeout(8000); c.setReadTimeout(8000);
                String t = new String(readAll(c.getInputStream()), StandardCharsets.UTF_8).trim(); if (t.matches("[0-9a-f]{40}")) sha = t; } catch (Exception e) { }
            String base = "https://raw.githubusercontent.com/" + REPO + "/" + sha + "/" + DIR;
            JSONObject v = new JSONObject(new String(httpBytes(base + "version.json?t=" + System.currentTimeMillis()), StandardCharsets.UTF_8));
            String ver = v.getString("version");
            if (MainActivity.verNum(ver) <= MainActivity.verNum(currentVer)) return null;
            JSONObject files = v.getJSONObject("files");
            File tmp = new File(www.getParentFile(), "www_new"); deleteDir(tmp); tmp.mkdirs();
            for (Iterator<String> it = files.keys(); it.hasNext(); ) {
                String name = it.next();
                if (!name.startsWith("public/") || name.contains("..")) continue;
                byte[] b = httpBytes(base + name + "?v=" + ver);
                if (!sha256(b).equals(files.getString(name))) throw new Exception("hash " + name);
                File out = new File(tmp, name.substring(7)); out.getParentFile().mkdirs();
                try (OutputStream o = new FileOutputStream(out)) { o.write(b); }
            }
            if (!new File(tmp, "index.html").exists() || !new File(tmp, "engine.js").exists()) return null;
            try (OutputStream o = new FileOutputStream(new File(tmp, "www.version"))) { o.write(ver.getBytes(StandardCharsets.UTF_8)); }
            deleteDir(www); tmp.renameTo(www);
            return ver;
        } catch (Exception e) { return null; }
    }
    String wwwVersion() {
        try { File f = new File(www, "www.version"); if (f.exists() && new File(www, "index.html").exists()) return new String(readAll(new FileInputStream(f)), StandardCharsets.UTF_8).trim(); } catch (Exception e) { }
        return null;
    }
    static void deleteDir(File d) { File[] l = d.listFiles(); if (l != null) for (File x : l) { if (x.isDirectory()) deleteDir(x); x.delete(); } d.delete(); }
}
