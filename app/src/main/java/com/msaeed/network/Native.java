package com.msaeed.network;

// الحاجات اللي محرك البرنامج (engine.js) محتاجها من الموبايل: ملفات، SSH، فحص بورت، HTTP، وتحديث الواجهة
// المبرمج محمد سعيد — واتساب 01123840671

import android.content.Context;
import com.jcraft.jsch.ChannelExec;
import com.jcraft.jsch.JSch;
import com.jcraft.jsch.Session;
import com.jcraft.jsch.UIKeyboardInteractive;
import com.jcraft.jsch.UserInfo;
import java.io.ByteArrayOutputStream;
import java.io.File;
import java.io.FileInputStream;
import java.io.FileOutputStream;
import java.io.InputStream;
import java.io.OutputStream;
import java.net.HttpURLConnection;
import java.net.InetSocketAddress;
import java.net.Socket;
import java.net.URL;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.util.Iterator;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import org.json.JSONArray;
import org.json.JSONObject;

public class Native {
    final File root;   // داتا البرنامج
    final File www;    // نسخة الواجهة المحدّثة
    final ExecutorService pool = Executors.newFixedThreadPool(48);

    static {
        // أجهزة قديمة (dropbear) محتاجة خوارزميات قديمة
        JSch.setConfig("kex", JSch.getConfig("kex") + ",diffie-hellman-group14-sha1,diffie-hellman-group-exchange-sha1,diffie-hellman-group1-sha1");
        JSch.setConfig("server_host_key", JSch.getConfig("server_host_key") + ",ssh-rsa,ssh-dss");
        JSch.setConfig("cipher.s2c", JSch.getConfig("cipher.s2c") + ",aes128-cbc,aes256-cbc,3des-cbc");
        JSch.setConfig("cipher.c2s", JSch.getConfig("cipher.c2s") + ",aes128-cbc,aes256-cbc,3des-cbc");
        JSch.setConfig("StrictHostKeyChecking", "no");
    }

    Native(Context c) { root = new File(c.getFilesDir(), "msn"); www = new File(c.getFilesDir(), "www"); root.mkdirs(); www.mkdirs(); }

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
        try { File x = f(p); if (!x.exists()) return null; return new String(readAll(new FileInputStream(x)), StandardCharsets.UTF_8); } catch (Exception e) { return null; }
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

    /* ---------- فحص بورت ---------- */
    void tcp(String host, int port, int timeout) throws Exception {
        try (Socket s = new Socket()) { s.connect(new InetSocketAddress(host, port), Math.max(300, timeout)); }
    }

    /* ---------- SSH ---------- */
    String ssh(String host, String user, final String pass, String cmd, int timeout) throws Exception {
        JSch j = new JSch();
        Session s = j.getSession(user, host, 22);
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
                if (out.size() > 2000000) break;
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

    /* ---------- HTTP ---------- */
    static String http(String method, String url, String headers, String body) throws Exception {
        HttpURLConnection c = (HttpURLConnection) new URL(url).openConnection();
        c.setRequestMethod(method); c.setConnectTimeout(15000); c.setReadTimeout(40000);
        c.setRequestProperty("User-Agent", "msaeed-network-app");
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
        c.setConnectTimeout(15000); c.setReadTimeout(60000); c.setRequestProperty("User-Agent", "msaeed-network-app");
        if (c.getResponseCode() != 200) throw new Exception("HTTP " + c.getResponseCode());
        return readAll(c.getInputStream());
    }
    static String sha256(byte[] b) throws Exception {
        StringBuilder s = new StringBuilder(); for (byte x : MessageDigest.getInstance("SHA-256").digest(b)) s.append(String.format("%02x", x)); return s.toString();
    }

    /* ---------- تحديث الواجهة والمحرك من GitHub (نفس version.json بتاع الكمبيوتر) ---------- */
    static final String REPO = "sm0902556-sketch/msaeed-network";
    // بيرجع رقم النسخة اللي اتنزلت، أو null لو مفيش جديد
    String updateWww(String currentVer) {
        try {
            String sha = "main";
            try { HttpURLConnection c = (HttpURLConnection) new URL("https://api.github.com/repos/" + REPO + "/commits/main").openConnection();
                c.setRequestProperty("Accept", "application/vnd.github.sha"); c.setRequestProperty("User-Agent", "msaeed-network-app"); c.setConnectTimeout(8000); c.setReadTimeout(8000);
                String t = new String(readAll(c.getInputStream()), StandardCharsets.UTF_8).trim(); if (t.matches("[0-9a-f]{40}")) sha = t; } catch (Exception e) { }
            String base = "https://raw.githubusercontent.com/" + REPO + "/" + sha + "/";
            JSONObject v = new JSONObject(new String(httpBytes(base + "version.json?t=" + System.currentTimeMillis()), StandardCharsets.UTF_8));
            String ver = v.getString("version");
            if (MainActivity.verNum(ver) <= MainActivity.verNum(currentVer)) return null;
            JSONObject files = v.getJSONObject("files");
            File tmp = new File(www.getParentFile(), "www_new"); deleteDir(tmp); tmp.mkdirs();
            for (Iterator<String> it = files.keys(); it.hasNext(); ) {
                String name = it.next();
                if (!name.startsWith("public/") || name.contains("..")) continue; // الواجهة والمحرك بس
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
