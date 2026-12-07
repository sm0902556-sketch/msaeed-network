package com.msaeed.network;

// M saeed Network — تطبيق الموبايل
// المبرمج محمد سعيد — واتساب 01123840671

import android.app.Activity;
import android.content.Context;
import android.content.Intent;
import android.content.SharedPreferences;
import android.net.Uri;
import android.os.Bundle;
import android.webkit.CookieManager;
import android.webkit.JavascriptInterface;
import android.webkit.WebResourceError;
import android.webkit.WebResourceRequest;
import android.webkit.WebSettings;
import android.webkit.WebView;
import android.webkit.WebViewClient;

public class MainActivity extends Activity {
    private WebView web;
    private SharedPreferences prefs;

    @Override
    protected void onCreate(Bundle b) {
        super.onCreate(b);
        prefs = getSharedPreferences("msn", Context.MODE_PRIVATE);
        web = new WebView(this);
        web.setBackgroundColor(0xFF0A0D14);
        setContentView(web);
        WebSettings s = web.getSettings();
        s.setJavaScriptEnabled(true);
        s.setDomStorageEnabled(true);
        s.setDatabaseEnabled(true);
        s.setMixedContentMode(WebSettings.MIXED_CONTENT_ALWAYS_ALLOW);
        CookieManager.getInstance().setAcceptCookie(true);
        web.addJavascriptInterface(new Bridge(), "MSN");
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
                if (r.isForMainFrame()) showSetup("offline");
            }
        });
        String server = prefs.getString("server", "");
        if (server.isEmpty()) showSetup(""); else web.loadUrl(server);
    }

    private void showSetup(String reason) {
        String server = prefs.getString("server", "");
        web.loadUrl("file:///android_asset/setup.html?r=" + Uri.encode(reason) + "&s=" + Uri.encode(server));
    }

    class Bridge {
        @JavascriptInterface
        public void setServer(final String url) {
            prefs.edit().putString("server", url).apply();
            runOnUiThread(() -> web.loadUrl(url));
        }
        @JavascriptInterface
        public void changeServer() { runOnUiThread(() -> showSetup("")); }
        @JavascriptInterface
        public String version() { return "1.0.0"; }
    }

    @Override
    public void onBackPressed() {
        if (web.canGoBack()) web.goBack(); else super.onBackPressed();
    }
}
