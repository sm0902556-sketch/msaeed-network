package com.msaeed.core;

// بيخلي التطبيق شغال في الخلفية علشان المراقبة والإنذار مايقفوش والموبايل مقفول
// المبرمج محمد سعيد — واتساب 01123840671

import android.app.Notification;
import android.app.PendingIntent;
import android.app.Service;
import android.content.Intent;
import android.content.pm.ServiceInfo;
import android.os.Build;
import android.os.IBinder;
import android.os.PowerManager;

public class KeepAlive extends Service {
    PowerManager.WakeLock wl;

    @Override
    public int onStartCommand(Intent intent, int flags, int startId) {
        Alerts.channels(this);
        PendingIntent pi = PendingIntent.getActivity(this, 0, new Intent(this, MainActivity.class).addFlags(Intent.FLAG_ACTIVITY_SINGLE_TOP), PendingIntent.FLAG_IMMUTABLE);
        Notification n = new Notification.Builder(this, Alerts.CH_KEEP)
            .setSmallIcon(android.R.drawable.stat_notify_sync_noanim)
            .setContentTitle("M saeed Core شغال")
            .setContentText("بيراقب الشبكة وهينبهك بالصوت لو جهاز وقع")
            .setOngoing(true).setContentIntent(pi).build();
        try {
            if (Build.VERSION.SDK_INT >= 34) startForeground(7, n, ServiceInfo.FOREGROUND_SERVICE_TYPE_SPECIAL_USE);
            else startForeground(7, n);
        } catch (Exception e) { stopSelf(); return START_NOT_STICKY; }
        if (wl == null) {
            wl = ((PowerManager) getSystemService(POWER_SERVICE)).newWakeLock(PowerManager.PARTIAL_WAKE_LOCK, "msaeedcore:keep");
            wl.setReferenceCounted(false); wl.acquire();
        }
        return START_STICKY;
    }

    @Override
    public void onDestroy() { if (wl != null && wl.isHeld()) wl.release(); super.onDestroy(); }

    @Override
    public IBinder onBind(Intent i) { return null; }
}
