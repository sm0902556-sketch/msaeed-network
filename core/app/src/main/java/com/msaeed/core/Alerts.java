package com.msaeed.core;

// الإشعارات الصوتية على الموبايل: إشعار بصوت المنبه للواقع، صوت عادي للباقي، ونطق بالعربي
// M saeed — واتساب 01123840671

import android.app.Notification;
import android.app.NotificationChannel;
import android.app.NotificationManager;
import android.app.PendingIntent;
import android.content.Context;
import android.content.Intent;
import android.media.AudioAttributes;
import android.media.AudioManager;
import android.media.RingtoneManager;
import android.media.ToneGenerator;
import android.net.Uri;
import android.os.Build;
import android.speech.tts.TextToSpeech;
import java.util.Locale;

public class Alerts {
    static final String CH_CRIT = "msc_crit3", CH_INFO = "msc_info", CH_KEEP = "msc_keep";
    final Context ctx; TextToSpeech tts; boolean ttsOk = false; int nid = 100;

    Alerts(Context c) {
        ctx = c.getApplicationContext();
        channels(ctx);
        tts = new TextToSpeech(ctx, st -> {
            if (st == TextToSpeech.SUCCESS) {
                int r = tts.setLanguage(new Locale("ar", "EG"));
                if (r < 0) r = tts.setLanguage(new Locale("ar"));
                ttsOk = r >= 0;
                tts.setAudioAttributes(new AudioAttributes.Builder().setUsage(AudioAttributes.USAGE_ALARM).setContentType(AudioAttributes.CONTENT_TYPE_SPEECH).build());
            }
        });
    }

    static void channels(Context c) {
        NotificationManager nm = c.getSystemService(NotificationManager.class);
        NotificationChannel crit = new NotificationChannel(CH_CRIT, "إنذار جهاز واقع", NotificationManager.IMPORTANCE_HIGH);
        // رنة إشعار قصيرة (تكة) بدل نغمة المنبه الطويلة
        Uri tick = RingtoneManager.getDefaultUri(RingtoneManager.TYPE_NOTIFICATION);
        crit.setSound(tick, new AudioAttributes.Builder().setUsage(AudioAttributes.USAGE_NOTIFICATION).setContentType(AudioAttributes.CONTENT_TYPE_SONIFICATION).build());
        crit.enableVibration(true); crit.setVibrationPattern(new long[]{0, 180}); // اهتزازة واحدة قصيرة
        crit.setBypassDnd(true);
        NotificationChannel info = new NotificationChannel(CH_INFO, "تنبيهات الشبكة", NotificationManager.IMPORTANCE_DEFAULT);
        NotificationChannel keep = new NotificationChannel(CH_KEEP, "التشغيل في الخلفية", NotificationManager.IMPORTANCE_MIN);
        keep.setSound(null, null); keep.setShowBadge(false);
        nm.createNotificationChannel(crit); nm.createNotificationChannel(info); nm.createNotificationChannel(keep);
    }

    PendingIntent openApp() {
        Intent i = new Intent(ctx, MainActivity.class).addFlags(Intent.FLAG_ACTIVITY_SINGLE_TOP | Intent.FLAG_ACTIVITY_CLEAR_TOP);
        return PendingIntent.getActivity(ctx, 0, i, PendingIntent.FLAG_IMMUTABLE | PendingIntent.FLAG_UPDATE_CURRENT);
    }

    void notify(String title, String body, String lvl) {
        try {
            boolean crit = "crit".equals(lvl);
            Notification.Builder b = new Notification.Builder(ctx, crit ? CH_CRIT : CH_INFO)
                .setSmallIcon(android.R.drawable.stat_sys_warning)
                .setContentTitle(title).setContentText(body).setStyle(new Notification.BigTextStyle().bigText(body))
                .setAutoCancel(true).setContentIntent(openApp()).setColor(0xFF2F6BED);
            if (crit) b.setCategory(Notification.CATEGORY_ALARM);
            ctx.getSystemService(NotificationManager.class).notify(nid++, b.build());
            if (nid > 400) nid = 100;
        } catch (Exception e) { }
    }

    void speak(String text) {
        if (ttsOk) tts.speak(text, TextToSpeech.QUEUE_ADD, null, "msc" + System.nanoTime());
    }

    // تكة واحدة قصيرة بس (مش إنذار متكرر)
    void alarm() {
        new Thread(() -> {
            try {
                ToneGenerator tg = new ToneGenerator(AudioManager.STREAM_NOTIFICATION, 90);
                tg.startTone(ToneGenerator.TONE_PROP_BEEP, 140);
                Thread.sleep(260);
                tg.release();
            } catch (Exception e) { }
        }).start();
    }
}
