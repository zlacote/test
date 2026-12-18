package dev.ayana.test;

import android.app.Notification;
import android.app.NotificationChannel;
import android.app.NotificationManager;
import android.app.Service;
import android.content.Intent;
import android.content.pm.ServiceInfo;
import android.os.IBinder;

import java.io.File;
import java.io.FileOutputStream;
import java.io.IOException;
import java.nio.charset.StandardCharsets;

/**
 * One engine slot: a foreground service in its own Android process
 * (":engineN" in the manifest). The test starts several at once to check
 * that Android runs them side by side, each as a foreground service, and
 * that they can share one notification.
 */
public abstract class EngineSlotService extends Service {
    protected abstract int slot();

    @Override
    public int onStartCommand(Intent intent, int flags, int startId) {
        String result;
        try {
            NotificationManager nm = (NotificationManager) getSystemService(NOTIFICATION_SERVICE);
            nm.createNotificationChannel(new NotificationChannel("engines", "Engines",
                    NotificationManager.IMPORTANCE_LOW));
            Notification n = new Notification.Builder(this, "engines")
                    .setContentTitle("Ayana test engines")
                    .setSmallIcon(android.R.drawable.stat_notify_sync)
                    .build();
            startForeground(1, n, ServiceInfo.FOREGROUND_SERVICE_TYPE_SPECIAL_USE);
            result = "slot " + slot() + ": pid " + android.os.Process.myPid() + ", foreground";
        } catch (RuntimeException e) {
            result = "slot " + slot() + ": " + e;
        }
        try (FileOutputStream o = new FileOutputStream(new File(getFilesDir(), "engine-slot-" + slot() + ".txt"))) {
            o.write(result.getBytes(StandardCharsets.UTF_8));
        } catch (IOException e) {
            // the activity reports the missing file
        }
        new Thread(() -> {
            try {
                Thread.sleep(90000);
            } catch (InterruptedException e) {
                // stop early
            }
            stopSelf();
        }).start();
        return START_NOT_STICKY;
    }

    @Override
    public IBinder onBind(Intent intent) {
        return null;
    }

    public static class Slot0 extends EngineSlotService {
        @Override
        protected int slot() {
            return 0;
        }
    }

    public static class Slot1 extends EngineSlotService {
        @Override
        protected int slot() {
            return 1;
        }
    }

    public static class Slot2 extends EngineSlotService {
        @Override
        protected int slot() {
            return 2;
        }
    }

    public static class Slot3 extends EngineSlotService {
        @Override
        protected int slot() {
            return 3;
        }
    }

    public static class Slot4 extends EngineSlotService {
        @Override
        protected int slot() {
            return 4;
        }
    }

    public static class Slot5 extends EngineSlotService {
        @Override
        protected int slot() {
            return 5;
        }
    }

    public static class Slot6 extends EngineSlotService {
        @Override
        protected int slot() {
            return 6;
        }
    }

    public static class Slot7 extends EngineSlotService {
        @Override
        protected int slot() {
            return 7;
        }
    }
}
