package dev.ayana.test;

import android.app.Service;
import android.content.Intent;
import android.os.IBinder;

import java.io.BufferedReader;
import java.io.File;
import java.io.FileOutputStream;
import java.io.FileReader;
import java.io.IOException;
import java.nio.charset.StandardCharsets;

/**
 * Runs in its own Android process (":engine") and records what an empty
 * engine process costs in memory, so the cost of one engine per session can
 * be measured instead of guessed. It also starts a native child process and
 * records its pid, so the test can check whether a process of another
 * Android process of the app can be traced (the keeper's role).
 */
public class EngineProbeService extends Service {
    @Override
    public int onStartCommand(Intent intent, int flags, int startId) {
        new Thread(() -> {
            try {
                Thread.sleep(1000);
                StringBuilder sb = new StringBuilder("engine process (empty service): ");
                try (BufferedReader r = new BufferedReader(new FileReader("/proc/self/smaps_rollup"))) {
                    String line;
                    while ((line = r.readLine()) != null) {
                        if (line.startsWith("Rss:") || line.startsWith("Pss:") || line.startsWith("Pss_Anon:")
                                || line.startsWith("Private_Dirty:") || line.startsWith("Swap:")) {
                            sb.append(line.replaceAll("\\s+", " ")).append("; ");
                        }
                    }
                }
                File pidFile = new File(getFilesDir(), "engine-child.pid");
                //noinspection ResultOfMethodCallIgnored
                pidFile.delete();
                new ProcessBuilder("/system/bin/sh", "-c",
                        "echo $$ > '" + pidFile.getAbsolutePath() + "'; exec /system/bin/sleep 120").start();
                File out = new File(getFilesDir(), "engine-mem.txt");
                try (FileOutputStream o = new FileOutputStream(out)) {
                    o.write(sb.toString().getBytes(StandardCharsets.UTF_8));
                }
                Thread.sleep(120000);
            } catch (InterruptedException | IOException e) {
                // the activity reports the missing file
            }
            stopSelf();
        }).start();
        return START_NOT_STICKY;
    }

    @Override
    public IBinder onBind(Intent intent) {
        return null;
    }
}
