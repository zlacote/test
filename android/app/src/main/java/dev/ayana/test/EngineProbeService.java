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
 * be measured instead of guessed.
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
                File out = new File(getFilesDir(), "engine-mem.txt");
                try (FileOutputStream o = new FileOutputStream(out)) {
                    o.write(sb.toString().getBytes(StandardCharsets.UTF_8));
                }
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
