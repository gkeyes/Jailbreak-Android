package com.gkeyes.lhasa26;

import android.content.ContentResolver;
import android.content.ContentValues;
import android.content.Context;
import android.net.Uri;
import android.os.Handler;
import android.os.Looper;
import android.provider.MediaStore;
import android.widget.Toast;

import java.io.IOException;
import java.io.OutputStream;
import java.nio.charset.StandardCharsets;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.atomic.AtomicBoolean;

/** One write at a time across Activity recreation; never hold the Activity in the queue. */
final class LogExporter {
    private static final String DIRECTORY = "Download/lhasa26/";
    private static final ExecutorService IO = Executors.newSingleThreadExecutor(runnable -> {
        Thread thread = new Thread(runnable, "lhasa-log-export");
        thread.setDaemon(true);
        return thread;
    });
    private static final AtomicBoolean SAVING = new AtomicBoolean();

    private LogExporter() {}

    static void save(Context context, LogReport report) {
        Context app = context.getApplicationContext();
        if (!SAVING.compareAndSet(false, true)) {
            notifyUser(app, "正在保存，请稍候");
            return;
        }
        IO.execute(() -> {
            try {
                String name = (report.hasDetails() ? "local-" : "summary-")
                        + System.currentTimeMillis() + ".log";
                write(app.getContentResolver(), name, report.format().getBytes(StandardCharsets.UTF_8));
                notifyUser(app, "已保存到 " + DIRECTORY + name);
            } catch (IOException | RuntimeException failure) {
                // Avoid displaying provider exceptions that contain private paths or content.
                notifyUser(app, "保存失败，请检查下载目录和剩余空间");
            } finally {
                SAVING.set(false);
            }
        });
    }

    private static void write(ContentResolver resolver, String name, byte[] bytes) throws IOException {
        ContentValues values = new ContentValues();
        values.put(MediaStore.Downloads.DISPLAY_NAME, name);
        values.put(MediaStore.Downloads.MIME_TYPE, "text/plain");
        values.put(MediaStore.Downloads.RELATIVE_PATH, DIRECTORY);
        values.put(MediaStore.Downloads.IS_PENDING, 1);
        Uri item = resolver.insert(MediaStore.Downloads.EXTERNAL_CONTENT_URI, values);
        if (item == null) throw new IOException("insert failed");
        try {
            try (OutputStream stream = resolver.openOutputStream(item)) {
                if (stream == null) throw new IOException("open failed");
                stream.write(bytes);
            }
            values.clear();
            values.put(MediaStore.Downloads.IS_PENDING, 0);
            if (resolver.update(item, values, null, null) != 1) throw new IOException("publish failed");
        } catch (IOException | RuntimeException error) {
            try {
                resolver.delete(item, null, null);
            } catch (RuntimeException cleanup) {
                error.addSuppressed(cleanup);
            }
            throw error;
        }
    }

    private static void notifyUser(Context app, String message) {
        new Handler(Looper.getMainLooper()).post(() -> Toast.makeText(app, message, Toast.LENGTH_LONG).show());
    }
}
