package com.gkeyes.lhasa26.core;

import java.io.IOException;
import java.nio.ByteBuffer;
import java.nio.CharBuffer;
import java.nio.charset.CharsetDecoder;
import java.nio.charset.CodingErrorAction;
import java.nio.charset.StandardCharsets;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.Future;
import java.util.concurrent.FutureTask;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.TimeoutException;

public interface CommandExecutor {
    CommandResult run(String command, boolean quiet) throws Exception;

    Process open(String command) throws Exception;

    boolean isAvailable();

    /** Returned by waitWithTimeout when the bounded wait expired. */
    int TIMEOUT = Integer.MIN_VALUE;

    /**
     * 共享守护线程池。
     *
     * 之前每次 run() 都新建 3 个线程（等待 + 两条流 drain），一轮完整流程会产生上千个线程，
     * 在 UAF 堆布局敏感的窗口里制造调度噪声。
     */
    ExecutorService ASYNC_POOL = Executors.newCachedThreadPool(r -> {
        Thread thread = new Thread(r, "lhasa-exec");
        thread.setDaemon(true);
        return thread;
    });

    /** Stops whatever remote process is currently running, if any. */
    default void kill() {
    }

    /** 调用方用完某个 open() 出来的进程后注销它，避免集合里长期残留。 */
    default void release(Process process) {
    }

    /**
     * Waits for a Shizuku-backed process without calling exitValue(). The remote implementation keeps
     * its own exited flag, so the default waitFor(long, TimeUnit) reports completion early and the
     * timeout would never fire; a plain waitFor() on a worker thread is the only reliable option.
     */
    static int waitWithTimeout(Process process, long seconds) throws InterruptedException {
        final FutureTask<Integer> task = new FutureTask<>(() -> process.waitFor());
        ASYNC_POOL.execute(task);
        try {
            return task.get(seconds, TimeUnit.SECONDS);
        } catch (TimeoutException timeout) {
            task.cancel(true);
            try {
                process.destroy();
                process.destroyForcibly();
            } catch (Throwable ignored) {
                // Nothing else to do for a stuck remote process.
            }
            return TIMEOUT;
        } catch (java.util.concurrent.ExecutionException failure) {
            return -1;
        }
    }

    static String readProcessOutput(Process process) throws IOException, InterruptedException {
        StringBuilder output = new StringBuilder();
        Future<?> stdout = ASYNC_POOL.submit(() -> drain(process.getInputStream(), output));
        Future<?> stderr = ASYNC_POOL.submit(() -> drain(process.getErrorStream(), output));
        int exitCode = waitWithTimeout(process, 120L);
        awaitFuture(stdout);
        awaitFuture(stderr);
        if (exitCode == TIMEOUT) {
            throw new IOException("命令超时（120 秒）");
        }
        synchronized (output) {
            return output.toString();
        }
    }

    /**
     * 按 UTF-8 解码整个流，跨 read() 边界的不完整字符留到下一轮，不产生 U+FFFD。
     *
     * <p>之前用 {@code new String(buffer, 0, count)} 走平台默认字符集，
     * 中文日志恰好被 8 KiB 边界切开时会变成两个乱码，按行解析失败。
     */
    static void drain(java.io.InputStream stream, StringBuilder sink) {
        CharsetDecoder decoder = StandardCharsets.UTF_8.newDecoder()
                .onMalformedInput(CodingErrorAction.REPLACE)
                .onUnmappableCharacter(CodingErrorAction.REPLACE);
        byte[] buffer = new byte[8192];
        ByteBuffer pending = ByteBuffer.allocate(buffer.length + 4);
        try (java.io.InputStream input = stream) {
            int count;
            while ((count = input.read(buffer)) >= 0) {
                if (count == 0) {
                    continue;
                }
                pending.put(buffer, 0, count);
                pending.flip();
                // UTF-8 解出的字符数不会超过输入字节数。
                CharBuffer chars = CharBuffer.allocate(pending.remaining() + 4);
                decoder.decode(pending, chars, false);
                chars.flip();
                if (chars.hasRemaining()) {
                    synchronized (sink) {
                        sink.append(chars);
                    }
                }
                pending.compact();
            }
            pending.flip();
            CharBuffer chars = CharBuffer.allocate(pending.remaining() + 4);
            decoder.decode(pending, chars, true);
            decoder.flush(chars);
            chars.flip();
            if (chars.hasRemaining()) {
                synchronized (sink) {
                    sink.append(chars);
                }
            }
        } catch (Exception failure) {
            // 仍然是 best-effort：保留已解出的内容，但要留痕——
            // 否则「读取被中断」和「命令本来就没输出」在日志里长得一样，排障时会误判。
            // stdout/stderr 共用同一个 sink，先补齐换行，避免标记粘到别的流的半行后面。
            synchronized (sink) {
                if (sink.length() > 0 && sink.charAt(sink.length() - 1) != '\n') {
                    sink.append('\n');
                }
                sink.append("[输出读取中断：").append(failure.getClass().getSimpleName()).append("]\n");
            }
        }
    }

    static void awaitFuture(Future<?> future) {
        try {
            future.get(8000L, TimeUnit.MILLISECONDS);
        } catch (InterruptedException interrupted) {
            Thread.currentThread().interrupt();
        } catch (Exception ignored) {
            // Best-effort drain completion.
        }
    }
}
