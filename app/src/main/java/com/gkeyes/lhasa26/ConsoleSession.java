package com.gkeyes.lhasa26;

/** Main-thread display state. Raw text stays in memory, with no persisted history. */
final class ConsoleSession {
    private static final int MAX_CHARS = 60_000;
    private static final int RETAIN_CHARS = 40_000;
    private final StringBuilder buffer = new StringBuilder();
    private String cached = "";
    private boolean truncated;
    private long startedAt = -1;
    private long durationMs;
    private int number;

    void begin(long nowMs) {
        number++;
        startedAt = nowMs;
        durationMs = 0;
        buffer.setLength(0);
        cached = "";
        truncated = false;
    }

    void finish(long nowMs) {
        durationMs = elapsedMs(nowMs);
        startedAt = -1;
    }

    long elapsedMs(long nowMs) {
        return startedAt < 0 ? durationMs : Math.max(0, nowMs - startedAt);
    }

    void append(String value) {
        if (value == null || value.isEmpty()) return;
        // Never retain an orphaned tail of a secret after dropping its key.
        if (value.length() > MAX_CHARS) {
            buffer.setLength(0);
            truncated = true;
            int boundary = value.indexOf('\n', value.length() - RETAIN_CHARS);
            value = boundary < 0 ? "" : value.substring(boundary + 1);
        }
        buffer.append(value);
        if (buffer.length() > MAX_CHARS) {
            int boundary = buffer.indexOf("\n", buffer.length() - RETAIN_CHARS);
            buffer.delete(0, boundary < 0 ? buffer.length() : boundary + 1);
            truncated = true;
        }
        cached = null;
    }

    String text() {
        if (cached == null) {
            cached = truncated ? "[已省略过长或较早的记录]\n" + buffer : buffer.toString();
        }
        return cached;
    }

    LogReport snapshot(String version, long nowMs, boolean details) {
        int lines = 0;
        for (int i = 0; i < buffer.length(); i++) {
            if (buffer.charAt(i) == '\n') lines++;
        }
        if (buffer.length() > 0 && buffer.charAt(buffer.length() - 1) != '\n') lines++;
        return new LogReport(version, number, elapsedMs(nowMs), lines, truncated,
                details ? buffer.toString() : null);
    }
}
