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

    /**
     * 会话开始时的上下文快照。
     *
     * <p>必须在这里定下来：路径、设备信息在导出时可能已经变了，
     * 拿「导出那一刻」的值当归因会给出假信号（例如把「跑完切回 98260」读成自动回退）。
     */
    private String rootPathKey = "";
    private boolean chainSession;
    private String device;
    private String build;
    private String kernel;

    void begin(long nowMs) {
        begin(nowMs, "", false, null, null, null);
    }

    void begin(long nowMs, String rootPathKey, boolean chainSession,
               String device, String build, String kernel) {
        number++;
        startedAt = nowMs;
        durationMs = 0;
        buffer.setLength(0);
        cached = "";
        truncated = false;
        this.rootPathKey = rootPathKey == null ? "" : rootPathKey;
        this.chainSession = chainSession;
        this.device = device;
        this.build = build;
        this.kernel = kernel;
    }

    /** 本次会话是否跑过提权链；诊断、维护、清理都不算。 */
    boolean chainSession() {
        return chainSession;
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
        return snapshot(version, nowMs, details, LogReport.ChainResult.NONE);
    }

    LogReport snapshot(String version, long nowMs, boolean details, LogReport.ChainResult chain) {
        int lines = 0;
        for (int i = 0; i < buffer.length(); i++) {
            if (buffer.charAt(i) == '\n') lines++;
        }
        if (buffer.length() > 0 && buffer.charAt(buffer.length() - 1) != '\n') lines++;
        // text() 在截断时会多显示一行提示，摘要的行数要跟界面对得上。
        if (truncated) lines++;
        LogReport.ChainResult result = chainSession && chain != null ? chain : LogReport.ChainResult.NONE;
        LogReport.Attribution attribution = new LogReport.Attribution(
                rootPathKey, result.activePath, result.chainElapsedMs, result.stage,
                result.profileSha, device, build, kernel);
        return new LogReport(version, number, elapsedMs(nowMs), lines, truncated,
                details ? buffer.toString() : null, attribution);
    }
}
