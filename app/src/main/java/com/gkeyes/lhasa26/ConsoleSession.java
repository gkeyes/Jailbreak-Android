package com.gkeyes.lhasa26;

/** Main-thread display state. Raw text stays in memory, with no persisted history. */
final class ConsoleSession {
    static final int KIND_NONE = 0;
    static final int KIND_RUN = 1;
    static final int KIND_RETRY = 2;
    static final int KIND_DIAGNOSE = 3;
    static final int KIND_MAINTENANCE = 4;

    private static final int MAX_CHARS = 60_000;
    private static final int RETAIN_CHARS = 40_000;
    private final StringBuilder buffer = new StringBuilder();
    private String cached = "";
    private boolean truncated;
    private long startedAt = -1;
    private long durationMs;
    private int number;
    private int kind = KIND_NONE;

    /**
     * 会话开始时的路径快照。
     *
     * <p>只快照「当时选了哪条路径」：设备信息在导出时取（冷启动时可能还没回来），
     * 链上结果由引擎在会话结束时提供。混用导出时的当前值会把旧会话说成新路径。
     */
    private String rootPathKey = "";

    void begin(long nowMs) {
        begin(nowMs, "", KIND_NONE);
    }

    void begin(long nowMs, String rootPathKey, int kind) {
        number++;
        startedAt = nowMs;
        durationMs = 0;
        buffer.setLength(0);
        cached = "";
        truncated = false;
        this.rootPathKey = rootPathKey == null ? "" : rootPathKey;
        this.kind = kind;
    }

    int kind() {
        return kind;
    }

    /** 只有完整提权链与 KernelSU 重试会带链上结果。 */
    boolean chainSession() {
        return kind == KIND_RUN || kind == KIND_RETRY;
    }

    /** 整链耗时只对完整提权链有意义；重试只跑了接管那一段。 */
    boolean reportsChainElapsed() {
        return kind == KIND_RUN;
    }

    /**
     * 99491 相关会话才需要 profile 哈希。
     *
     * <p>判定必须用**会话开始时的路径**（重试会话记的是被重试的那条链），
     * 不能用导出那一刻用户选中的路径——否则跑完切路径再导出会误带或误漏。
     */
    boolean profileRelevant(String activePath) {
        if (!chainSession()) {
            return false;
        }
        return ConsoleState.PATH_WACOM_99491.equals(rootPathKey)
                || ConsoleState.PATH_WACOM_99491.equals(activePath);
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
        return snapshot(version, nowMs, details, LogReport.ChainResult.NONE,
                null, null, null);
    }

    LogReport snapshot(String version, long nowMs, boolean details, LogReport.ChainResult chain) {
        return snapshot(version, nowMs, details, chain, null, null, null);
    }

    /**
     * @param chain   引擎在会话结束时给出的链上结果；本会话不跑链时会被忽略
     * @param device  设备信息在导出时取：冷启动时会话开始那一刻可能还是占位符
     */
    LogReport snapshot(String version, long nowMs, boolean details, LogReport.ChainResult chain,
                       String device, String build, String kernel) {
        int lines = 0;
        for (int i = 0; i < buffer.length(); i++) {
            if (buffer.charAt(i) == '\n') lines++;
        }
        if (buffer.length() > 0 && buffer.charAt(buffer.length() - 1) != '\n') lines++;
        // text() 在截断时会多显示一行提示，摘要的行数要跟界面对得上。
        if (truncated) lines++;
        LogReport.ChainResult result = chainSession() && chain != null
                ? chain : LogReport.ChainResult.NONE;
        // 只有完整提权链会话才谈得上「实际执行的路径」：重试与会话开始时是同一个选择。
        String activePath = kind == KIND_RUN ? result.activePath : null;
        LogReport.Attribution attribution = new LogReport.Attribution(
                kind, rootPathKey, activePath,
                reportsChainElapsed() ? result.chainElapsedMs : -1L,
                result.stage, result.profileSha, device, build, kernel);
        return new LogReport(version, number, elapsedMs(nowMs), lines, truncated,
                details ? buffer.toString() : null, attribution);
    }
}
