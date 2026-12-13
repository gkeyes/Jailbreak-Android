package com.gkeyes.lhasa26;

import com.gkeyes.lhasa26.core.LogRedactor;

/**
 * 不可变的导出快照。摘要只由标量拼成，日志原文只出现在明细里。
 *
 * <p>摘要刻意保留「跑的是哪条路径、停在哪一步、profile 是哪个」这类归因字段：
 * 它们不含个人身份信息，却是拿到摘要的人判断问题的前提。
 */
final class LogReport {

    /** 提权链的归因结果；只有真正跑过链的会话才带。 */
    static final class ChainResult {
        static final ChainResult NONE = new ChainResult(null, -1L, null, null);

        final String activePath;
        final long chainElapsedMs;
        final String stage;
        final String profileSha;

        ChainResult(String activePath, long chainElapsedMs, String stage, String profileSha) {
            this.activePath = activePath;
            this.chainElapsedMs = chainElapsedMs;
            this.stage = stage;
            this.profileSha = profileSha;
        }
    }

    /** 归因信息；全部为空时摘要只输出基础统计。 */
    static final class Attribution {
        final int kind;
        final String rootPath;
        final String activePath;
        final long chainElapsedMs;
        final String stage;
        final String profileSha;
        final String device;
        final String build;
        final String kernel;

        Attribution(int kind, String rootPath, String activePath, long chainElapsedMs, String stage,
                    String profileSha, String device, String build, String kernel) {
            this.kind = kind;
            this.rootPath = rootPath;
            this.activePath = activePath;
            this.chainElapsedMs = chainElapsedMs;
            this.stage = stage;
            this.profileSha = profileSha;
            this.device = device;
            this.build = build;
            this.kernel = kernel;
        }
    }

    private final String summary;
    private final String detail;

    LogReport(String version, int session, long durationMs, int lines, boolean truncated,
              String detail, Attribution attribution) {
        String safeVersion = version != null && version.matches("[A-Za-z0-9._+-]{1,48}")
                ? version : "unknown";
        StringBuilder text = new StringBuilder()
                .append("app=").append(safeVersion)
                .append("\nsession=").append(session)
                .append("\nelapsed_ms=").append(durationMs)
                .append("\nretained_lines=").append(lines)
                .append("\ntruncated=").append(truncated).append('\n');
        if (attribution != null) {
            String kind = kindName(attribution.kind);
            if (!kind.isEmpty()) {
                text.append("kind=").append(kind).append('\n');
            }
            append(text, "root_path", attribution.rootPath);
            append(text, "active_path", attribution.activePath);
            if (attribution.chainElapsedMs > 0L) {
                text.append("chain_elapsed_ms=").append(attribution.chainElapsedMs).append('\n');
            }
            append(text, "stage", attribution.stage);
            append(text, "profile_sha256", attribution.profileSha);
            append(text, "device", attribution.device);
            append(text, "build", attribution.build);
            append(text, "kernel", attribution.kernel);
        }
        summary = text.toString();
        this.detail = detail;
    }

    /** 会话类型必须写进摘要：重试会话的 root/active 语义与完整链不同，不能让人靠猜。 */
    private static String kindName(int kind) {
        switch (kind) {
            case ConsoleSession.KIND_RUN:
                return "run";
            case ConsoleSession.KIND_RETRY:
                return "retry_ksu";
            case ConsoleSession.KIND_DIAGNOSE:
                return "diagnose";
            case ConsoleSession.KIND_MAINTENANCE:
                return "maintenance";
            default:
                return "";
        }
    }

    /**
     * 只接受单行、定长的标量：换行会伪造字段，超长值会把文件撑坏。
     */
    private static void append(StringBuilder text, String key, String value) {
        if (value == null) {
            return;
        }
        String flat = value.replace('\r', ' ').replace('\n', ' ')
                .replace('\u2028', ' ').replace('\u2029', ' ').trim();
        if (flat.isEmpty() || "—".equals(flat)) {
            return;
        }
        if (flat.length() > 120) {
            flat = flat.substring(0, 120) + "…";
        }
        text.append(key).append('=').append(flat).append('\n');
    }

    boolean hasDetails() {
        return detail != null;
    }

    String format() {
        if (!hasDetails()) {
            return summary;
        }
        return summary + "\n[本地脱敏记录，分享前请人工检查]\n" + LogRedactor.redact(detail);
    }
}
