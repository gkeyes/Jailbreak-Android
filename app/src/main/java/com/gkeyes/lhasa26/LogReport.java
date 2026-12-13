package com.gkeyes.lhasa26;

import com.gkeyes.lhasa26.core.LogRedactor;

/** Immutable export snapshot. A summary never carries the raw log into the I/O queue. */
final class LogReport {
    private final String summary;
    private final String detail;

    LogReport(String version, int session, long durationMs, int lines, boolean truncated, String detail) {
        String safeVersion = version != null && version.matches("[A-Za-z0-9._+-]{1,48}")
                ? version : "unknown";
        summary = "app=" + safeVersion + "\nsession=" + session + "\nelapsed_ms=" + durationMs
                + "\nretained_lines=" + lines + "\ntruncated=" + truncated + "\n";
        this.detail = detail;
    }

    boolean hasDetails() {
        return detail != null;
    }

    String format() {
        if (!hasDetails()) return summary;
        return summary + "\n[本地脱敏记录，分享前请人工检查]\n" + LogRedactor.redact(detail);
    }
}
