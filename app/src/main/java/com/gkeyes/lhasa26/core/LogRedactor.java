package com.gkeyes.lhasa26.core;

import java.util.regex.Pattern;

/**
 * 日志导出前的脱敏。
 *
 * 导出的日志会被贴到群里、issue 里，里面不该出现能定位到某个人的东西。
 * 只供用户确认后的本地明细使用；模式匹配无法保证完整匿名，分享摘要不接受日志原文。
 */
public final class LogRedactor {

    private static final String MASK = "***";

    private static final Pattern IPV4 = Pattern.compile(
            "\\b(?:\\d{1,3}\\.){3}\\d{1,3}\\b");
    private static final Pattern MAC = Pattern.compile(
            "\\b[0-9A-Fa-f]{2}(?::[0-9A-Fa-f]{2}){5}\\b");
    private static final Pattern EMAIL = Pattern.compile(
            "(?<![A-Za-z0-9._%+-])[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\\.[A-Za-z]{2,}");
    private static final Pattern CN_MOBILE = Pattern.compile(
            "(?<!\\d)1[3-9]\\d{9}(?!\\d)");
    // 请求头整行取值（值里可能带空格，取到行尾才安全）。
    private static final Pattern HEADER = Pattern.compile(
            "(?i)\\b(authorization|cookie|set-cookie)\\b[\"']?[ \\t]*[=:][^\\r\\n]*");
    // 身份字段只替换值本身，不吞到行尾：`（boot_id=uuid）` 的收尾括号要留住。
    private static final Pattern PRIVATE_FIELD = Pattern.compile(
            "(?i)\\b(device|fingerprint|boot_id|profile_sha256)"
                    + "\\b[\"']?[ \\t]*[=:][ \\t]*(?:\"[^\"\\r\\n]*\"|'[^'\\r\\n]*'"
                    + "|[^\\s,;)\\]}\uFF09\u3011\u300B\u300D]+)");
    private static final Pattern SENSITIVE_KV = Pattern.compile(
            "(?i)\\b(serial|serialno|imei|imsi|android_id|(?:access_|refresh_)?token|password|passwd|secret|api[_-]?key)"
                    + "\\b[\"']?[ \\t]*[=:][ \\t]*(?:[\"'][^\\r\\n]*|\\S+)");
    /**
     * 只打码「够长才像指针」的地址（0x + ≥12 位十六进制，或单独 ≥16 位十六进制）。
     *
     * <p>阈值必须高于 KASLR 位移量级：`slide = 0x1f000000`、`0x400000` 这类是排障必需的
     * 标定值，打掉等于让明细导出失去意义。内核指针 `0xffffffc0...`（16 位）照旧打码。
     */
    private static final Pattern ADDRESS = Pattern.compile(
            "(?i)(?<![a-z0-9])(?:0x[0-9a-f]{12,}|[0-9a-f]{16,})(?![a-z0-9])");
    private static final Pattern IPV6 = Pattern.compile(
            "(?i)(?<![a-z0-9:])(?=[a-f0-9:]*::|(?:[a-f0-9]{1,4}:){3})"
                    + "[a-f0-9:]+(?:\\.[0-9]{1,3}){0,3}(?:%[a-z0-9_.-]+)?");

    private LogRedactor() {
    }

    public static String redact(String text) {
        if (text == null || text.isEmpty()) {
            return text;
        }
        String out = HEADER.matcher(text).replaceAll("$1=" + MASK);
        out = PRIVATE_FIELD.matcher(out).replaceAll("$1=" + MASK);
        out = SENSITIVE_KV.matcher(out).replaceAll("$1=" + MASK);
        out = EMAIL.matcher(out).replaceAll(MASK);
        out = IPV6.matcher(out).replaceAll(MASK);
        out = MAC.matcher(out).replaceAll(MASK);
        out = IPV4.matcher(out).replaceAll(MASK);
        out = ADDRESS.matcher(out).replaceAll(MASK);
        out = CN_MOBILE.matcher(out).replaceAll(MASK);
        return out;
    }
}
