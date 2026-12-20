package com.gkeyes.lhasa26.core;

/**
 * 提权路径：只保留 99491（CVE-2026-99491 WACOM real_cred 链）。
 *
 * <p>历史 98260（POSIX timer UAF）渠道已移除：新内核对它已修补，旧设备也不再支持。键名写进
 * SharedPreferences（{@code root_path}），必须保持稳定；旧版遗留值或未知值一律归一到
 * {@link #WACOM_99491}。
 */
public enum RootPath {
    WACOM_99491("WACOM_99491", "99491 · WACOM real_cred", "99491", true);

    /** 未选择 / 选择非法 / 旧版遗留值时的路径。 */
    public static final RootPath DEFAULT = WACOM_99491;

    private final String key;
    private final String label;
    private final String channel;
    private final boolean cve99491;

    RootPath(String key, String label, String channel, boolean cve99491) {
        this.key = key;
        this.label = label;
        this.channel = channel;
        this.cve99491 = cve99491;
    }

    /** 持久化键：`WACOM_99491`。 */
    public String key() {
        return key;
    }

    /** UI 展示名。 */
    public String label() {
        return label;
    }

    /** 日志通道前缀：`[99491]`。 */
    public String channel() {
        return "[" + channel + "]";
    }

    public boolean isCve99491() {
        return cve99491;
    }

    /** 解析持久化值；null / 空白 / 未知值 / 旧 98260 值都归一到 99491。 */
    public static RootPath fromKey(String stored) {
        return WACOM_99491;
    }
}
