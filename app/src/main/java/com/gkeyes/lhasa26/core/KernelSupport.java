package com.gkeyes.lhasa26.core;

import java.util.Locale;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

public final class KernelSupport {
    public static final String[] SUPPORTED_KERNELS = {
            "6.18.21-android17-5-g805aa6adea19-abogki565292102-4k",
            "6.18.21-android17-5-g284297031c53-abogki553682993-4k",
            "6.18.21-android17-5-g1d099fcb35e0-abogki538445360-4k",
            "6.18.21-android17-5-gc3cd730ba182-abogki587179908-4k"
    };

    /**
     * 98260（POSIX timer UAF）只在这些内核上成立。
     *
     * <p>gc3cd730ba182 是 HyperOS OS4.0.100.1 Beta，已合入上游 POSIX timer 修复
     * （酷安 Oxygen Root v4.4.3 更新说明同样确认默认链不再适用），因此该内核只能走 99491。
     */
    public static final String[] TIMER_98260_KERNELS = {
            "6.18.21-android17-5-g805aa6adea19-abogki565292102-4k",
            "6.18.21-android17-5-g284297031c53-abogki553682993-4k",
            "6.18.21-android17-5-g1d099fcb35e0-abogki538445360-4k"
    };

    /**
     * `slide=0x…`；上游用 printf("%#lx") 输出，slide 为 0 时实际打印的是 `slide=0`，
     * 所以这里不强制 0x 前缀，交给 {@link #extractSlide(String)} 归一化。
     */
    private static final Pattern SLIDE = Pattern.compile("slide=(0[xX][0-9a-fA-F]+|0(?![0-9a-fA-FxX]))");
    private static final Pattern CALC = Pattern.compile("calc=(0[xX][0-9a-fA-F]+)");
    private static final Pattern SITE = Pattern.compile("site=(0[xX][0-9a-fA-F]+)");

    private KernelSupport() {
    }

    public static boolean isSupported(String kernel) {
        return contains(SUPPORTED_KERNELS, kernel);
    }

    /** 98260 链是否适用于该内核；false 时 {@code runRootChain} 会在任何内核写之前拒绝。 */
    public static boolean isTimer98260Supported(String kernel) {
        return contains(TIMER_98260_KERNELS, kernel);
    }

    private static boolean contains(String[] kernels, String kernel) {
        if (kernel == null) {
            return false;
        }
        String value = kernel.trim();
        for (String supported : kernels) {
            if (supported.equals(value)) {
                return true;
            }
        }
        return false;
    }

    public static boolean isSlideValid(long slide) {
        return (slide & 0x1FFFFFL) == 0
                && ((slide + (-272730423296L)) >>> 48) == 65535;
    }

    /** 返回可直接传 `--slide` 的值；`slide=0` 归一化成 `0x0`。 */
    public static String extractSlide(String output) {
        Matcher matcher = SLIDE.matcher(output == null ? "" : output);
        if (!matcher.find()) {
            return null;
        }
        String value = matcher.group(1);
        return value.startsWith("0x") || value.startsWith("0X") ? value : "0x0";
    }

    public static String extractCalc(String output) {
        Matcher matcher = CALC.matcher(output == null ? "" : output);
        return matcher.find() ? matcher.group(1) : null;
    }

    public static String extractSite(String output) {
        Matcher matcher = SITE.matcher(output == null ? "" : output);
        return matcher.find() ? matcher.group(1) : null;
    }

    /**
     * C 侧打印的是 64 位无符号十六进制，高位为 1 时用有符号解析会抛异常，
     * 因此这里必须用无符号解析。
     */
    public static long parseHex(String value) {
        if (value == null) {
            return -1L;
        }
        String text = value.trim().toLowerCase(Locale.US);
        if (!text.startsWith("0x")) {
            return -1L;
        }
        try {
            return Long.parseUnsignedLong(text.substring(2), 16);
        } catch (NumberFormatException ignored) {
            return -1L;
        }
    }
}
