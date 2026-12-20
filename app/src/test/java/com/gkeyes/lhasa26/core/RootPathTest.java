package com.gkeyes.lhasa26.core;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertTrue;

import org.junit.Test;

/**
 * 路径枚举的纯逻辑验收。
 *
 * <p>98260 渠道已移除，只剩 99491；旧版持久化值（root_path=TIMER_98260）和未知值都必须
 * 归一到 99491，不能把用户留在一个不存在的路径上。
 */
public class RootPathTest {

    @Test
    public void onlyTheWacomPathRemains() {
        assertEquals(1, RootPath.values().length);
        assertEquals(RootPath.WACOM_99491, RootPath.DEFAULT);
        assertEquals("WACOM_99491", RootPath.WACOM_99491.key());
        assertEquals("[99491]", RootPath.WACOM_99491.channel());
        assertTrue(RootPath.WACOM_99491.label().contains("99491"));
        assertTrue(RootPath.WACOM_99491.isCve99491());
    }

    @Test
    public void legacyAndUnknownKeysNormalizeToWacom() {
        String[] stored = {null, "", "   ", "TIMER_98260", "98260", "WACOM_99492", "not-a-path"};
        for (String value : stored) {
            assertEquals("stored=" + value, RootPath.WACOM_99491, RootPath.fromKey(value));
        }
        assertEquals(RootPath.WACOM_99491, RootPath.fromKey("WACOM_99491"));
        assertEquals(RootPath.WACOM_99491, RootPath.fromKey("wacom_99491"));
        assertEquals(RootPath.WACOM_99491,
                RootPath.fromKey("WACOM_99491".toLowerCase(java.util.Locale.US)));
    }
}
