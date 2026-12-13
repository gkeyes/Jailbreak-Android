package com.gkeyes.lhasa26.core;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertNull;
import static org.junit.Assert.assertTrue;

import org.junit.Test;

public class LogRedactorTest {

    @Test
    public void masksEmail() {
        assertEquals("user *** logged in", LogRedactor.redact("user someone@example.com logged in"));
    }

    @Test
    public void masksIpv4AndMac() {
        String in = "peer 192.168.31.77 mac aa:bb:cc:dd:ee:ff up";
        String out = LogRedactor.redact(in);
        assertTrue(out, out.contains("peer *** mac *** up"));
    }

    @Test
    public void masksCnMobile() {
        assertEquals("call *** now", LogRedactor.redact("call 13812345678 now"));
    }

    @Test
    public void masksExplicitKeyValues() {
        String out = LogRedactor.redact("serial=ABC123DEF456 imei: 860000000000001 token=deadbeef");
        assertEquals("serial=*** imei=*** token=***", out);
    }

    /** KASLR 位移与 CapEff 这类标定值是排障必需项，不能被地址规则打掉。 */
    @Test
    public void keepsKaslrSlideAndShortConstants() {
        String in = "slide = 0x1f000000（slide_probe） calc=0x1f000000 cap=0x3fffffffff";
        assertEquals(in, LogRedactor.redact(in));
        assertEquals("0x100000 / 0x200000", LogRedactor.redact("0x100000 / 0x200000"));
    }

    @Test
    public void masksPointerLikeAddressesOnly() {
        assertEquals("site=***", LogRedactor.redact("site=0xffffffc008000000"));
        assertEquals("user=***", LogRedactor.redact("user=0x7fa1b2c3d000"));
        assertEquals("code=0x12", LogRedactor.redact("code=0x12"));
        assertEquals("edr=0x1f00000000", LogRedactor.redact("edr=0x1f00000000"));
    }

    /** /proc/self/status 的能力位是裸十六进制（16 位零填充），不能被当成指针。 */
    @Test
    public void keepsRealCapabilityMasksAndHashes() {
        assertEquals("CapEff:\t000001ffffffffff", LogRedactor.redact("CapEff:\t000001ffffffffff"));
        assertEquals("CapBnd:\t00000000000003ff", LogRedactor.redact("CapBnd:\t00000000000003ff"));
        String sha = "[p] profile_ok sha256=2f1c9a3e77b14a2c9d3a0b1c2d3e4f50";
        assertEquals(sha, LogRedactor.redact(sha));
    }

    @Test
    public void keepsKernelVersion() {
        String in = "kernel=6.18.21-android17-5-g805aa6adea19-abogki565292102-4k";
        assertEquals(in, LogRedactor.redact(in));
    }

    @Test
    public void masksHeadersAndQuotedValuesIncludingSpaces() {
        assertEquals("Authorization=***\r\nCookie=***\npassword=***\nok",
                LogRedactor.redact("Authorization: Bearer example\r\nCookie: a=test; b=example\npassword='sample text'\nok"));
        assertEquals("{\"access_token=***", LogRedactor.redact("{\"access_token\":\"test value\"}"));
    }

    @Test
    public void masksIpv6AndDeviceFieldsButKeepsTimes() {
        assertEquals("12:34:56 [***] ***\ndevice=*** build\nok",
                LogRedactor.redact("12:34:56 [2001:db8::1] fe80::1%wlan0\ndevice=example build\nok"));
    }

    /** 值替换不能吞掉行尾标点：日志里 boot_id 常包在中文括号中。 */
    @Test
    public void masksFieldValueWithoutEatingTrailingText() {
        assertEquals("[99491] 缓存命中（boot_id=***）本 boot 复用",
                LogRedactor.redact("[99491] 缓存命中（boot_id=2f1c9a3e-77b1-4a2c-9d3a-0b1c2d3e4f50）本 boot 复用"));
    }

    @Test
    public void masksWholeHeaderValue() {
        assertEquals("Authorization=***", LogRedactor.redact("Authorization: Bearer test-token-value"));
    }

    @Test
    public void masksMappedIpWithoutLeavingDottedSuffix() {
        assertEquals("peer=***", LogRedactor.redact("peer=::ffff:192.0.2.5"));
    }

    @Test
    public void longUnbrokenLineDoesNotLoseFollowingField() {
        String line = "z".repeat(59_000);
        assertEquals(line + "\napi_key=***", LogRedactor.redact(line + "\napi_key=sample"));
    }

    @Test
    public void keepsOrdinaryNumbers() {
        String in = "attempt 3/8 elapsed 41s uid=0";
        assertEquals(in, LogRedactor.redact(in));
    }

    @Test
    public void handlesNullAndEmpty() {
        assertNull(LogRedactor.redact(null));
        assertEquals("", LogRedactor.redact(""));
    }
}
