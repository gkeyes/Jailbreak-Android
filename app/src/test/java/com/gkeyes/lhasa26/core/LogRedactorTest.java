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

    @Test
    public void masksAddressesButKeepsVersionAndShortCodes() {
        assertEquals("version=1.2.3-g1234 address=*** ptr=*** code=0x12",
                LogRedactor.redact("version=1.2.3-g1234 address=0xabcdef ptr=0123456789ABCDEF code=0x12"));
    }

    @Test
    public void masksHeadersAndQuotedValuesIncludingSpaces() {
        assertEquals("Authorization=***\r\nCookie=***\npassword=***\nok",
                LogRedactor.redact("Authorization: Bearer example\r\nCookie: a=test; b=example\npassword='sample text'\nok"));
        assertEquals("{\"access_token=***", LogRedactor.redact("{\"access_token\":\"test value\"}"));
    }

    @Test
    public void masksIpv6AndDeviceFieldsButKeepsTimes() {
        assertEquals("12:34:56 [***] ***\ndevice=***\nok",
                LogRedactor.redact("12:34:56 [2001:db8::1] fe80::1%wlan0\ndevice=example build\nok"));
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
