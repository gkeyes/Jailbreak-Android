package com.gkeyes.lhasa26.core;

import static org.junit.Assert.assertEquals;

import org.junit.Test;

import java.io.ByteArrayInputStream;
import java.io.InputStream;
import java.nio.charset.StandardCharsets;

public class CommandExecutorDrainTest {

    /** 每次 read() 只给 1 字节：多字节字符必然被拆到多次 read 之间。 */
    private static InputStream drip(byte[] bytes) {
        return new InputStream() {
            private int index;

            @Override
            public int read() {
                return index < bytes.length ? bytes[index++] & 0xff : -1;
            }

            @Override
            public int read(byte[] target, int offset, int length) {
                if (length == 0) {
                    return 0;
                }
                if (index >= bytes.length) {
                    return -1;
                }
                target[offset] = bytes[index++];
                return 1;
            }
        };
    }

    private static String drain(InputStream stream) {
        StringBuilder sink = new StringBuilder();
        CommandExecutor.drain(stream, sink);
        return sink.toString();
    }

    @Test
    public void keepsChineseAcrossTinyReads() {
        String text = "中文日志：节点挂树\n下一个阶段\n";
        assertEquals(text, drain(drip(text.getBytes(StandardCharsets.UTF_8))));
    }

    @Test
    public void keepsMixedContentAndEmoji() {
        String text = "attempt 3/8 · 保留😀 · uid=0\n";
        assertEquals(text, drain(drip(text.getBytes(StandardCharsets.UTF_8))));
    }

    @Test
    public void decodesLongUtf8Stream() {
        String text = "内核 6.18.21-android17 已适配\n".repeat(1200);
        assertEquals(text, drain(new ByteArrayInputStream(text.getBytes(StandardCharsets.UTF_8))));
    }

    @Test
    public void replacesInvalidBytesInsteadOfDroppingTheStream() {
        byte[] invalid = {(byte) 0xff, 'a', '\n'};
        String out = drain(new ByteArrayInputStream(invalid));
        assertEquals(true, out.endsWith("a\n"));
        assertEquals('\ufffd', out.charAt(0));
    }

    /** 读取中断要留痕：否则「被截断」和「本来没输出」在日志里无法区分。 */
    @Test
    public void keepsDecodedPrefixAndMarksInterruptedRead() {
        String prefix = "阶段一完成\n";
        byte[] bytes = prefix.getBytes(StandardCharsets.UTF_8);
        InputStream broken = new InputStream() {
            private int index;

            @Override
            public int read() throws java.io.IOException {
                if (index >= bytes.length) {
                    throw new java.io.IOException("remote closed");
                }
                return bytes[index++] & 0xff;
            }
        };
        String out = drain(broken);
        assertEquals(true, out.startsWith(prefix));
        assertEquals(true, out.contains("[输出读取中断：IOException]"));
    }

    /** 两条流共用一个 sink：标记必须自成一行，不能粘在别的流的半行后面。 */
    @Test
    public void interruptedMarkerAlwaysStartsOnItsOwnLine() {
        StringBuilder sink = new StringBuilder("stderr 半行内容");
        InputStream broken = new InputStream() {
            @Override
            public int read() throws java.io.IOException {
                throw new java.io.IOException("boom");
            }
        };
        CommandExecutor.drain(broken, sink);
        String[] lines = sink.toString().split("\n");
        assertEquals("stderr 半行内容", lines[0]);
        assertEquals("[输出读取中断：IOException]", lines[1]);
    }
}
