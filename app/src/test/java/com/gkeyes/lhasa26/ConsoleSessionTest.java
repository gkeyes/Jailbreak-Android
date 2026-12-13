package com.gkeyes.lhasa26;

import static org.junit.Assert.*;
import org.junit.Test;

public class ConsoleSessionTest {
    @Test public void summaryIsAllowlistedEvenWithUnknownSensitiveFields() {
        ConsoleSession session = new ConsoleSession();
        session.begin(100);
        session.append("private sample\nunknown_id=example\n");
        LogReport summary = session.snapshot("1.0-dev", 150, false);
        assertFalse(summary.hasDetails());
        assertEquals("app=1.0-dev\nsession=1\nelapsed_ms=50\nretained_lines=2\ntruncated=false\n", summary.format());
        assertTrue(session.snapshot("v1\nprivate sample", 150, false).format().startsWith("app=unknown\n"));
    }

    @Test public void snapshotDoesNotChangeAfterAppendOrReset() {
        ConsoleSession session = new ConsoleSession();
        session.begin(1000);
        session.append("first\ntoken=example\n");
        LogReport report = session.snapshot("1", 1050, true);
        session.append("later\n");
        session.begin(3000);
        assertEquals("", session.text());
        assertTrue(report.format().endsWith("first\ntoken=***\n"));
        assertTrue(session.snapshot("1", 3010, true).format().contains("session=2\n"));
        assertFalse(session.snapshot("1", 3010, true).format().contains("first"));
    }

    @Test public void durationStopsAndRestartsWithEachSession() {
        ConsoleSession session = new ConsoleSession();
        assertEquals(0, session.elapsedMs(17));
        session.begin(30);
        assertEquals(0, session.elapsedMs(10));
        session.finish(100);
        session.finish(150);
        assertEquals(70, session.elapsedMs(5000));
        session.begin(5100);
        assertEquals(100, session.elapsedMs(5200));
    }

    @Test public void truncationDropsWholeLinesAndResets() {
        ConsoleSession session = new ConsoleSession();
        session.begin(0);
        session.append("token=" + "x".repeat(59000) + "\n");
        session.append("保留😀\n".repeat(800));
        assertFalse(session.text().contains("xxx"));
        assertTrue(session.text().endsWith("保留😀\n"));
        // 界面上还会多一行「已省略…」提示，摘要行数要和它对得上。
        assertTrue(session.snapshot("1", 1, false).format().contains("retained_lines=801\ntruncated=true"));
        session.begin(20);
        assertTrue(session.snapshot("1", 22, false).format().contains("truncated=false"));
    }

    @Test public void oversizedLineNeverExportsPartialValue() {
        ConsoleSession session = new ConsoleSession();
        session.begin(5);
        session.append("token=" + "x".repeat(90000) + "\nnormal\n");
        assertTrue(session.text().endsWith("normal\n"));
        assertFalse(session.snapshot("1", 10, true).format().contains("xxx"));
    }
}
