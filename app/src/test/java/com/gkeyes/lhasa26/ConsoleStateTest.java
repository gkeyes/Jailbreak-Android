package com.gkeyes.lhasa26;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertFalse;
import static org.junit.Assert.assertTrue;

import com.gkeyes.lhasa26.ui.FoldUiState;

import org.junit.Test;

public class ConsoleStateTest {

    /** core、宿主、界面模块各存了一份路径键，这里把它们锁在一起，避免再出现多份真相。 */
    @Test
    public void pathKeysMatchCoreEnumAndUiModule() {
        assertEquals(com.gkeyes.lhasa26.core.RootPath.TIMER_98260.key(), ConsoleState.PATH_TIMER_98260);
        assertEquals(com.gkeyes.lhasa26.core.RootPath.WACOM_99491.key(), ConsoleState.PATH_WACOM_99491);
        assertEquals(ConsoleState.PATH_TIMER_98260,
                com.gkeyes.lhasa26.ui.FoldUiStateKt.ROOT_PATH_TIMER_98260);
        assertEquals(ConsoleState.PATH_WACOM_99491,
                com.gkeyes.lhasa26.ui.FoldUiStateKt.ROOT_PATH_WACOM_99491);
    }

    /** 引擎状态优先于「路径不可用」：PARKED 时不该退回成未适配提示。 */
    @Test
    public void engineStateOutranksUnavailablePath() {
        ConsoleState ui = new ConsoleState();
        ui.setShizuku(true, true);
        ui.setPathKey(ConsoleState.PATH_WACOM_99491);
        ui.setPathAvailability(false, "profile sha256 不匹配");
        ui.setRootStateKey("PARKED");
        FoldUiState state = ui.toUiState("", "1.0");
        assertEquals("已 PARKED · 请重启设备", state.getActionLabel());
        assertEquals("profile sha256 不匹配", state.getRootPathNote());
    }

    /** 运行中即使路径不可用，也不能把按钮点亮。 */
    @Test
    public void runningWinsOverUnavailablePath() {
        ConsoleState ui = new ConsoleState();
        ui.setShizuku(true, true);
        ui.setPathKey(ConsoleState.PATH_WACOM_99491);
        ui.setPathAvailability(false, "profile 未校验");
        ui.setRootStateKey("RUNNING");
        ui.setRunning(true);
        assertFalse(ui.primaryEnabled());
        assertFalse(ui.diagnosticEnabled());
    }

    /** 归因在会话开始时定下：之后切路径、再导出，也不会把旧会话说成新路径。 */
    @Test
    public void attributionIsSnapshottedAtSessionStart() {
        ConsoleSession session = new ConsoleSession();
        session.begin(1000, ConsoleState.PATH_WACOM_99491, ConsoleSession.KIND_RUN);
        session.append("跑完 99491\n");
        LogReport.ChainResult chain = new LogReport.ChainResult(
                ConsoleState.PATH_WACOM_99491, 41_000L, "验证", "sha-abc");
        session.finish(1200);
        LogReport report = session.snapshot("0.4.1-dev", 1200, true, chain,
                "lhasa", "OS4.0.32.0.XPNCNXM", "6.18.21-android17");

        // 会话结束、用户切回 98260，旧快照仍然记录 99491。
        session.begin(5000, ConsoleState.PATH_TIMER_98260, ConsoleSession.KIND_RUN);
        session.append("新一轮\n");

        String formatted = report.format();
        assertEquals(true, formatted.contains("kind=run"));
        assertEquals(true, formatted.contains("root_path=WACOM_99491"));
        assertEquals(true, formatted.contains("active_path=WACOM_99491"));
        assertEquals(true, formatted.contains("chain_elapsed_ms=41000"));
        assertEquals(true, formatted.contains("stage=验证"));
        assertEquals(true, formatted.contains("device=lhasa"));
        assertEquals(true, formatted.contains("elapsed_ms=200"));
        assertEquals(false, formatted.contains("新一轮"));
    }

    /** 重试会话只跑了接管段：不带 active_path，也不谎报整链耗时。 */
    @Test
    public void retrySessionOmitsActivePathAndChainElapsed() {
        ConsoleSession session = new ConsoleSession();
        session.begin(1000, ConsoleState.PATH_TIMER_98260, ConsoleSession.KIND_RETRY);
        session.append("重试接管\n");
        session.finish(1500);
        LogReport.ChainResult chain = new LogReport.ChainResult(
                ConsoleState.PATH_WACOM_99491, 41_000L, "接管 KernelSU", null);
        String formatted = session.snapshot("1.0", 1500, false, chain, "lhasa", "OS", "6.18").format();
        assertEquals(true, formatted.contains("kind=retry_ksu"));
        assertEquals(true, formatted.contains("root_path=TIMER_98260"));
        assertEquals(false, formatted.contains("active_path"));
        assertEquals(false, formatted.contains("chain_elapsed_ms"));
        assertEquals(true, formatted.contains("stage=接管 KernelSU"));
    }

    /** 维护会话：无链字段、root 仍保留、耗时固定 0。 */
    @Test
    public void maintenanceSessionHasNoChainFieldsAndZeroElapsed() {
        ConsoleSession session = new ConsoleSession();
        long now = 1000;
        session.begin(now, ConsoleState.PATH_TIMER_98260, ConsoleSession.KIND_MAINTENANCE);
        session.append("维护：已提交清理请求\n");
        session.finish(now);
        String formatted = session.snapshot("1.0", now + 3_600_000L, false).format();
        assertEquals(true, formatted.contains("kind=maintenance"));
        assertEquals(true, formatted.contains("root_path=TIMER_98260"));
        assertEquals(true, formatted.contains("elapsed_ms=0"));
        assertEquals(false, formatted.contains("stage="));
        assertEquals(false, formatted.contains("profile_sha256"));
    }

    /** Unicode 行分隔符也算换行，必须在摘要里压平。 */
    @Test
    public void unicodeLineSeparatorsAreFlattened() {
        LogReport.Attribution attribution = new LogReport.Attribution(
                ConsoleSession.KIND_RUN, "TIMER_98260\u2028fake=1", null, -1L,
                "a\u2029b", null, null, null, null);
        String formatted = new LogReport("1.0", 1, 10, 1, false, null, attribution).format();
        assertEquals(false, formatted.contains("\u2028"));
        assertEquals(false, formatted.contains("\u2029"));
        assertEquals(true, formatted.contains("stage=a b"));
    }

    /** 诊断/维护会话不跑链，摘要里不能出现上一轮的 active_path/stage/profile。 */
    @Test
    public void nonChainSessionsCarryNoChainAttribution() {
        ConsoleSession session = new ConsoleSession();
        session.begin(1000, ConsoleState.PATH_TIMER_98260, ConsoleSession.KIND_DIAGNOSE);
        session.append("诊断完成\n");
        session.finish(1500);
        LogReport.ChainResult stale = new LogReport.ChainResult(
                ConsoleState.PATH_WACOM_99491, 41_000L, "验证", "sha-abc");
        String formatted = session.snapshot("1.0", 1500, false, stale).format();
        assertEquals(true, formatted.contains("elapsed_ms=500"));
        assertEquals(true, formatted.contains("root_path=TIMER_98260"));
        assertEquals(false, formatted.contains("active_path"));
        assertEquals(false, formatted.contains("stage="));
        assertEquals(false, formatted.contains("profile_sha256"));
        assertEquals(false, formatted.contains("chain_elapsed_ms"));
    }

    /** profile 哈希只给 99491 相关会话；判定看会话开始路径，不看导出时的当前选择。 */
    @Test
    public void profileRelevanceUsesSessionStartPath() {
        ConsoleSession run = new ConsoleSession();
        run.begin(0, ConsoleState.PATH_TIMER_98260, ConsoleSession.KIND_RUN);
        assertEquals(false, run.profileRelevant(ConsoleState.PATH_TIMER_98260));
        // 99491 自动回退到 98260：会话开始时选的是 99491，仍算相关。
        assertEquals(true, run.profileRelevant(ConsoleState.PATH_WACOM_99491));
        run.begin(0, ConsoleState.PATH_WACOM_99491, ConsoleSession.KIND_RUN);
        assertEquals(true, run.profileRelevant(ConsoleState.PATH_TIMER_98260));

        ConsoleSession retry = new ConsoleSession();
        retry.begin(0, ConsoleState.PATH_WACOM_99491, ConsoleSession.KIND_RETRY);
        assertEquals(true, retry.profileRelevant(ConsoleState.PATH_TIMER_98260));

        ConsoleSession retryTimer = new ConsoleSession();
        retryTimer.begin(0, ConsoleState.PATH_TIMER_98260, ConsoleSession.KIND_RETRY);
        assertEquals(false, retryTimer.profileRelevant(ConsoleState.PATH_TIMER_98260));

        ConsoleSession diag = new ConsoleSession();
        diag.begin(0, ConsoleState.PATH_WACOM_99491, ConsoleSession.KIND_DIAGNOSE);
        assertEquals(false, diag.profileRelevant(ConsoleState.PATH_WACOM_99491));

        ConsoleSession maintenance = new ConsoleSession();
        maintenance.begin(0, ConsoleState.PATH_WACOM_99491, ConsoleSession.KIND_MAINTENANCE);
        assertEquals(false, maintenance.profileRelevant(ConsoleState.PATH_WACOM_99491));
    }

    /** 摘要只允许单行标量：换行注入会被压平，超长值会被截断。 */
    @Test
    public void attributionCannotInjectExtraLines() {
        LogReport.Attribution attribution = new LogReport.Attribution(
                ConsoleSession.KIND_RUN, "TIMER_98260\nfake_field=1", null, -1L,
                "x".repeat(300), "", null, null, null);
        LogReport report = new LogReport("1.0", 1, 10, 1, false, null, attribution);
        String formatted = report.format();
        assertEquals(false, formatted.contains("\nfake_field="));
        assertEquals(true, formatted.contains("stage=" + "x".repeat(120) + "…"));
    }

    @Test
    public void defaultPathIsRunnableBeforeAuthorization() {
        ConsoleState ui = new ConsoleState();
        assertEquals("开启 Shizuku 并授权", ui.toUiState("", "1.0").getActionLabel());
        // 未授权时仍然可点：点一下就是去拉起 Shizuku 并请求授权。
        assertTrue(ui.primaryEnabled());
        assertTrue(ui.diagnosticEnabled());
    }

    @Test
    public void grantedShizukuEnablesPrimaryButton() {
        ConsoleState ui = new ConsoleState();
        ui.setShizuku(true, true);
        FoldUiState state = ui.toUiState("", "1.0");
        assertEquals("已授权", state.getAuthorization());
        assertEquals("一键临时 ROOT", state.getActionLabel());
        assertTrue(state.getPrimaryEnabled());
        assertTrue(state.getDiagnosticEnabled());
    }

    @Test
    public void unavailableExperimentPathBlocksBothButtons() {
        ConsoleState ui = new ConsoleState();
        ui.setShizuku(true, true);
        ui.setPathKey(ConsoleState.PATH_WACOM_99491);
        ui.setPathAvailability(false, "profile sha256 不匹配");
        FoldUiState state = ui.toUiState("", "1.0");
        assertEquals("99491 未适配 · 请切换路径", state.getActionLabel());
        assertEquals("profile sha256 不匹配", state.getRootPathNote());
        assertFalse(state.getPrimaryEnabled());
        assertFalse(state.getDiagnosticEnabled());
        assertEquals(ConsoleState.PATH_WACOM_99491, state.getRootPath());
    }

    @Test
    public void availableExperimentPathShowsWhichChain() {
        ConsoleState ui = new ConsoleState();
        ui.setShizuku(true, true);
        ui.setPathKey(ConsoleState.PATH_WACOM_99491);
        ui.setPathAvailability(true, "");
        FoldUiState state = ui.toUiState("", "1.0");
        assertEquals("一键临时 ROOT · 99491", state.getActionLabel());
        assertTrue(state.getPrimaryEnabled());
    }

    @Test
    public void engineStatesDriveLabelAndPrivilege() {
        ConsoleState ui = new ConsoleState();
        ui.setShizuku(true, true);

        ui.setRootStateKey("ROOTED");
        assertEquals("接管 KernelSU", ui.toUiState("", "1.0").getActionLabel());
        assertEquals("临时 ROOT", ui.toUiState("", "1.0").getPrivilege());

        ui.setRootStateKey("KSU_PENDING");
        assertEquals("重试 KernelSU 接管", ui.toUiState("", "1.0").getActionLabel());

        ui.setRootStateKey("COMPLETE");
        assertEquals("全部完成", ui.toUiState("", "1.0").getActionLabel());
        assertEquals("KernelSU 已接管", ui.toUiState("", "1.0").getPrivilege());

        ui.setRootStateKey("PARKED");
        assertEquals("已 PARKED · 请重启设备", ui.toUiState("", "1.0").getActionLabel());
        assertEquals("已 PARKED（本 boot 不再写内核）", ui.toUiState("", "1.0").getPrivilege());

        ui.setRootStateKey("FAILED");
        assertEquals("失败", ui.toUiState("", "1.0").getPrivilege());
    }

    @Test
    public void runningDisablesActionsAndShowsProgress() {
        ConsoleState ui = new ConsoleState();
        ui.setShizuku(true, true);
        ui.setRootStateKey("RUNNING");
        ui.setStep("测量本次开机的内核地址");
        ui.setRunning(true);
        FoldUiState state = ui.toUiState("", "1.0");
        assertFalse(state.getPrimaryEnabled());
        assertFalse(state.getDiagnosticEnabled());
        assertTrue(state.getRunning());
        assertTrue(state.getProgressVisible());
        assertEquals("测量本次开机的内核地址", state.getStep());

        ui.setRunning(false);
        ui.setStep("");
        assertFalse(ui.toUiState("", "1.0").getProgressVisible());
        assertTrue(ui.primaryEnabled());
    }

    @Test
    public void deviceInfoFallsBackAndReportsCompatibility() {
        ConsoleState ui = new ConsoleState();
        ui.setDevice(null, "", "6.18.21-android17", false);
        FoldUiState state = ui.toUiState("", "1.0");
        assertEquals("—", state.getDevice());
        assertEquals("—", state.getBuild());
        assertEquals("6.18.21-android17", state.getKernel());
        assertEquals("未适配", state.getCompatibility());

        ui.setDevice("lhasa", "OS4.0.32.0.XPNCNXM", "6.18.21-android17", true);
        assertEquals("已适配", ui.toUiState("", "1.0").getCompatibility());
    }

    @Test
    public void keepScreenOnTogglesAndPersistsValue() {
        ConsoleState ui = new ConsoleState();
        assertTrue(ui.isKeepScreenOn());
        ui.toggleKeepScreenOn();
        assertFalse(ui.isKeepScreenOn());
        assertFalse(ui.toUiState("", "1.0").getKeepScreenOn());
        ui.setKeepScreenOn(true);
        assertTrue(ui.toUiState("", "1.0").getKeepScreenOn());
    }

    @Test
    public void uiStateCarriesLogVersionAndTiming() {
        ConsoleState ui = new ConsoleState();
        ui.setStatus("提权执行中，请稍候");
        ui.setElapsed("41 s");
        FoldUiState state = ui.toUiState("第一行\n第二行", "0.4.1-dev");
        assertEquals("第一行\n第二行", state.getLog());
        assertEquals("0.4.1-dev", state.getVersion());
        assertEquals("41 s", state.getElapsed());
        assertEquals("提权执行中，请稍候", state.getStatus());
        assertEquals("", ui.toUiState(null, null).getLog());
    }
}
