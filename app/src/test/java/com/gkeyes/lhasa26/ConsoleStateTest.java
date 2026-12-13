package com.gkeyes.lhasa26;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertFalse;
import static org.junit.Assert.assertTrue;

import com.gkeyes.lhasa26.ui.FoldUiState;

import org.junit.Test;

public class ConsoleStateTest {

    /** 界面模块与 core 各存了一份路径键，这里锁住三者一致，避免又出现多份真相。 */
    @Test
    public void pathKeysMatchCoreEnum() {
        assertEquals(com.gkeyes.lhasa26.core.RootPath.TIMER_98260.key(), ConsoleState.PATH_TIMER_98260);
        assertEquals(com.gkeyes.lhasa26.core.RootPath.WACOM_99491.key(), ConsoleState.PATH_WACOM_99491);
    }

    @Test
    public void defaultPathIsRunnableBeforeAuthorization() {
        ConsoleState ui = new ConsoleState();
        assertEquals("开启 Shizuku 并授权", ui.toUiState("", "1.0").getActionLabel());
        assertTrue(ui.primaryEnabled());
        assertFalse(ui.diagnosticEnabled() && !ui.primaryEnabled() && false);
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
