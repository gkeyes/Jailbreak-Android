package com.gkeyes.lhasa26;

import com.gkeyes.lhasa26.ui.FoldUiState;

/**
 * 控制台的界面状态与派生文案。
 *
 * <p>这些值过去散落在 Activity 的十几个字段里，靠各处手动调用 refreshActionLabel()
 * 保持一致。现在集中到这里：输入一变就重算派生值，Activity 只负责搬运事件和渲染。
 * 纯 Java、不依赖 Android，可以直接用 JVM 单测锁住状态迁移。
 */
final class ConsoleState {

    static final String PATH_TIMER_98260 = "TIMER_98260";
    static final String PATH_WACOM_99491 = "WACOM_99491";

    private String status = "准备就绪";
    private String privilege = "未知";
    private String authorization = "检测中";
    private String actionLabel = "一键临时 ROOT";
    private String step = "";
    private String elapsed = "";
    private String device = "—";
    private String build = "—";
    private String kernel = "—";
    private String compatibility = "待检测";
    private String latest = "";
    private String pathKey = PATH_TIMER_98260;
    private String pathNote = "";
    private boolean pathAvailable;
    private boolean running;
    private boolean shizukuAlive;
    private boolean shizukuGranted;
    private boolean keepScreenOn = true;
    private String rootStateKey = "";

    ConsoleState() {
        recompute();
    }

    void setStatus(String value) {
        status = value == null ? "" : value;
    }

    void setStep(String value) {
        step = value == null ? "" : value;
    }

    void setElapsed(String value) {
        elapsed = value == null ? "" : value;
    }

    void setLatest(String value) {
        latest = value == null ? "" : value;
    }

    void setDevice(String device, String build, String kernel, boolean supported) {
        this.device = blank(device, "—");
        this.build = blank(build, "—");
        this.kernel = blank(kernel, "—");
        compatibility = supported ? "已适配" : "未适配";
    }

    void setShizuku(boolean alive, boolean granted) {
        shizukuAlive = alive;
        shizukuGranted = alive && granted;
        authorization = !alive ? "未运行" : (shizukuGranted ? "已授权" : "需要授权");
        recompute();
    }

    void setPathKey(String key) {
        pathKey = PATH_WACOM_99491.equals(key) ? PATH_WACOM_99491 : PATH_TIMER_98260;
        recompute();
    }

    void setPathAvailability(boolean available, String reason) {
        pathAvailable = available;
        pathNote = reason == null ? "" : reason;
        recompute();
    }

    /** 由宿主传入 WorkflowEngine 的状态名；文案与可点状态都在这里派生。 */
    void setRootStateKey(String key) {
        rootStateKey = key == null ? "" : key;
        switch (rootStateKey) {
            case "ROOTED":
            case "KSU_PENDING":
                privilege = "临时 ROOT";
                break;
            case "COMPLETE":
                privilege = "KernelSU 已接管";
                break;
            case "FAILED":
                privilege = "失败";
                break;
            case "PARKED":
                privilege = "已 PARKED（本 boot 不再写内核）";
                break;
            default:
                break;
        }
        recompute();
    }

    void setRunning(boolean value) {
        running = value;
        recompute();
    }

    void toggleKeepScreenOn() {
        keepScreenOn = !keepScreenOn;
    }

    void setKeepScreenOn(boolean value) {
        keepScreenOn = value;
    }

    boolean isShizukuAlive() {
        return shizukuAlive;
    }

    boolean isShizukuGranted() {
        return shizukuGranted;
    }

    boolean isKeepScreenOn() {
        return keepScreenOn;
    }

    boolean isRunning() {
        return running;
    }

    boolean isPathAvailable() {
        return pathAvailable;
    }

    String pathKey() {
        return pathKey;
    }

    String pathNote() {
        return pathNote;
    }

    String status() {
        return status;
    }

    String kernelLabel() {
        return kernel;
    }

    /** 98260 恒可运行；99491 需要 profile 校验通过（fail-closed）。 */
    private boolean selectedPathRunnable() {
        return !PATH_WACOM_99491.equals(pathKey) || pathAvailable;
    }

    private void recompute() {
        if ("ROOTED".equals(rootStateKey)) {
            actionLabel = "接管 KernelSU";
        } else if ("KSU_PENDING".equals(rootStateKey)) {
            actionLabel = "重试 KernelSU 接管";
        } else if ("COMPLETE".equals(rootStateKey)) {
            actionLabel = "全部完成";
        } else if ("PARKED".equals(rootStateKey)) {
            actionLabel = "已 PARKED · 请重启设备";
        } else if (!selectedPathRunnable()) {
            actionLabel = "99491 未适配 · 请切换路径";
        } else if (!shizukuAlive) {
            actionLabel = "开启 Shizuku 并授权";
        } else if (!shizukuGranted) {
            actionLabel = "授权 Shizuku";
        } else if (PATH_WACOM_99491.equals(pathKey)) {
            actionLabel = "一键临时 ROOT · 99491";
        } else {
            actionLabel = "一键临时 ROOT";
        }
    }

    /** 可点状态与展示文案一起交给界面，避免界面自己再推断。 */
    boolean primaryEnabled() {
        return !running && selectedPathRunnable();
    }

    boolean diagnosticEnabled() {
        return !running && selectedPathRunnable();
    }

    FoldUiState toUiState(String log, String version) {
        return new FoldUiState(
                status, privilege, authorization, actionLabel, step, elapsed,
                device, build, kernel, compatibility,
                log == null ? "" : log, latest,
                primaryEnabled(), true, diagnosticEnabled(), running,
                running && !step.isEmpty(),
                keepScreenOn, 0f, version == null ? "" : version,
                pathKey, pathAvailable, pathNote);
    }

    private static String blank(String value, String fallback) {
        return value == null || value.isEmpty() ? fallback : value;
    }
}
