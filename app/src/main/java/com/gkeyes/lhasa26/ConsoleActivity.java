package com.gkeyes.lhasa26;

import android.content.Intent;
import android.content.pm.ApplicationInfo;
import android.content.res.Configuration;
import android.os.Bundle;
import android.os.Handler;
import android.os.Looper;
import android.os.SystemClock;
import android.view.WindowInsetsController;

import androidx.activity.ComponentActivity;

import com.gkeyes.lhasa26.core.DeviceSnapshot;
import com.gkeyes.lhasa26.core.RootPath;
import com.gkeyes.lhasa26.core.ShizukuExecutor;
import com.gkeyes.lhasa26.core.WorkflowCallbacks;
import com.gkeyes.lhasa26.core.WorkflowEngine;
import com.gkeyes.lhasa26.ui.FoldConsoleView;
import com.gkeyes.lhasa26.ui.FoldEvent;

import rikka.shizuku.Shizuku;

/**
 * Host for the Miuix console.
 *
 * 确认框与帮助文案统一由 Compose 层（FoldDialogs）负责，宿主只执行动作：
 * 那里已经弹过一次窗，这里再弹就会出现两个风格不同的确认框。
 *
 * 展示状态与派生文案在 {@link ConsoleState} 里，会话日志与计时在 {@link ConsoleSession} 里；
 * 这里只做事件搬运、生命周期和渲染。
 */
public final class ConsoleActivity extends ComponentActivity
        implements WorkflowCallbacks, FoldConsoleView.Listener {

    private static final int REQUEST_SHIZUKU = 1001;

    /** 提权路径的持久化键，仿 keep_on：SharedPreferences(MODE_PRIVATE)。 */
    private static final String PREF_ROOT_PATH = "root_path";

    /**
     * 完整框架重启：zygote 会全新拉起，Zygisk 因此在 zygote 启动时重新注入，
     * LSPosed 随之生效。只 `ctl.restart zygote` 不会重建这套注入链。
     */
    private static final String SOFT_REBOOT_COMMAND = "/system/bin/su -c 'stop; start'";

    /**
     * 可安全清理的运行产物。
     *
     * `.lhasa_failed_boot` **不在**这里：它是「本次开机已经动过内核」的唯一记录，
     * 一旦在本次开机内被删掉，再点主按钮就可能对已释放节点二次 rb_erase 打 panic。
     */
    private static final String CLEAN_TARGETS =
            "uaf_replay.log diag.log ksu_try.log .lhasa_stage .lhasa_slide";

    private WorkflowEngine engine;
    private ShizukuExecutor executor;
    private FoldConsoleView console;

    private final Handler handler = new Handler(Looper.getMainLooper());
    private final ConsoleSession session = new ConsoleSession();
    private final ConsoleState ui = new ConsoleState();
    private String appVersion;
    private boolean logRenderPending;
    private final Runnable renderLog = () -> {
        logRenderPending = false;
        render();
    };

    private final Shizuku.OnBinderReceivedListener binderReceivedListener =
            () -> refreshAuthorization();
    private final Shizuku.OnBinderDeadListener binderDeadListener =
            () -> refreshAuthorization();
    private final Shizuku.OnRequestPermissionResultListener permissionResultListener =
            (code, result) -> refreshAuthorization();

    /** 当前选中的提权路径（持久化到 root_path，默认 98260）。 */
    private RootPath selectedRootPath = RootPath.TIMER_98260;
    private boolean availabilityRequested;

    private final Runnable ticker = new Runnable() {
        @Override
        public void run() {
            if (!ui.isRunning()) {
                return;
            }
            ui.setElapsed((session.elapsedMs(SystemClock.elapsedRealtime()) / 1000) + " s");
            render();
            handler.postDelayed(this, 1000L);
        }
    };

    @Override
    protected void onCreate(Bundle savedInstanceState) {
        super.onCreate(savedInstanceState);
        appVersion = versionName();
        executor = new ShizukuExecutor();
        engine = new WorkflowEngine(getAssets(), executor, this);
        // 真机标定阶段：debug 包允许 verified=0 的 99491 profile 带警告运行；release 包一律 fail-closed。
        engine.setUnverifiedProfileAllowed(isDebuggableBuild());
        // 路径选择持久化仿 keep_on：存 string，读不到/非法值回落 98260。
        selectedRootPath = RootPath.fromKey(
                getPreferences(MODE_PRIVATE).getString(PREF_ROOT_PATH, null));
        engine.setRootPath(selectedRootPath);
        ui.setPathKey(selectedRootPath.key());

        console = new FoldConsoleView(this);
        console.setId(0x4c415353);
        console.setBrandName(getString(R.string.app_name));
        console.attachListener(this);
        setContentView(console);
        updateSystemBarAppearance(getResources().getConfiguration());

        Shizuku.addBinderReceivedListenerSticky(binderReceivedListener);
        Shizuku.addBinderDeadListener(binderDeadListener);
        Shizuku.addRequestPermissionResultListener(permissionResultListener);

        ui.setKeepScreenOn(getPreferences(MODE_PRIVATE).getBoolean("keep_on", true));
        applyKeepScreenOn();
        refreshAuthorization();
        engine.refreshDeviceInfo();
        render();
    }

    @Override
    public void onConfigurationChanged(Configuration configuration) {
        super.onConfigurationChanged(configuration);
        updateSystemBarAppearance(configuration);
    }

    private void updateSystemBarAppearance(Configuration configuration) {
        WindowInsetsController controller = getWindow().getInsetsController();
        if (controller != null) {
            int mask = WindowInsetsController.APPEARANCE_LIGHT_STATUS_BARS
                    | WindowInsetsController.APPEARANCE_LIGHT_NAVIGATION_BARS;
            boolean dark = (configuration.uiMode & Configuration.UI_MODE_NIGHT_MASK)
                    == Configuration.UI_MODE_NIGHT_YES;
            controller.setSystemBarsAppearance(dark ? 0 : mask, mask);
        }
    }

    @Override
    protected void onResume() {
        super.onResume();
        refreshAuthorization();
    }

    @Override
    protected void onDestroy() {
        handler.removeCallbacksAndMessages(null);
        Shizuku.removeBinderReceivedListener(binderReceivedListener);
        Shizuku.removeBinderDeadListener(binderDeadListener);
        Shizuku.removeRequestPermissionResultListener(permissionResultListener);
        if (console != null) {
            console.attachListener(null);
            console = null;
        }
        if (engine != null) {
            engine.stop();
        }
        super.onDestroy();
    }

    private void applyKeepScreenOn() {
        if (ui.isKeepScreenOn()) {
            getWindow().addFlags(android.view.WindowManager.LayoutParams.FLAG_KEEP_SCREEN_ON);
        } else {
            getWindow().clearFlags(android.view.WindowManager.LayoutParams.FLAG_KEEP_SCREEN_ON);
        }
    }

    /** debug 包：允许 verified=0 的 99491 profile 带警告运行（真机标定阶段）。 */
    private boolean isDebuggableBuild() {
        try {
            return (getApplicationInfo().flags & ApplicationInfo.FLAG_DEBUGGABLE) != 0;
        } catch (Throwable ignored) {
            return false;
        }
    }

    /** 当前路径是否可运行：98260 恒可用；99491 取决于 profile 可用性（fail-closed）。 */
    private boolean isSelectedPathAvailable() {
        return selectedRootPath != RootPath.WACOM_99491 || ui.isPathAvailable();
    }

    private void persistRootPath() {
        getPreferences(MODE_PRIVATE).edit()
                .putString(PREF_ROOT_PATH, selectedRootPath.key())
                .apply();
    }

    private void refreshAuthorization() {
        runOnUiThread(() -> {
            boolean wasGranted = ui.isShizukuGranted();
            boolean alive = Shizuku.pingBinder();
            boolean granted = false;
            if (alive) {
                try {
                    granted = Shizuku.checkSelfPermission() == 0;
                } catch (Throwable ignored) {
                    granted = false;
                }
            }
            ui.setShizuku(alive, granted);
            if (granted) {
                if (!availabilityRequested && engine != null) {
                    availabilityRequested = true;
                    engine.refreshRootPathAvailability();
                }
            } else {
                availabilityRequested = false;
                ui.setPathAvailability(false, alive
                        ? "等待 Shizuku 授权后校验 99491 profile"
                        : "需要先启动 Shizuku 并授权，才能校验 99491 profile");
            }
            render();
            if (granted && !wasGranted && "—".equals(ui.kernelLabel()) && engine != null) {
                engine.refreshDeviceInfo();
            }
        });
    }

    private void requestLogRender() {
        if (console != null && !logRenderPending) {
            logRenderPending = true;
            handler.postDelayed(renderLog, 100L);
        }
    }

    private void render() {
        if (logRenderPending) {
            handler.removeCallbacks(renderLog);
            logRenderPending = false;
        }
        if (console == null) {
            return;
        }
        console.render(ui.toUiState(session.text(), appVersion));
    }

    private boolean ensureShizukuOrPrompt() {
        refreshAuthorization();
        if (!Shizuku.pingBinder()) {
            ui.setStatus("Shizuku 未运行，已为你打开 Shizuku");
            render();
            Intent launch = getPackageManager().getLaunchIntentForPackage("moe.shizuku.privileged.api");
            if (launch != null) {
                startActivity(launch);
            } else {
                toast("未安装 Shizuku");
            }
            return false;
        }
        int granted;
        try {
            granted = Shizuku.checkSelfPermission();
        } catch (Throwable error) {
            granted = -1;
        }
        if (granted != 0) {
            try {
                Shizuku.requestPermission(REQUEST_SHIZUKU);
                ui.setStatus("请在 Shizuku 弹窗中允许本应用");
            } catch (Throwable error) {
                ui.setStatus("无法请求 Shizuku 授权：" + error.getMessage());
            }
            render();
            return false;
        }
        return true;
    }

    @Override
    public void onEvent(FoldEvent event) {
        switch (event) {
            case PRIMARY: {
                if (!ensureShizukuOrPrompt()) {
                    break;
                }
                if (!isSelectedPathAvailable()) {
                    toast(ui.pathNote().isEmpty()
                            ? "99491 未适配：profile 未通过校验"
                            : "99491 不可用：" + ui.pathNote());
                    render();
                    break;
                }
                WorkflowEngine.State state = engine.getState();
                if (state == WorkflowEngine.State.COMPLETE) {
                    toast("已接管 KernelSU，无需再执行；需要记录请先导出");
                    ui.setStatus("已完成 · 如需重做请重启设备后再点");
                    render();
                    break;
                }
                if (state == WorkflowEngine.State.ROOTED || state == WorkflowEngine.State.KSU_PENDING) {
                    // 正常流程里引擎已经自动接管；这里只处理接管失败后的手动重试。
                    if (engine.retryKernelSu()) {
                        // 重试跑的是上一轮那条链的接管段，root 要记成那条链。
                        beginRun(ConsoleSession.KIND_RETRY, activePathKey());
                    }
                } else if (engine.startRoot()) {
                    beginRun(ConsoleSession.KIND_RUN, selectedRootPath.key());
                }
                break;
            }
            case AUTHORIZE:
                ensureShizukuOrPrompt();
                break;
            case DIAGNOSE:
                if (ensureShizukuOrPrompt() && engine.diagnose()) {
                    // 诊断只读环境，不跑提权链，不记链上归因。
                    beginRun(ConsoleSession.KIND_DIAGNOSE, selectedRootPath.key());
                }
                break;
            case EXPORT:
            case EXPORT_DETAIL:
                if (session.text().isEmpty()) {
                    toast("本次会话暂无日志");
                    break;
                }
                LogExporter.save(this, session.snapshot(appVersion, SystemClock.elapsedRealtime(),
                        event == FoldEvent.EXPORT_DETAIL, chainResults(),
                        ui.deviceLabel(), ui.buildLabel(), ui.kernelLabel()));
                break;
            case CLEAN:
                maintenance("cd /data/local/tmp 2>/dev/null; for f in " + CLEAN_TARGETS
                        + "; do [ -e \"$f\" ] && rm -f \"$f\"; done; true", "已提交清理请求");
                break;
            case SOFT_REBOOT:
                // Compose 层已确认过；这里直接执行，避免第二次弹窗。
                maintenance(SOFT_REBOOT_COMMAND, "已提交框架重启");
                break;
            case REBOOT:
                maintenance("reboot 2>/dev/null || svc power reboot 2>/dev/null", "重启指令已提交");
                break;
            case KEEP_ON:
                ui.toggleKeepScreenOn();
                getPreferences(MODE_PRIVATE).edit().putBoolean("keep_on", ui.isKeepScreenOn()).apply();
                applyKeepScreenOn();
                render();
                break;
            case PATH_SELECT: {
                if (ui.isRunning()) {
                    toast("正在运行，暂不能切换提权路径");
                    break;
                }
                RootPath next = selectedRootPath == RootPath.TIMER_98260
                        ? RootPath.WACOM_99491
                        : RootPath.TIMER_98260;
                if (next == RootPath.WACOM_99491 && !ui.isPathAvailable()) {
                    toast(ui.pathNote().isEmpty()
                            ? "99491 未适配：profile 未通过校验"
                            : "99491 不可用：" + ui.pathNote());
                    break;
                }
                selectedRootPath = next;
                engine.setRootPath(next);
                persistRootPath();
                ui.setPathKey(next.key());
                ui.setStatus(next == RootPath.WACOM_99491
                        ? "已切换到 99491（CVE-2026-99491 · 实验路径 · opt-in）"
                        : "已切换到 98260（默认路径 · 稳定）");
                render();
                break;
            }
            default:
                break;
        }
    }

    private void beginRun(int kind, String rootPathKey) {
        session.begin(SystemClock.elapsedRealtime(), rootPathKey, kind);
        ui.setLatest("");
        ui.setStep("");
        ui.setElapsed("0 s");
        updateSessionTimer(true);
        render();
    }

    private void updateSessionTimer(boolean active) {
        if (active == ui.isRunning()) {
            return;
        }
        handler.removeCallbacks(ticker);
        if (active) {
            handler.postDelayed(ticker, 1000L);
        } else {
            long now = SystemClock.elapsedRealtime();
            session.finish(now);
            ui.setElapsed((session.elapsedMs(now) / 1000) + " s");
        }
        ui.setRunning(active);
    }

    private void maintenance(String command, String done) {
        if (!ensureShizukuOrPrompt()) {
            return;
        }
        if (!engine.runMaintenance(command)) {
            toast("正在运行，操作已取消");
            return;
        }
        // 维护操作也会往日志里写，单独算一次会话，别混进上一轮运行的记录。
        // 它不跑提权链、也没有可计时的时长，所以开完会话立刻收尾。
        long now = SystemClock.elapsedRealtime();
        session.begin(now, selectedRootPath.key(), ConsoleSession.KIND_MAINTENANCE);
        session.finish(now);
        ui.setElapsed("0 s");
        toast(done);
    }

    /**
     * 只有真正跑过提权链的会话才带链上结果。
     *
     * <p>重试会话不写 active_path：引擎的 activePath 不随重试重置，写进去会把上一轮的路径
     * 说成这一次的。profile 哈希只在 99491 会话出现，98260 链不需要它。
     */
    private LogReport.ChainResult chainResults() {
        if (engine == null || !session.chainSession()) {
            return LogReport.ChainResult.NONE;
        }
        boolean retry = session.kind() == ConsoleSession.KIND_RETRY;
        String activePath = activePathKey();
        boolean profileRelevant = ConsoleSession.PATH_WACOM_99491.equals(activePath)
                || ConsoleSession.PATH_WACOM_99491.equals(selectedRootPath.key());
        return new LogReport.ChainResult(
                retry ? null : activePath,
                retry ? -1L : engine.getChainElapsedMs(),
                engine.getLastStepLabel(),
                profileRelevant ? engine.getProfileSha256() : null);
    }

    private String activePathKey() {
        return engine == null || engine.getActivePath() == null
                ? selectedRootPath.key()
                : engine.getActivePath().key();
    }

    private String versionName() {
        try {
            return getPackageManager().getPackageInfo(getPackageName(), 0).versionName;
        } catch (Exception ignored) {
            return "";
        }
    }

    private void toast(String text) {
        runOnUiThread(() -> android.widget.Toast.makeText(this, text, android.widget.Toast.LENGTH_SHORT).show());
    }

    // ---- WorkflowCallbacks ----

    @Override
    public void onStatus(String text) {
        runOnUiThread(() -> {
            if (console == null) {
                return;
            }
            ui.setStatus(text);
            render();
        });
    }

    @Override
    public void onLog(String line) {
        runOnUiThread(() -> {
            if (console == null) {
                return;
            }
            session.append(line);
            requestLogRender();
        });
    }

    @Override
    public void onTail(String text) {
        runOnUiThread(() -> {
            if (console == null) {
                return;
            }
            ui.setLatest(text);
            requestLogRender();
        });
    }

    @Override
    public void onStep(int index, String label) {
        runOnUiThread(() -> {
            if (console == null) {
                return;
            }
            ui.setStep(label);
            render();
        });
    }

    @Override
    public void onDevice(DeviceSnapshot snapshot) {
        runOnUiThread(() -> {
            if (console == null || snapshot == null) {
                return;
            }
            ui.setDevice(snapshot.device, snapshot.build, snapshot.kernel, snapshot.isKernelSupported());
            // 99491 profile 的 release 匹配依赖设备内核版本，拿到内核后重新校验一次（fail-closed）。
            if (ui.isShizukuGranted() && engine != null) {
                engine.refreshRootPathAvailability();
            }
            render();
        });
    }

    @Override
    public void onRootPathAvailability(boolean available, String reason) {
        runOnUiThread(() -> {
            if (console == null) {
                return;
            }
            ui.setPathAvailability(available, reason);
            render();
        });
    }

    @Override
    public void onState(WorkflowEngine.State state, String message) {
        runOnUiThread(() -> {
            if (console == null) {
                return;
            }
            if (message != null) {
                ui.setStatus(message);
            }
            updateSessionTimer(state == WorkflowEngine.State.RUNNING);
            ui.setRootStateKey(state.name());
            render();
        });
    }
}
