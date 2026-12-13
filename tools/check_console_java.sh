#!/usr/bin/env bash
# 快速 Java 编译检查：core 全量 + 宿主 + 日志模块。
#
# 为什么要它：:app:testDebugUnitTest 不编译宿主 Activity，符号错误只有 CI 的
# :app:compileDebugJavaWithJavac 才会暴露（1642a72 就是这样漏掉的）。
# 这个脚本用桩类顶掉 AndroidX / Shizuku / R / Compose View，几秒内就能拦住同类问题。
#
# 前置：界面模块已编译过一次 Kotlin（否则没有 FoldUiState/FoldEvent 的 class）：
#   ./gradlew :design:miuix-console:ui:compileDebugKotlin
set -eu

root=$(cd "$(dirname "$0")/.." && pwd)
sdk="${ANDROID_SDK_ROOT:-/usr/lib/android-sdk}"
work=$(mktemp -d "${TMPDIR:-/tmp}/check-console.XXXXXX")
trap 'rm -rf "$work"' EXIT INT TERM

android_jar=$(ls -1 "$sdk"/platforms/*/android.jar 2>/dev/null | sort -V | tail -1 || true)
if [ -z "$android_jar" ]; then
  echo "找不到 android.jar：设置 ANDROID_SDK_ROOT（当前 ${sdk}）" >&2
  exit 2
fi

ui_classes=$(ls -d "$root"/design/miuix-console/ui/build/*/*/debug/compileDebugKotlin/classes \
  "$root"/design/miuix-console/ui/build/intermediates/built_in_kotlinc/debug/compileDebugKotlin/classes \
  2>/dev/null | head -1 || true)
if [ -z "$ui_classes" ] || [ ! -d "$ui_classes" ]; then
  echo "找不到界面模块编译产物，先跑：./gradlew :design/miuix-console:ui:compileDebugKotlin" >&2
  exit 2
fi

stdlib=$(ls -1 "${GRADLE_USER_HOME:-$HOME/.gradle}"/caches/modules-2/files-2.1/org.jetbrains.kotlin/kotlin-stdlib/*/*/kotlin-stdlib-*.jar 2>/dev/null | sort -V | tail -1 || true)
if [ -z "$stdlib" ]; then
  echo "找不到 kotlin-stdlib（GRADLE_USER_HOME=${GRADLE_USER_HOME:-$HOME/.gradle}）" >&2
  exit 2
fi

mkdir -p "$work/stub/androidx/activity" "$work/stub/rikka/shizuku" \
  "$work/stub/com/gkeyes/lhasa26/ui" "$work/stub/com/gkeyes/lhasa26" "$work/classes"

cat > "$work/stub/androidx/activity/ComponentActivity.java" <<'EOF'
package androidx.activity;
public class ComponentActivity extends android.app.Activity {}
EOF

cat > "$work/stub/rikka/shizuku/Shizuku.java" <<'EOF'
package rikka.shizuku;
public class Shizuku {
    public interface OnBinderReceivedListener { void onBinderReceived(); }
    public interface OnBinderDeadListener { void onBinderDead(); }
    public interface OnRequestPermissionResultListener { void onRequestPermissionResult(int code, int result); }
    public static void addBinderReceivedListenerSticky(OnBinderReceivedListener l) {}
    public static void addBinderDeadListener(OnBinderDeadListener l) {}
    public static void addRequestPermissionResultListener(OnRequestPermissionResultListener l) {}
    public static void removeBinderReceivedListener(OnBinderReceivedListener l) {}
    public static void removeBinderDeadListener(OnBinderDeadListener l) {}
    public static void removeRequestPermissionResultListener(OnRequestPermissionResultListener l) {}
    public static boolean pingBinder() { return false; }
    public static int checkSelfPermission() { return -1; }
    public static void requestPermission(int code) {}
}
EOF

cat > "$work/stub/com/gkeyes/lhasa26/R.java" <<'EOF'
package com.gkeyes.lhasa26;
public final class R {
    public static final class string { public static final int app_name = 1; }
}
EOF

cat > "$work/stub/com/gkeyes/lhasa26/ui/FoldConsoleView.java" <<'EOF'
package com.gkeyes.lhasa26.ui;
public class FoldConsoleView extends android.view.View {
    public interface Listener { void onEvent(FoldEvent event); }
    public FoldConsoleView(android.content.Context context) { super(context); }
    public void setId(int id) {}
    public void setBrandName(String name) {}
    public void attachListener(Listener sink) {}
    public void render(FoldUiState state) {}
}
EOF

base="$android_jar:$ui_classes:$stdlib"
javac -encoding UTF-8 -nowarn -d "$work/stubclasses" -cp "$base" \
  $(find "$work/stub" -name '*.java')
javac -encoding UTF-8 -nowarn -d "$work/classes" -cp "$work/stubclasses:$base" \
  "$root"/app/src/main/java/com/gkeyes/lhasa26/core/*.java
javac -encoding UTF-8 -nowarn -d "$work/classes" -cp "$work/stubclasses:$base:$work/classes" \
  "$root"/app/src/main/java/com/gkeyes/lhasa26/ConsoleActivity.java \
  "$root"/app/src/main/java/com/gkeyes/lhasa26/ConsoleSession.java \
  "$root"/app/src/main/java/com/gkeyes/lhasa26/ConsoleState.java \
  "$root"/app/src/main/java/com/gkeyes/lhasa26/LogReport.java \
  "$root"/app/src/main/java/com/gkeyes/lhasa26/LogExporter.java

echo "OK: $(find "$work/classes" -name '*.class' | wc -l) 个 class（core 全量 + 宿主 + 日志模块）"
