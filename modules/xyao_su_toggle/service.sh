#!/system/bin/sh
# KernelSU late_start service 阶段脚本：每次开机仅同步刷新 module.prop 中的实时状态显示，
# 绝不自动挂载 /system/bin/su，保持与 -NoSuOverlay 模式零冲突。

MODDIR="${0%/*}"
PROP="$MODDIR/module.prop"
INTRO='按需挂载/懒卸载全局 /system/bin/su 临时 overlay'

is_overlay_active() {
    grep -Eq ' /system/bin .*(xyao-su-overlay|xyaw00-su-overlay)' /proc/1/mountinfo 2>/dev/null
}

# 用纯 POSIX shell + printf 原样写入字面 \n，避免 awk/sed 把 \n 展开成物理换行破坏 module.prop。
update_desc() {
    local status_line="$1"
    local tmp="$PROP.tmp"
    local found=0
    local line
    [ -f "$PROP" ] || return 0
    : > "$tmp" || return 1
    while IFS= read -r line || [ -n "$line" ]; do
        case "$line" in
            description=*)
                printf 'description=%s\\n%s\n' "$INTRO" "$status_line" >> "$tmp"
                found=1
                ;;
            *)
                printf '%s\n' "$line" >> "$tmp"
                ;;
        esac
    done < "$PROP"
    if [ "$found" -eq 0 ]; then
        printf 'description=%s\\n%s\n' "$INTRO" "$status_line" >> "$tmp"
    fi
    mv -f "$tmp" "$PROP" && chmod 0644 "$PROP"
}

if is_overlay_active; then
    update_desc '当前状态：已开启'
else
    update_desc '当前状态：已关闭'
fi
