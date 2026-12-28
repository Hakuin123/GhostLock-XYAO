#!/system/bin/sh
# KernelSU 模块交互脚本（点击管理器「操作 / Action」按钮触发）。
# 遵循 KernelSU 原版模块规范（MODDIR=${0%/*}、POSIX/BusyBox ash 兼容），通过 nsenter -t 1 -m
# 在 PID 1 全局共享挂载命名空间按需挂载或懒卸载临时 /system/bin/su overlay，并输出逐项校验日志。

set -u

MODDIR="${0%/*}"
PROP="$MODDIR/module.prop"
SU_SRC="$MODDIR/bin/su"
BASE="/mnt/xyao-su-overlay"
SECTX="u:object_r:system_file:s0"
INTRO='按需挂载/懒卸载全局 /system/bin/su 临时 overlay'

# 在 PID 1 全局挂载命名空间执行，确保挂载与卸载立即传播给 init/zygote 及所有 App。
if command -v nsenter >/dev/null 2>&1; then
    NSENTER="nsenter -t 1 -m --"
else
    NSENTER=""
fi

# 用纯 POSIX shell + printf 原样写入字面 \n，确保 ksud 解析为两行描述（功能介绍 + 当前状态）。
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

has_system_bin_overlay() {
    grep -Eq ' /system/bin .*(xyao-su-overlay|xyaw00-su-overlay)' /proc/1/mountinfo 2>/dev/null
}

count_our_overlays() {
    local cnt
    cnt="$(grep -Ec 'xyao-su-overlay|xyaw00-su-overlay' /proc/1/mountinfo 2>/dev/null || true)"
    printf '%s' "${cnt:-0}"
}

get_selinux_ctx() {
    local p="$1"
    local out
    out="$(ls -ldZ "$p" 2>/dev/null | awk '{for (i=1;i<=NF;i++) if ($i ~ /^u:object_r:/) {print $i; exit}}' 2>/dev/null || true)"
    printf '%s' "${out:-unknown}"
}

do_unmount() {
    echo "[*] 检测到临时 su overlay，开始执行取消挂载..."

    # [1/3] 安全兜底：只卸载确认属于我们的 /system/bin overlay，绝不误卸原厂分区。
    if has_system_bin_overlay; then
        if $NSENTER umount -l /system/bin; then
            echo "[1/3] 懒卸载 /system/bin 临时 overlay ... 成功"
        else
            echo "[1/3] 懒卸载 /system/bin 临时 overlay ... 失败"
            echo "[-] 取消挂载失败：umount -l /system/bin 返回错误"
            return 1
        fi
    else
        echo "[1/3] /system/bin 未挂临时 overlay ... 跳过"
    fi

    # [2/3] 懒卸载 merged 并清理临时目录（同时兼容 xyao-su-overlay 与 xyaw00-su-overlay）。
    local d
    for d in /mnt/xyao-su-overlay /mnt/xyaw00-su-overlay; do
        if grep -q " $d/merged " /proc/1/mountinfo 2>/dev/null; then
            if $NSENTER umount -l "$d/merged"; then
                echo "[2/3] 懒卸载 $d/merged ... 成功"
            else
                echo "[2/3] 懒卸载 $d/merged ... 失败"
                echo "[-] 取消挂载失败：umount -l $d/merged 返回错误"
                return 1
            fi
        fi
        if [ -e "$d" ]; then
            rm -rf "$d" 2>/dev/null || true
        fi
    done
    echo "[2/3] 清理临时 overlay 目录 ... 完成"

    # [3/3] 取消挂载后逐项复核
    local remain_mounts su_ok dir_ok
    remain_mounts="$(count_our_overlays)"
    if [ ! -e /system/bin/su ]; then su_ok="是"; else su_ok="否"; fi
    if [ ! -e /mnt/xyao-su-overlay ] && [ ! -e /mnt/xyaw00-su-overlay ]; then dir_ok="是"; else dir_ok="否"; fi

    echo "[3/3] 取消挂载后复核："
    echo "  - /system/bin/su 已移除：$su_ok"
    echo "  - 临时 overlay 目录已清理：$dir_ok"
    echo "  - PID 1 挂载表残留临时 overlay：$remain_mounts 条"

    if [ "$remain_mounts" != "0" ] || [ "$su_ok" != "是" ]; then
        echo "[-] 取消挂载失败：复核未通过（su已移除=$su_ok, 残留挂载=$remain_mounts）"
        return 1
    fi

    update_desc '当前状态：已关闭'
    echo "[+] 取消挂载成功：已恢复原厂 /system/bin（无 overlay）"
    return 0
}

do_mount() {
    echo "[*] 当前无临时 su overlay，开始执行挂载..."

    if [ ! -f "$SU_SRC" ]; then
        echo "[-] 挂载失败：缺少模块内置 shim ($SU_SRC)"
        return 1
    fi
    if [ -e /system/bin/su ]; then
        echo "[-] 挂载失败：/system/bin/su 已存在（非本模块挂载），拒绝覆盖"
        return 1
    fi

    # [1/5] 准备目录、权限与 SELinux 标签
    if [ -e "$BASE" ]; then
        rm -rf "$BASE" 2>/dev/null || true
    fi

    local bin_meta bin_uid bin_gid bin_mode
    bin_meta="$(stat -c '%u %g %a' /system/bin)" || {
        echo "[-] 挂载失败：无法读取 /system/bin 属性"
        return 1
    }
    set -- $bin_meta
    bin_uid="$1"
    bin_gid="$2"
    bin_mode="$3"

    mkdir -p "$BASE/upper" "$BASE/work" "$BASE/merged" || {
        echo "[-] 挂载失败：创建 $BASE 目录失败"
        return 1
    }
    chmod 0700 "$BASE" "$BASE/work"
    chmod 0755 "$BASE/merged"

    # upper 与 upper/su 必须标为 system_file，避免 Enforcing 进程被 tmpfs/appdomain_tmpfs 拒绝。
    chown "$bin_uid:$bin_gid" "$BASE/upper" || { echo "[-] 挂载失败：chown upper 失败"; return 1; }
    chmod "$bin_mode" "$BASE/upper" || { echo "[-] 挂载失败：chmod upper 失败"; return 1; }
    chcon "$SECTX" "$BASE/upper" || { echo "[-] 挂载失败：chcon upper 失败"; return 1; }

    cp -f "$SU_SRC" "$BASE/upper/su" || { echo "[-] 挂载失败：复制 su shim 失败"; return 1; }
    chown 0:0 "$BASE/upper/su" || { echo "[-] 挂载失败：chown upper/su 失败"; return 1; }
    chmod 0755 "$BASE/upper/su" || { echo "[-] 挂载失败：chmod upper/su 失败"; return 1; }
    chcon "$SECTX" "$BASE/upper/su" || { echo "[-] 挂载失败：chcon upper/su 失败"; return 1; }
    echo "[1/5] 准备 $BASE 目录与 su shim（同步属性及 system_file 标签）... 完成"

    # [2/5] 挂载 overlay 到 merged
    if $NSENTER mount -t overlay overlay \
        -o "lowerdir=/system/bin,upperdir=$BASE/upper,workdir=$BASE/work" \
        "$BASE/merged"; then
        echo "[2/5] 挂载 overlay 到 $BASE/merged ... 成功"
    else
        echo "[2/5] 挂载 overlay 到 $BASE/merged ... 失败"
        rm -rf "$BASE" 2>/dev/null || true
        echo "[-] 挂载失败：overlay mount 返回错误"
        return 1
    fi

    # [3/5] 校验 merged 视图
    if [ -f "$BASE/merged/su" ] && [ -f "$BASE/merged/sh" ]; then
        echo "[3/5] 校验 merged/su 与 merged/sh ... 通过"
    else
        echo "[3/5] 校验 merged/su 与 merged/sh ... 失败，回滚"
        $NSENTER umount -l "$BASE/merged" 2>/dev/null || true
        rm -rf "$BASE" 2>/dev/null || true
        echo "[-] 挂载失败：merged 目录缺少 su 或 sh"
        return 1
    fi

    # [4/5] bind 挂载到 /system/bin
    if $NSENTER mount -o bind "$BASE/merged" /system/bin; then
        echo "[4/5] 绑定挂载 $BASE/merged -> /system/bin ... 成功"
    else
        echo "[4/5] 绑定挂载 $BASE/merged -> /system/bin ... 失败，回滚"
        $NSENTER umount -l "$BASE/merged" 2>/dev/null || true
        rm -rf "$BASE" 2>/dev/null || true
        echo "[-] 挂载失败：bind mount /system/bin 返回错误"
        return 1
    fi

    # [5/5] 挂载后逐项复核
    local mount_cnt su_exec bin_ctx su_ctx
    mount_cnt="$(count_our_overlays)"
    if [ -x /system/bin/su ]; then su_exec="是"; else su_exec="否"; fi
    bin_ctx="$(get_selinux_ctx /system/bin)"
    su_ctx="$(get_selinux_ctx /system/bin/su)"

    echo "[5/5] 挂载后复核："
    echo "  - /system/bin/su 存在且可执行：$su_exec（标签 $su_ctx）"
    echo "  - /system/bin 目录标签：$bin_ctx"
    echo "  - PID 1 挂载表命中临时 overlay：$mount_cnt 条"

    if [ "$su_exec" != "是" ] || [ "$mount_cnt" = "0" ]; then
        echo "[-] 挂载后复核未通过（su可执行=$su_exec, 挂载数=$mount_cnt），正在回滚..."
        if has_system_bin_overlay; then
            $NSENTER umount -l /system/bin 2>/dev/null || true
        fi
        if grep -q " $BASE/merged " /proc/1/mountinfo 2>/dev/null; then
            $NSENTER umount -l "$BASE/merged" 2>/dev/null || true
        fi
        rm -rf "$BASE" 2>/dev/null || true
        echo "[-] 挂载失败：已回滚临时挂载"
        return 1
    fi

    update_desc '当前状态：已开启'
    echo "[+] 挂载成功：全局 /system/bin/su 已启用（仅本 boot 有效，再次点击操作即可取消挂载）"
    return 0
}

if [ "$(count_our_overlays)" != "0" ]; then
    do_unmount
    rc=$?
else
    do_mount
    rc=$?
fi

# 留 50ms 缓冲窗口，避免脚本在打印最后几行后瞬间退出导致管理器 UI 漏收末尾 stdout；
# 优先用 sleep 0.05，不支持浮点时回退到 BusyBox usleep 50000。
sleep 0.05 2>/dev/null || usleep 50000 2>/dev/null || true
exit "$rc"
