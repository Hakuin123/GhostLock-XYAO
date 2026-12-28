#!/system/bin/sh
# KernelSU 官方安装脚本：由内置安装器 source 执行。
# 不主动修改 /system，仅校验模块内 su shim 并设置执行权限与 SELinux 标签。

if [ ! -f "$MODPATH/bin/su" ]; then
    abort "! 缺少 $MODPATH/bin/su，安装包不完整"
fi

set_perm "$MODPATH/bin/su" 0 0 0755 u:object_r:system_file:s0
set_perm "$MODPATH/action.sh" 0 0 0755
set_perm "$MODPATH/service.sh" 0 0 0755

ui_print "- XYAO 临时 su 开关安装完成"
ui_print "- 开机默认不自动挂载；在管理器模块页点击「操作」按钮即可按需挂载或懒卸载 /system/bin/su"
