#pragma once
// 本文件由 scripts/extract_sepolicy_types.py 从设备策略生成，请勿手动修改。
// 加载策略的 type 编号随固件编译结果固定；换固件必须重新生成，不能沿用。
// 来源: /vendor/etc/selinux/precompiled_sepolicy (SHA-256 4737e4149b061cae9d787580729fc54e01b3a431b60a8de2c604e8f6c5e2cf75)
// SELINUX_POLICYVERS 是运行期 /sys/fs/selinux/policyvers 的期望值：内核恒返回其支持的
// 策略版本上限 POLICYDB_VERSION_MAX（本机内核 5.10.43 为 33），并非已加载策略文件的版本。
constexpr unsigned int SELINUX_POLICYVERS = 33UL;
constexpr unsigned int SELINUX_POLICY_TYPE_NPRIM = 3816UL;
constexpr unsigned int SELINUX_TYPE_SHELL = 1386UL;
constexpr unsigned int SELINUX_TYPE_ZYGOTE = 1459UL;
constexpr unsigned int SELINUX_TYPE_SYSTEM_SERVER = 1399UL;
constexpr unsigned int SELINUX_TYPE_INSTALLD = 826UL;
constexpr unsigned int SELINUX_TYPE_INIT = 821UL;
constexpr unsigned int SELINUX_TYPE_UNTRUSTED_APP = 1420UL;
constexpr unsigned int SELINUX_TYPE_NETD = 869UL;

// 输入策略文件版本 30；33 是内核支持的版本上限，不是加载策略的版本（见上）。
// 脚本不校验输入策略与设备实际加载策略的 type 编号是否一致；换固件须重新生成并实机核对。
// 借用策略模式无法给原厂 policydb 打 sepolicy.rule 补丁，因此白名单放行最小必需系统域：
// - shell：BakaSU 守护进程、su 提权后上下文与 root 命令；
// - init：Zygisk Next 1.5.3 注入 PID 1 init（跨 socket 接收 payload FD）必需；
// - zygote / system_server：Zygisk Next 注入与 LSPosed 系统侧依赖；
// - installd：LSPosed 对 dex2oat 的 nosuid_transition 依赖。
// 所有普通 App 域（untrusted_app* 等）与 netd 等其余域保持原厂 Enforcing。
constexpr unsigned int SELINUX_PERMISSIVE_TYPES[] = {
    SELINUX_TYPE_SHELL,
    SELINUX_TYPE_INIT,
    SELINUX_TYPE_ZYGOTE,
    SELINUX_TYPE_SYSTEM_SERVER,
    SELINUX_TYPE_INSTALLD,
};
