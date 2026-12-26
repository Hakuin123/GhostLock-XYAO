#pragma once
// XYAO PoC 模式：权限查验 + 持久 root shell daemon/客户端
int  xyao_check_permissions();      // 打印 uid/caps/SELinux 并做 root-only 写测试；返回 0=PASS
int  xyao_verify_main();            // --verify 入口: 查验; 若 XYAO_POC_SHELL 则接着起 daemon
void xyao_exec_self_verify();       // 重新 exec 自己 (--verify) —— 让 commoncap 在 exec 时算出满 caps
void xyao_start_daemon_then_exit(); // 查验后 fork 一个 root daemon（抽象 unix socket）并让父进程退出
int  xyao_client_main(int argc, char **argv); // --client [-c cmd] 连接 daemon 得到 root shell
void xyao_timing_begin();                    // 启动阶段计时
void xyao_step(int i, int n, const char *name);  // 进度行: [XYAO-PROGRESS] (i/n) name [t=累计, +增量]
