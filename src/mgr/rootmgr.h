#pragma once
// XYAO-W00 BakaSU 越狱模式：在 exploit 仍持有 kRW 原语时接入 root 管理器。
// 必须在 Prim2::cleanup_leak() 之前调用；它使用 Prim2 的短签名窗口加载 ko，
// 然后执行 libksud late-load 并准备本 boot 的 /system/bin/su overlay。
int xyao_root_mgr_setup();
