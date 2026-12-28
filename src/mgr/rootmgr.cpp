// XYAO-W00 root 权限管理器（BakaSU late-load）接入实现。
// 关键边界：kRW 只在 cleanup_leak() 之前存在，所以所有需要内核写的步骤都必须
// 在这里完成；cleanup 之后只保留普通 root 凭据、ksud 驱动和本 boot 的 overlay。
#include "rootmgr.h"
#include "../const.h"
#include "../selinux/const.h"
#include "../prim2/prim2.h"
#include <cerrno>
#include <cstdarg>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <dirent.h>
#include <fcntl.h>
#include <grp.h>
#include <limits.h>
#include <string>
#include <sys/mount.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <sys/xattr.h>
#include <unistd.h>

namespace {

// 设备端路径由 scripts/root-mgr.ps1 在触发 exploit 之前 push 并做 md5 校验，
// 进入这里后先 chown 0:0，防止其他 shell 进程之后替换。
// 目录由 scripts/root-mgr.ps1 按 boot_id 命名后经 XYAO_MGR_DIR 传入，避免上一次 boot
// 的 root 0700 目录挡住下一 boot 的 shell push。
std::string g_mgr_dir = "/data/local/tmp/xyao-mgr";
std::string g_libksud, g_ko, g_su, g_late_log;

bool init_mgr_paths() {
    const char *env = getenv("XYAO_MGR_DIR");
    if (env && *env) {
        // 只允许 /data/local/tmp/ 下的绝对路径；拒绝 .. 是防止环境变量误指到别处。
        if (strncmp(env, "/data/local/tmp/", 16) != 0 || strstr(env, "..") || strlen(env) > 180) return false;
        g_mgr_dir = env;
    }
    g_libksud = g_mgr_dir + "/libksud.so";
    g_ko = g_mgr_dir + "/bakasu-custom.ko";
    g_su = g_mgr_dir + "/su";
    g_late_log = g_mgr_dir + "/late-load.log";
    return true;
}
constexpr const char *P_OVERLAY = "/mnt/xyao-su-overlay";
constexpr const char *P_PRIVATE_SU = "/data/local/tmp/xyao-su";
constexpr const char *MGR_PACKAGE = "com.resukisu.resukisu";
constexpr const char *P_KSUD_DEBUG = "/data/adb/ksud";

bool no_su_overlay_enabled() {
    const char *v = getenv("XYAO_NO_SU_OVERLAY");
    return v && v[0] != '\0' && strcmp(v, "0") != 0;
}

// XYAO 104.2.0.251 的链接地址（symbols.kallsyms）。运行时还需加 slide 与 SHIFT_ALL。
constexpr unsigned long LINK_SIG_ENFORCE_XYAO = 0xffffffc01333f0e8UL;
constexpr unsigned long long LIBKSUD_SIZE = 6007496ULL;
constexpr unsigned long long KO_SIZE = 429248ULL;
constexpr unsigned long long SU_SIZE = 2648ULL;

void ml(const char *fmt, ...) {
    char b[1024];
    va_list ap;
    va_start(ap, fmt);
    vsnprintf(b, sizeof(b), fmt, ap);
    va_end(ap);
    printf("[mgr] %s\n", b);
    fflush(stdout);
}

bool wait_timeout(pid_t pid, int *st, int timeout_ms) {
    int waited = 0;
    for (;;) {
        pid_t w = waitpid(pid, st, WNOHANG);
        if (w == pid) return true;
        if (w < 0) {
            if (errno == EINTR) continue;
            return false;
        }
        if (waited >= timeout_ms) return false;
        usleep(20000);
        waited += 20;
    }
}

// /proc/modules 中 kernelsu 的状态决定能否继续；Live 以外都视为不可用。
enum ModuleState { MOD_UNKNOWN = -1, MOD_ABSENT = 0, MOD_PRESENT = 1, MOD_LIVE = 2 };
ModuleState module_state() {
    FILE *f = fopen("/proc/modules", "r");
    if (!f) return MOD_UNKNOWN;
    char line[512];
    ModuleState res = MOD_ABSENT;
    while (fgets(line, sizeof(line), f)) {
        if (strncmp(line, "kernelsu ", 9) != 0) continue;
        char state[32] = {0};
        if (sscanf(line, "%*s %*s %*s %*s %31s", state) != 1) {
            res = MOD_UNKNOWN;
            break;
        }
        res = (strcmp(state, "Live") == 0) ? MOD_LIVE : MOD_PRESENT;
        break;
    }
    if (ferror(f)) res = MOD_UNKNOWN;
    fclose(f);
    return res;
}

bool read_int_file(const char *path, long *out) {
    FILE *f = fopen(path, "r");
    if (!f) return false;
    long v = 0;
    int n = fscanf(f, "%ld", &v);
    fclose(f);
    if (n != 1) return false;
    *out = v;
    return true;
}

bool dir_has_entries(const char *path, bool *exists, bool *has) {
    DIR *d = opendir(path);
    if (!d) {
        if (errno == ENOENT) { *exists = false; *has = false; return true; }
        return false;
    }
    *exists = true;
    *has = false;
    struct dirent *e;
    while ((e = readdir(d)) != nullptr) {
        if (!strcmp(e->d_name, ".") || !strcmp(e->d_name, "..")) continue;
        *has = true;
        break;
    }
    closedir(d);
    return true;
}

bool regular_with_size(const char *path, unsigned long long want) {
    struct stat st;
    if (lstat(path, &st) != 0 || !S_ISREG(st.st_mode)) {
        ml("%s 不是普通文件或不存在: %s", path, strerror(errno));
        return false;
    }
    if ((unsigned long long)st.st_size != want) {
        ml("%s 大小不对: %lld != %llu", path, (long long)st.st_size, want);
        return false;
    }
    return true;
}

bool prepare_artifacts() {
    struct stat st;
    if (lstat(g_mgr_dir.c_str(), &st) != 0 || !S_ISDIR(st.st_mode)) {
        ml("缺少产物目录 %s: %s", g_mgr_dir.c_str(), strerror(errno));
        return false;
    }
    if (!regular_with_size(g_libksud.c_str(), LIBKSUD_SIZE) ||
        !regular_with_size(g_ko.c_str(), KO_SIZE) ||
        !regular_with_size(g_su.c_str(), SU_SIZE)) return false;
    // 先确认内容/大小后收紧所有权；之后 shell 无法替换这些 root 会执行的输入。
    if (chown(g_mgr_dir.c_str(), 0, 0) != 0 || chmod(g_mgr_dir.c_str(), 0700) != 0) {
        ml("收紧产物目录失败: %s", strerror(errno));
        return false;
    }
    const char *files[] = {g_libksud.c_str(), g_ko.c_str(), g_su.c_str()};
    const mode_t modes[] = {0755, 0644, 0755};
    for (int i = 0; i < 3; i++) {
        if (chown(files[i], 0, 0) != 0 || chmod(files[i], modes[i]) != 0) {
            ml("chown/chmod %s 失败: %s", files[i], strerror(errno));
            return false;
        }
    }
    return true;
}

bool preflight(const unsigned char &sig_orig) {
    long modules_disabled = -1;
    if (!read_int_file("/proc/sys/kernel/modules_disabled", &modules_disabled) ||
        modules_disabled != 0) {
        ml("modules_disabled=%ld，拒绝加载模块", modules_disabled);
        return false;
    }
    ModuleState ms = module_state();
    if (ms != MOD_ABSENT) {
        ml("加载前 /proc/modules 状态不是未加载 (state=%d)；同 boot 不复用旧状态", (int)ms);
        return false;
    }
    struct stat st;
    if (lstat("/system/bin/su", &st) == 0) {
        ml("/system/bin/su 已存在，拒绝覆盖");
        return false;
    }
    if (errno != ENOENT) {
        ml("无法确认 /system/bin/su 不存在: %s", strerror(errno));
        return false;
    }
    bool exists = false, has = false;
    if (!dir_has_entries("/data/adb/modules", &exists, &has)) {
        ml("无法检查 /data/adb/modules: %s", strerror(errno));
        return false;
    }
    if (exists && has) {
        if (getenv("XYAO_STRICT_MODULES")) {
            ml("/data/adb/modules 非空；XYAO_STRICT_MODULES=1，拒绝继续");
            return false;
        }
        ml("提示：/data/adb/modules 非空；默认继续，late-load 可能执行现有模块脚本");
    }
    if (lstat(P_OVERLAY, &st) == 0 || errno != ENOENT) {
        ml("overlay 目录 %s 已存在；同 boot 不重复挂载", P_OVERLAY);
        return false;
    }
    if (sig_orig != 1) {
        ml("sig_enforce 初值=%u，不是预期的 1", (unsigned)sig_orig);
        return false;
    }
    return true;
}

// Prim2 以 8 字节为单位读写；sig_enforce 是 int（其后还有 4 字节 padding 到下一符号），
// 所以这里读 qword 后只替换最低字节并写回，保留同 qword 的其余字节。
unsigned long sig_enforce_addr() {
    return LINK_SIG_ENFORCE_XYAO + slide + 0x80000UL;
}

bool read_sig_enforce(unsigned char *out) {
    std::vector<unsigned long> d;
    Prim2::getInstance().read_rt(sig_enforce_addr(), d, 1, true);
    if (d.empty()) return false;
    *out = (unsigned char)(d[0] & 0xffUL);
    return true;
}

bool set_sig_enforce(unsigned char val) {
    std::vector<unsigned long> d;
    Prim2::getInstance().read_rt(sig_enforce_addr(), d, 1, true);
    if (d.empty()) return false;
    unsigned long nv = (d[0] & ~0xffUL) | (unsigned long)(val & 0xff);
    if (nv != d[0]) Prim2::getInstance().write_rt(sig_enforce_addr(), nv, true);
    unsigned char got = 0xff;
    if (!read_sig_enforce(&got)) return false;
    return got == val;
}

// 在 sig_enforce=0 的窗口内 insmod。父进程负责恢复签名开关；guardian 在父进程
// 异常消失（管道 EOF）时兜底恢复，避免把关闭签名校验的状态留给后续进程。
bool load_module(unsigned long borrowed_policy, unsigned long borrowed_avc) {
    int guard[2];
    if (pipe(guard) != 0) {
        ml("pipe 失败: %s", strerror(errno));
        return false;
    }
    fflush(stdout);
    pid_t g = fork();
    if (g < 0) { close(guard[0]); close(guard[1]); ml("fork guardian 失败"); return false; }
    if (g == 0) {
        close(guard[1]);
        char c = 0;
        ssize_t n;
        do { n = read(guard[0], &c, 1); } while (n < 0 && errno == EINTR);
        close(guard[0]);
        if (n == 1 && c == 'R') _exit(0);
        // 没有收到正常退出握手：尝试把签名校验恢复成原值 1。
        if (set_sig_enforce(1)) _exit(0);
        _exit(1);
    }
    close(guard[0]);
    if (!set_sig_enforce(0)) {
        ml("无法把 sig_enforce 写为 0");
        close(guard[1]);
        int gs = 0; waitpid(g, &gs, 0);
        return false;
    }
    unsigned char obs = 0xff;
    if (!read_sig_enforce(&obs) || obs != 0) {
        ml("sig_enforce 写 0 后回读=%u", (unsigned)obs);
        set_sig_enforce(1);
        close(guard[1]);
        int gs = 0; waitpid(g, &gs, 0);
        return false;
    }
    ml("module signature window opened (sig_enforce=0)");

    char policy_arg[64], avc_arg[64];
    snprintf(policy_arg, sizeof(policy_arg), "borrowed_policy_addr=0x%lx", borrowed_policy);
    snprintf(avc_arg, sizeof(avc_arg), "borrowed_avc_addr=0x%lx", borrowed_avc);
    fflush(stdout);
    pid_t loader = fork();
    if (loader == 0) {
        close(guard[1]);
        Prim2::getInstance().close_leak_fds();
        execl(g_libksud.c_str(), "libksud.so", "insmod", g_ko.c_str(),
              "allow_shell=1", "borrowed_policy=1", policy_arg, avc_arg, (char *)nullptr);
        dprintf(2, "[mgr] exec libksud insmod failed: %s\n", strerror(errno));
        _exit(127);
    }
    if (loader < 0) {
        ml("fork loader 失败: %s", strerror(errno));
        set_sig_enforce(1);
        close(guard[1]);
        int gs = 0; waitpid(g, &gs, 0);
        return false;
    }

    bool loaded = false;
    int lst = 0;
    bool reaped = false;
    for (int i = 0; i < 300; i++) {
        if (!reaped) {
            pid_t w = waitpid(loader, &lst, WNOHANG);
            if (w == loader) reaped = true;
            else if (w < 0 && errno != EINTR) reaped = true;
        }
        if (module_state() == MOD_LIVE) { loaded = true; break; }
        usleep(100000);
    }
    bool restored = set_sig_enforce(1);
    if (!restored) {
        // 不发送 R：关闭写端，让 guardian 继续尝试恢复，而不是退出。
        ml("父进程恢复 sig_enforce=1 失败，交给 guardian 兜底");
        close(guard[1]);
        int gs = 0; waitpid(g, &gs, 0);
        return false;
    }
    unsigned char after = 0xff;
    if (!read_sig_enforce(&after) || after != 1) {
        ml("恢复后 sig_enforce 回读=%u", (unsigned)after);
        return false;
    }
    ml("module-signature enforcement restored (sig_enforce=1)");
    char r = 'R';
    (void)!write(guard[1], &r, 1);
    close(guard[1]);
    int gs = 0;
    waitpid(g, &gs, 0);

    for (int i = 0; i < 50 && !reaped; i++) {
        pid_t w = waitpid(loader, &lst, WNOHANG);
        if (w == loader) reaped = true;
        else if (w < 0 && errno != EINTR) reaped = true;
        else usleep(100000);
    }
    if (!reaped) {
        ml("insmod 子进程 5 秒内未退出");
        return false;
    }
    if (!loaded || module_state() != MOD_LIVE) {
        ml("kernelsu 模块未达到 Live (state=%d)", (int)module_state());
        return false;
    }
    if (!WIFEXITED(lst) || WEXITSTATUS(lst) != 0) {
        ml("insmod 退出异常 status=0x%x", lst);
        return false;
    }
    ml("BakaSU LKM loaded: kernelsu Live");
    return true;
}

// 所有子进程 exec 前都关掉继承的 sysctl 读写 fd，避免它们带着 kRW 原语继续跑。
bool debug_info_probe() {
    pid_t p = fork();
    if (p < 0) return false;
    if (p == 0) {
        Prim2::getInstance().close_leak_fds();
        int dn = open("/dev/null", O_RDWR);
        if (dn >= 0) { dup2(dn, 1); dup2(dn, 2); if (dn > 2) close(dn); }
        execl(P_KSUD_DEBUG, "ksud", "debug", "info", (char *)nullptr);
        _exit(127);
    }
    int st = 0;
    if (!wait_timeout(p, &st, 15000)) {
        kill(p, SIGKILL);
        waitpid(p, &st, 0);
        return false;
    }
    return WIFEXITED(st) && WEXITSTATUS(st) == 0;
}

// 新版 libksud late-load 会先 daemonize 再异步执行阶段脚本与末尾的 am force-stop；
// 在返回前等待该后台进程结束，避免它晚于 root-mgr.ps1 把刚拉起的 Manager 杀掉。
bool late_load_daemon_running() {
    DIR *d = opendir("/proc");
    if (!d) return false;
    bool running = false;
    struct dirent *e;
    while ((e = readdir(d)) != nullptr) {
        if (e->d_name[0] < '0' || e->d_name[0] > '9') continue;
        char path[64];
        snprintf(path, sizeof(path), "/proc/%s/cmdline", e->d_name);
        int fd = open(path, O_RDONLY | O_CLOEXEC);
        if (fd < 0) continue;
        char buf[512];
        ssize_t n = read(fd, buf, sizeof(buf) - 1);
        close(fd);
        if (n <= 0) continue;
        bool has_libksud = false, has_late_load = false;
        ssize_t pos = 0;
        while (pos < n) {
            const char *arg = buf + pos;
            size_t len = strnlen(arg, (size_t)(n - pos));
            if (len > 0) {
                if (strcmp(arg, "libksud.so") == 0 || strstr(arg, "libksud.so") != nullptr)
                    has_libksud = true;
                if (strcmp(arg, "late-load") == 0)
                    has_late_load = true;
            }
            pos += (ssize_t)len + 1;
        }
        if (has_libksud && has_late_load) {
            running = true;
            break;
        }
    }
    closedir(d);
    return running;
}

void wait_late_load_daemon_exit(int timeout_ms) {
    int waited = 0;
    while (waited < timeout_ms && late_load_daemon_running()) {
        usleep(200000);
        waited += 200;
    }
    if (waited > 0) {
        if (late_load_daemon_running())
            ml("提示：libksud late-load 后台进程 %dms 后仍在运行，继续后续步骤", waited);
        else
            ml("libksud late-load 后台进程已退出 (waited %dms)", waited);
    }
}

bool late_load_stage() {
    int lf = open(g_late_log.c_str(), O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, 0600);
    fflush(stdout);
    pid_t p = fork();
    if (p < 0) { if (lf >= 0) close(lf); ml("fork late-load 失败"); return false; }
    if (p == 0) {
        Prim2::getInstance().close_leak_fds();
        if (lf >= 0) { dup2(lf, 1); dup2(lf, 2); if (lf > 2) close(lf); }
        execl(g_libksud.c_str(), "libksud.so", "late-load", "--allow-shell",
              "--package-name", MGR_PACKAGE, (char *)nullptr);
        dprintf(2, "[mgr] exec libksud late-load failed: %s\n", strerror(errno));
        _exit(127);
    }
    if (lf >= 0) close(lf);
    int st = 0;
    if (!wait_timeout(p, &st, 30000)) {
        kill(p, SIGKILL); waitpid(p, &st, 0);
        ml("late-load 30 秒未返回");
        return false;
    }
    if (!WIFEXITED(st) || WEXITSTATUS(st) != 0) {
        ml("late-load 失败 status=0x%x (see %s)", st, g_late_log.c_str());
        return false;
    }
    ml("libksud late-load returned 0; waiting for ksud ready");
    for (int i = 0; i < 30; i++) {
        if (access(P_KSUD_DEBUG, X_OK) == 0 && debug_info_probe()) {
            ml("ksud debug info OK (late-load ready)");
            wait_late_load_daemon_exit(15000);
            return true;
        }
        sleep(1);
    }
    ml("ksud debug info 在 30 秒内未就绪");
    return false;
}

bool copy_file_owned(const char *src, const char *dst, mode_t mode) {
    int in = open(src, O_RDONLY | O_CLOEXEC);
    if (in < 0) return false;
    int out = open(dst, O_WRONLY | O_CREAT | O_EXCL | O_CLOEXEC, mode);
    if (out < 0) { close(in); return false; }
    char buf[65536];
    bool ok = true;
    for (;;) {
        ssize_t n = read(in, buf, sizeof(buf));
        if (n < 0) { if (errno == EINTR) continue; ok = false; break; }
        if (n == 0) break;
        ssize_t off = 0;
        while (off < n) {
            ssize_t w = write(out, buf + off, (size_t)(n - off));
            if (w < 0) { if (errno == EINTR) continue; ok = false; break; }
            off += w;
        }
        if (!ok) break;
    }
    if (ok && (fchown(out, 0, 0) != 0 || fchmod(out, mode) != 0 || fsync(out) != 0)) ok = false;
    close(out); close(in);
    return ok;
}

// 把 BakaSU 的 su shim 经临时 overlay 显露到 /system/bin/su；只在本 boot 有效。
// 方式来自 ALN v7 的已验证路径：/mnt tmpfs 做 upper/work，私有 trial 后 bind 到 /system/bin。
bool setup_su_overlay() {
    struct stat lo;
    if (stat("/system/bin", &lo) != 0 || !S_ISDIR(lo.st_mode)) {
        ml("stat /system/bin 失败: %s", strerror(errno));
        return false;
    }
    struct stat st;
    if (lstat("/system/bin/su", &st) == 0) { ml("/system/bin/su 已存在"); return false; }
    if (lstat(P_OVERLAY, &st) == 0) { ml("overlay 基目录已存在，拒绝重复挂载"); return false; }
    if (mkdir(P_OVERLAY, 0700) != 0) { ml("mkdir overlay base 失败: %s", strerror(errno)); return false; }
    char upper[PATH_MAX], work[PATH_MAX], merged[PATH_MAX];
    snprintf(upper, sizeof(upper), "%s/upper", P_OVERLAY);
    snprintf(work, sizeof(work), "%s/work", P_OVERLAY);
    snprintf(merged, sizeof(merged), "%s/merged", P_OVERLAY);
    if (mkdir(upper, 0700) != 0 || mkdir(work, 0700) != 0 || mkdir(merged, 0755) != 0) {
        ml("mkdir overlay upper/work/merged 失败: %s", strerror(errno));
        return false;
    }
    // overlay 合并目录的属性必须与 lower /system/bin 一致，否则普通 shell 不能 traverse；
    // 同时把 upper 目录本身与 upper/su 都标成 system_file，避免 Enforcing 进程（如 netd）
    // 访问 /system/bin 目录时撞到 tmpfs 标签，或普通 App 执行 su 时撞到 appdomain_tmpfs。
    constexpr char kSystemFileContext[] = "u:object_r:system_file:s0";
    if (chown(upper, lo.st_uid, lo.st_gid) != 0 || chmod(upper, lo.st_mode & 07777) != 0) {
        ml("设置 upper 属性失败: %s", strerror(errno));
        return false;
    }
    if (setxattr(upper, "security.selinux", kSystemFileContext, sizeof(kSystemFileContext), 0) != 0) {
        ml("设置 upper SELinux 标签失败: %s", strerror(errno));
        return false;
    }
    char su_dst[PATH_MAX];
    snprintf(su_dst, sizeof(su_dst), "%s/su", upper);
    if (!copy_file_owned(g_su.c_str(), su_dst, 0755)) {
        ml("复制 su shim 到 upper 失败: %s", strerror(errno));
        return false;
    }
    // 标成 system_file 后各 App 域可以执行 shim，但是否真能拿到 root 仍由 KernelSU UID 白名单决定。
    if (setxattr(su_dst, "security.selinux", kSystemFileContext, sizeof(kSystemFileContext), 0) != 0) {
        ml("设置 su SELinux 标签失败: %s", strerror(errno));
        return false;
    }
    char opts[PATH_MAX * 3];
    snprintf(opts, sizeof(opts), "lowerdir=/system/bin,upperdir=%s,workdir=%s", upper, work);
    if (mount("overlay", merged, "overlay", 0, opts) != 0) {
        ml("overlay mount 失败: %s", strerror(errno));
        return false;
    }
    struct stat ms;
    if (stat(merged, &ms) != 0 || ms.st_uid != lo.st_uid || ms.st_gid != lo.st_gid ||
        (ms.st_mode & 07777) != (lo.st_mode & 07777)) {
        ml("merged 根属性与 /system/bin 不一致");
        return false;
    }
    char merged_su[PATH_MAX], merged_sh[PATH_MAX];
    snprintf(merged_su, sizeof(merged_su), "%s/su", merged);
    snprintf(merged_sh, sizeof(merged_sh), "%s/sh", merged);
    if (stat(merged_su, &st) != 0 || (unsigned long long)st.st_size != SU_SIZE ||
        stat(merged_sh, &st) != 0) {
        ml("merged 中 su/sh 缺失或 su 大小不符");
        return false;
    }
    // 在 bind 到 /system/bin 之前，用 uid=2000 的子进程实际 exec 一次 merged/sh，
    // 确认普通 shell 的 traverse 权限没问题（ALN v7 的实测教训：upper 模式错会 EACCES）。
    if (chmod(P_OVERLAY, 0711) != 0) { ml("chmod overlay base 0711 失败"); return false; }
    fflush(stdout);
    pid_t probe = fork();
    if (probe == 0) {
        Prim2::getInstance().close_leak_fds();
        setgroups(0, nullptr);
        if (setgid(2000) != 0 || setuid(2000) != 0) _exit(120);
        execl(merged_sh, "sh", "-c", "id", (char *)nullptr);
        _exit(127);
    }
    int pst = 0;
    bool probed = (probe > 0) && wait_timeout(probe, &pst, 10000);
    if (!probed) { if (probe > 0) { kill(probe, SIGKILL); waitpid(probe, &pst, 0); } }
    if (chmod(P_OVERLAY, 0700) != 0) ml("恢复 overlay base 0700 失败: %s", strerror(errno));
    if (!probed || !WIFEXITED(pst) || WEXITSTATUS(pst) != 0) {
        ml("uid=2000 无法 exec merged/sh (status=0x%x)", pst);
        return false;
    }
    // 真正挂到 /system/bin；共享挂载传播让 init/zygote/adbd 的新进程都看到 su。
    if (mount(merged, "/system/bin", nullptr, MS_BIND, nullptr) != 0) {
        ml("bind mount %s -> /system/bin 失败: %s", merged, strerror(errno));
        return false;
    }
    if (stat("/system/bin/su", &st) != 0 || (unsigned long long)st.st_size != SU_SIZE) {
        ml("bind 后 /system/bin/su 不可见或大小不对");
        return false;
    }
    // 向内核 kernel_umount 登记临时挂载点并打开 module_mounted 门控：
    // 内核侧使用 list_add（LIFO），因此先加 merged 再加 /system/bin，卸载时先卸 /system/bin 再卸 merged。
    auto run_ksud = [](const char *a1, const char *a2, const char *a3, const char *a4, const char *a5) {
        fflush(stdout);
        pid_t p = fork();
        if (p == 0) {
            Prim2::getInstance().close_leak_fds();
            execl(P_KSUD_DEBUG, "ksud", a1, a2, a3, a4, a5, (char *)nullptr);
            _exit(127);
        }
        int st = 0;
        bool ok = (p > 0) && wait_timeout(p, &st, 10000);
        if (!ok) { if (p > 0) { kill(p, SIGKILL); waitpid(p, &st, 0); } return false; }
        return WIFEXITED(st) && WEXITSTATUS(st) == 0;
    };
    if (!run_ksud("kernel", "umount", "add", merged, "--flags=2"))
        ml("警告：登记 umount 路径 %s 失败", merged);
    if (!run_ksud("kernel", "umount", "add", "/system/bin", "--flags=2"))
        ml("警告：登记 umount 路径 /system/bin 失败");
    if (!run_ksud("kernel", "notify-module-mounted", nullptr, nullptr, nullptr))
        ml("警告：触发 kernel notify-module-mounted 失败");
    ml("su overlay active: /system/bin/su -> BakaSU shim (this boot only)");
    return true;
}

// 无全局 overlay 模式：不改 /system/bin 挂载，仅在 /data/local/tmp 放置 root:shell 0750 的受控 su。
// 普通 App 同时受 SELinux（shell_data_file）与 Unix DAC（other=0）双重隔离，无法访问该路径。
bool setup_private_su() {
    if (unlink(P_PRIVATE_SU) != 0 && errno != ENOENT) {
        ml("清理旧受控 su %s 失败: %s", P_PRIVATE_SU, strerror(errno));
        return false;
    }
    if (!copy_file_owned(g_su.c_str(), P_PRIVATE_SU, 0750)) {
        ml("复制 su shim 到 %s 失败: %s", P_PRIVATE_SU, strerror(errno));
        return false;
    }
    if (chown(P_PRIVATE_SU, 0, 2000) != 0 || chmod(P_PRIVATE_SU, 0750) != 0) {
        ml("设置 %s 属主/权限 (0:2000 0750) 失败: %s", P_PRIVATE_SU, strerror(errno));
        unlink(P_PRIVATE_SU);
        return false;
    }
    struct stat st;
    if (lstat(P_PRIVATE_SU, &st) != 0 || !S_ISREG(st.st_mode) ||
        (unsigned long long)st.st_size != SU_SIZE ||
        st.st_uid != 0 || st.st_gid != 2000 || (st.st_mode & 07777) != 0750) {
        ml("受控 su %s 校验失败", P_PRIVATE_SU);
        unlink(P_PRIVATE_SU);
        return false;
    }
    ml("su overlay skipped (XYAO_NO_SU_OVERLAY=1); private su active: %s (0:2000 0750)", P_PRIVATE_SU);
    return true;
}

} // namespace

int xyao_root_mgr_setup() {
    if (!init_mgr_paths()) { printf("XYAO_ROOT_MGR: FAIL (XYAO_MGR_DIR)\n"); return 1; }
    printf("\n===== XYAO-W00 root manager: BakaSU late-load =====\n");
    fflush(stdout);
    if (getuid() != 0 || geteuid() != 0) {
        printf("XYAO_ROOT_MGR: FAIL (not uid=0)\n");
        return 1;
    }
    if (!prepare_artifacts()) { printf("XYAO_ROOT_MGR: FAIL (artifacts)\n"); return 1; }
    unsigned char sig0 = 0xff;
    if (!read_sig_enforce(&sig0)) {
        printf("XYAO_ROOT_MGR: FAIL (read sig_enforce)\n");
        return 1;
    }
    ml("sig_enforce addr=0x%lx value=%u", sig_enforce_addr(), (unsigned)sig0);
    if (!preflight(sig0)) { printf("XYAO_ROOT_MGR: FAIL (preflight)\n"); return 1; }

    std::vector<unsigned long> d;
    Prim2::getInstance().read_rt(LINK_SELINUX_STATE + 96 + slide, d, 1, true);
    if (d.empty()) { printf("XYAO_ROOT_MGR: FAIL (read avc)\n"); return 1; }
    unsigned long avc = d[0];
    d.clear();
    Prim2::getInstance().read_rt(LINK_SELINUX_STATE + 104 + slide, d, 1, true);
    if (d.empty()) { printf("XYAO_ROOT_MGR: FAIL (read policy)\n"); return 1; }
    unsigned long policy = d[0];
    unsigned long expected_policy = LINK_INIT_THREAD_UNION + 0x100 + slide;
    if (policy != expected_policy || !is_kptr(avc)) {
        ml("borrowed pointers mismatch: policy=0x%lx expected=0x%lx avc=0x%lx", policy, expected_policy, avc);
        printf("XYAO_ROOT_MGR: FAIL (borrowed pointers)\n");
        return 1;
    }
    ml("borrowed policy=0x%lx avc=0x%lx", policy, avc);
    if (!load_module(policy, avc)) { printf("XYAO_ROOT_MGR: FAIL (module load)\n"); return 1; }
    if (!late_load_stage()) { printf("XYAO_ROOT_MGR: FAIL (late-load)\n"); return 1; }
    if (no_su_overlay_enabled()) {
        if (!setup_private_su()) { printf("XYAO_ROOT_MGR: FAIL (private su)\n"); return 1; }
        printf("XYAO_ROOT_MGR: READY (module=Live, late_load=ok, su_overlay=skipped)\n");
    } else {
        // 切回默认 overlay 模式时清理先前 -NoSuOverlay 留在持久化 /data/local/tmp 的私有 su。
        if (unlink(P_PRIVATE_SU) == 0) {
            ml("已清理历史受控 su: %s", P_PRIVATE_SU);
        } else if (errno != ENOENT) {
            ml("清理历史受控 su %s 失败: %s", P_PRIVATE_SU, strerror(errno));
            printf("XYAO_ROOT_MGR: FAIL (cleanup private su)\n");
            return 1;
        }
        if (!setup_su_overlay()) { printf("XYAO_ROOT_MGR: FAIL (su overlay)\n"); return 1; }
        printf("XYAO_ROOT_MGR: READY (module=Live, late_load=ok, su_overlay=ok)\n");
    }
    fflush(stdout);
    return 0;
}
