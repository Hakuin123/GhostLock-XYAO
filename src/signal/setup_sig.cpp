#include <charconv>
#include <cstring>
#include <fcntl.h>
#include <memory>
#include <csignal>
#include <unistd.h>
#include <sys/syscall.h>
#include <cstdlib>
#include <sys/mman.h>
#include "../tools.h"
#include "../const.h"
static Print print("信号栈");
void setup_store() {
    store_fd = open(STORE_PATH, O_RDWR | O_CREAT | O_TRUNC, 0666);
    if (store_fd < 0) {
        print.err("阻塞文件创建失败 (", STORE_PATH, "): ", strerror(errno));
        exit(1);
    }
    if (ftruncate(store_fd, STORE_FILE_SIZE) != 0) {
        print.err("ftruncate 失败: ", strerror(errno));
        exit(1);
    }
    std::unique_ptr<char[]> buf(new char[STORE_FILE_SIZE]());//自动执行0初始化
    auto n = pwrite(store_fd, buf.get(), STORE_FILE_SIZE, 0);
    if (n != STORE_FILE_SIZE) {
        print.err("阻塞文件写入不完整: ", strerror(errno));
        exit(1);
    }
    if (fsync(store_fd) != 0) {
        print.err("fsync 失败: ", strerror(errno));
        exit(1);
    }
}

void setup_altstack() {
    if (getenv("REAL")) {
        STORE_PATH = "/data/local/tmp/erblk";
        system("mkdir -p /data/local/tmp");
    }
    setup_store(); //建阻塞源
    void *A = mmap(nullptr, MAP_FILE_LEN, PROT_READ | PROT_WRITE, MAP_PRIVATE, store_fd, 0);
    if (A == MAP_FAILED) {
        print.err("阻塞文件 mmap 映射失败: ", strerror(errno));
        exit(1);
    }
    long size = SS_SIZE;
    for (int i = 0; i < 10; i++) {
        stack_t ss{}; ss.ss_sp = A; ss.ss_size = size; ss.ss_flags = 0;
        if (sigaltstack(&ss, nullptr) != 0) {
            print.err("sigaltstack 设置失败: ", strerror(errno));
            exit(1);
        }
        check_mode = true;
        syscall(__NR_tgkill, getpid(), my_tid(), SIGUSR1);
        while (sigframe == 0) { //注意信号handler是异步的
            asm("yield");
        }
        check_mode = false;
        unsigned int pgoff = sigframe & 0xFFFUL;
        if (pgoff != WANT_PGOFF) {
            long d = (long)pgoff - (long)WANT_PGOFF;
            if (d >  0x800) d -= 0x1000;
            if (d < -0x800) d += 0x1000;
            size -= d;
            if (size+0x1000 < SS_SIZE || size > SS_SIZE+0x1000) {
                print.err("信号栈大小校准越界 (size=", size, ")，中止");
                exit(1);
            }
        }
        else return;
    }
    print.err("信号栈页偏移校准重试次数超限");
    exit(1);
}