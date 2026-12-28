#include <cerrno>
#include <cstdlib>
#include <cstring>
#include <unistd.h>
#include <linux/perf_event.h>
#include "../tools.h"
#include <cstring>
#include <sys/syscall.h>
#include "../const.h"
#include "leak.h"
// 建立事件：因为这东西太杂了，AI也讲不清楚，凑合用
int open_strategy(Print &print) {
    perf_event_attr a{};
    a.size = sizeof(perf_event_attr);
    a.type = PERF_TYPE_HARDWARE;//硬件事件
    a.config = PERF_COUNT_HW_CPU_CYCLES;//硬件事件下的时钟周期
    a.sample_period = 50000;//50000周期采样一次
    // 采样点排除用户代码
    a.exclude_user = 1;
    a.exclude_callchain_user = 1;
    a.disabled = 1;//建立事件后，手动开始采集
    a.sample_type = PERF_SAMPLE_IP | PERF_SAMPLE_CALLCHAIN;//影响环形缓冲区内，单位数据payload布局
    a.sample_max_stack = 8;//最大只采8层调用链
    int fd = (int)syscall(SYS_perf_event_open, &a, 0, -1, -1, 0);
    if (fd < 0) {
        print.err("perf 事件 (PERF_COUNT_HW_CPU_CYCLES) 创建失败: ", strerror(errno),
                  " (提示: 仅 adb shell/root 权限下可能允许 perf 采样)");
        exit(1);
    }
    return fd;
    //已删除两种备选事件
}