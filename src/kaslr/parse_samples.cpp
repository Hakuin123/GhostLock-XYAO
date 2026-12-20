#include "../tools.h"
#include <linux/perf_event.h>
#include "../const.h"
#include "leak.h"
//筛选内核态指针
void parse_samples(char *d, int ds, int &nokptr, int &usamp, int &ccerr) {
    kaddr.reserve(PERF_MAXP);
    // 内核样本：misc=1，ip=内核地址，nr = 9 = 1 个 PERF_CONTEXT_KERNEL(0xffffffffffffff80) + 8 帧
    // 用户样本：misc=2，ip=busybox地址(qemu实测0x441468…)，nr = 0
    int hs = sizeof(perf_event_header);
    //这个环形缓冲区的设计很阴间，边界情况先粗略判断：pos+hs < ds，后续时刻注意边界
    for (int pos = 0; pos+hs < ds && kaddr.size() < PERF_MAXP; ) {
        auto eh = (perf_event_header*)(d + pos);
        if (eh->type == PERF_RECORD_SAMPLE) {
            if (eh->misc == 1) {
                char* p = (char*)eh + hs;//这条数据起点
                char* end = (char*)eh + eh->size;//这条数据末尾
                unsigned long ip = 0;
                if (p + 8 <= end) {
                    ip = *(unsigned long*)p;
                    p += 8;
                }
                if (!is_kptr(ip)) ++nokptr;
                else if (kaddr.size() < PERF_MAXP) kaddr.push_back(ip);
                else return;
                unsigned long nr_cc = 0;
                if (p + 8 <= end) {
                    nr_cc = *(unsigned long*)p;
                    p += 8;
                }
                if (nr_cc > 9) ++ccerr;
                else {
                    p += 8;//跳过魔数
                    for (long c = 0; c < nr_cc && p+8 <= end; c++, p += 8) {
                        long v = *(long*)p;
                        if (!is_kptr(v)) ++nokptr;
                        else if (kaddr.size() < PERF_MAXP) kaddr.push_back(v);
                        else return;
                    }
                }
            }
            else if (eh->misc == 2) {//qemu可能混入用户态指针(约一半)
                ++usamp;
            }
        }
        if (eh->size == 0) {
            //预期缓冲区会写满（10万个事件不止32页），因为调用方没移动data_tail，所以内核会丢弃放不下的新事件，
            //读到0是因为缓冲区创建时清零，剩余空间不足一个事件
            return;
        }
        pos += eh->size;
    }
}