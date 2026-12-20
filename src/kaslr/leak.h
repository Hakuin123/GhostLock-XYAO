#pragma once
#include "../tools.h"
// 据群友提示，可直接写kptr_restrict从而读取kallsymbols，我没试过
inline std::vector<unsigned long> kaddr; //内核指针样本

int open_strategy(Print &print);
void parse_samples(char *d, int ds, int &nokptr, int &usamp, int &ccerr);
void slide_from_samples(Print &print);