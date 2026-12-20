#include <unistd.h>
#include "../tools.h"

void root_shell() {
    Print print("shell");
    print("===== XYAO-W00 root by @Hakuin123 | thanks to GhostLock @natsuu233 =====");
    char *argv[] = {(char*)"/system/bin/sh", (char*)"-i", nullptr};
    char *envp[] = {
        (char*)"PATH=/system/bin",
        (char*)"TERM=xterm-256color",
        (char*)"HOME=/", nullptr
    };
    execve("/system/bin/sh", argv, envp);
}