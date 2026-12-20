cmake_minimum_required(VERSION 3.28)
project(GhostLock)

set(CMAKE_CXX_STANDARD 20)
set(CMAKE_RUNTIME_OUTPUT_DIRECTORY "$ENV{HOME}/ghostlock/share")

add_executable(poc main.cpp
        tools.cpp
        kaslr/leak_slide.cpp
        init_addrs.cpp
        signal/setup_sig.cpp
        signal/sig_handler.cpp
        prim/prim.cpp
        selinux/selinux.cpp
        selinux/misc.cpp
        prim/misc.cpp
        kaslr/strategy.cpp
        kaslr/parse_samples.cpp
        kaslr/slide_from_samples.cpp
        prim2/prim2.cpp
        selinux/shell.cpp)
target_link_options(poc PRIVATE -static)