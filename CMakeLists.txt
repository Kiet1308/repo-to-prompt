cmake_minimum_required(VERSION 3.20)

project(r2p LANGUAGES CXX)

if(NOT WIN32)
    message(FATAL_ERROR "r2p targets Windows x64 only.")
endif()

add_executable(r2p main.cpp)

# NT-native enumeration and relative opens (NtOpenFile / NtQueryDirectoryFile)
target_link_libraries(r2p PRIVATE ntdll)

set_target_properties(r2p PROPERTIES
    CXX_STANDARD 20
    CXX_STANDARD_REQUIRED ON
    CXX_EXTENSIONS OFF
    INTERPROCEDURAL_OPTIMIZATION_RELEASE ON
    RUNTIME_OUTPUT_DIRECTORY "${CMAKE_BINARY_DIR}/dist"
)

foreach(cfg Debug Release RelWithDebInfo MinSizeRel)
    string(TOUPPER "${cfg}" cfg_upper)
    set_target_properties(r2p PROPERTIES
        "RUNTIME_OUTPUT_DIRECTORY_${cfg_upper}" "${CMAKE_BINARY_DIR}/dist"
    )
endforeach()

if(MSVC)
    target_compile_options(r2p PRIVATE
        /utf-8
        /permissive-
        /O2
        /Ob3
        /GL
        /Gy
        /Gw
        /Oi
        /Ot
        /arch:AVX2
    )

    target_link_options(r2p PRIVATE
        /LTCG
        /OPT:REF
        /OPT:ICF
    )
else()
    target_compile_options(r2p PRIVATE
        -O3
        -DNDEBUG
        -pipe
        -mavx2
        -mbmi
        -mbmi2
        -mlzcnt
        -mpopcnt
        -fno-exceptions
        -fno-rtti
    )

    if(CMAKE_CXX_COMPILER_ID STREQUAL "GNU")
        target_compile_options(r2p PRIVATE -flto=auto -fuse-linker-plugin)
        target_link_options(r2p PRIVATE -flto=auto -fuse-linker-plugin)
    elseif(CMAKE_CXX_COMPILER_ID MATCHES "Clang")
        target_compile_options(r2p PRIVATE -flto)
        target_link_options(r2p PRIVATE -flto)
    endif()

    target_link_options(r2p PRIVATE
        -static
        -s
    )
endif()
