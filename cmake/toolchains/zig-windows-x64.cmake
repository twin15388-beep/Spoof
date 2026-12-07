# Secondary cross-check toolchain (Clang + MinGW-w64 via Zig).
# The primary supported build is MSVC v143 on Windows 11 (preset msvc-x64-release).
# Pass -DZIG_EXECUTABLE=/path/to/zig.
set(CMAKE_SYSTEM_NAME Windows)
set(CMAKE_SYSTEM_PROCESSOR x86_64)
list(APPEND CMAKE_TRY_COMPILE_PLATFORM_VARIABLES ZIG_EXECUTABLE)

if(NOT ZIG_EXECUTABLE)
    find_program(ZIG_EXECUTABLE NAMES zig REQUIRED)
endif()

set(CMAKE_C_COMPILER "${ZIG_EXECUTABLE}" cc -target x86_64-windows-gnu)
set(CMAKE_CXX_COMPILER "${ZIG_EXECUTABLE}" c++ -target x86_64-windows-gnu)

# CMake requires CMAKE_RC_COMPILER to be a single executable path (no trailing arguments).
if(CMAKE_HOST_WIN32)
    set(_zig_rc_wrapper "${CMAKE_BINARY_DIR}/zig-rc-wrapper.cmd")
    file(WRITE "${_zig_rc_wrapper}" "@echo off\r\n\"${ZIG_EXECUTABLE}\" rc %*\r\n")
else()
    set(_zig_rc_wrapper "${CMAKE_BINARY_DIR}/zig-rc-wrapper.sh")
    file(WRITE "${_zig_rc_wrapper}" "#!/bin/sh\nexec \"${ZIG_EXECUTABLE}\" rc \"$@\"\n")
    execute_process(COMMAND chmod +x "${_zig_rc_wrapper}")
endif()
set(CMAKE_RC_COMPILER "${_zig_rc_wrapper}")

foreach(_tool IN ITEMS ar ranlib)
    if(CMAKE_HOST_WIN32)
        set(_wrapper "${CMAKE_BINARY_DIR}/zig-${_tool}-wrapper.cmd")
        file(WRITE "${_wrapper}" "@echo off\r\n\"${ZIG_EXECUTABLE}\" ${_tool} %*\r\n")
    else()
        set(_wrapper "${CMAKE_BINARY_DIR}/zig-${_tool}-wrapper.sh")
        file(WRITE "${_wrapper}" "#!/bin/sh\nexec \"${ZIG_EXECUTABLE}\" ${_tool} \"$@\"\n")
        execute_process(COMMAND chmod +x "${_wrapper}")
    endif()
    string(TOUPPER "${_tool}" _tool_upper)
    set("CMAKE_${_tool_upper}" "${_wrapper}" CACHE FILEPATH "Zig ${_tool} wrapper" FORCE)
endforeach()

set(CMAKE_TRY_COMPILE_TARGET_TYPE STATIC_LIBRARY)
