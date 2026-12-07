cmake_minimum_required(VERSION 3.24)
project(rob_run_spoofer LANGUAGES CXX)

set(CMAKE_CXX_STANDARD 20)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_CXX_EXTENSIONS OFF)

if(NOT CMAKE_BUILD_TYPE AND NOT CMAKE_CONFIGURATION_TYPES)
  set(CMAKE_BUILD_TYPE Release CACHE STRING "" FORCE)
endif()

# ---------------------------------------------------------------------------
# Portable core: SMBIOS parse/patch and identifier generation. No Windows API,
# so it builds and is tested anywhere.
# ---------------------------------------------------------------------------
add_library(hwid_portable STATIC
  src/portable/idgen.cpp
  src/portable/pe.cpp
  src/portable/smbios_patch.cpp
  src/portable/volume_detect.cpp
)
target_include_directories(hwid_portable PUBLIC ${CMAKE_CURRENT_SOURCE_DIR}/include)
if(MSVC)
  target_compile_options(hwid_portable PRIVATE /W4 /permissive- /utf-8)
else()
  target_compile_options(hwid_portable PRIVATE -Wall -Wextra)
endif()

# ---------------------------------------------------------------------------
# The spoofer itself.
# ---------------------------------------------------------------------------
if(WIN32)
  add_executable(spoofer
    src/main.cpp
    src/win/acpurge.cpp
    src/win/backup.cpp
    src/win/cleanup.cpp
    src/win/driver.cpp
    src/win/gamefiles.cpp
    src/win/hosts.cpp
    src/win/machine.cpp
    src/win/netreset.cpp
    src/win/storage.cpp
    src/win/syscmd.cpp
    src/win/netadapter.cpp
    src/win/reg.cpp
    src/win/smbios.cpp
    src/win/util.cpp
    src/win/volume.cpp
  )
  target_link_libraries(spoofer PRIVATE hwid_portable advapi32 setupapi cfgmgr32)
  target_compile_definitions(spoofer PRIVATE WIN32_LEAN_AND_MEAN NOMINMAX UNICODE _UNICODE)
  if(MSVC)
    target_compile_options(spoofer PRIVATE /W4 /permissive- /utf-8 /EHsc)
    # asInvoker on purpose: requireAdministrator breaks stdout redirection when
    # the shell has to elevate, so `spoofer dump > before.txt` silently writes an
    # empty file. The binary checks elevation itself and refuses apply with a
    # clear message, which is the failure mode we actually want.
    target_link_options(spoofer PRIVATE
      "/SUBSYSTEM:CONSOLE"
      "/ENTRY:wmainCRTStartup"
      "/MANIFESTUAC:level='asInvoker' uiAccess='false'"
    )
  endif()
endif()

# ---------------------------------------------------------------------------
# Isolated checks for the portable core.
# ---------------------------------------------------------------------------
enable_testing()
add_executable(test_portable
  tests/test_portable.cpp
  src/portable/idgen.cpp
  src/portable/pe.cpp
  src/portable/smbios_patch.cpp
  src/portable/volume_detect.cpp
)
target_include_directories(test_portable PRIVATE ${CMAKE_CURRENT_SOURCE_DIR}/include)
if(MSVC)
  target_compile_options(test_portable PRIVATE /W4 /permissive- /utf-8)
else()
  target_compile_options(test_portable PRIVATE -Wall -Wextra)
endif()
add_test(NAME portable COMMAND test_portable)
