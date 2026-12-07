cmake_minimum_required(VERSION 3.24)

project(Spoof VERSION 1.0.0 LANGUAGES CXX)
if(WIN32)
    enable_language(RC)
endif()

include(FetchContent)

set(CMAKE_CXX_STANDARD 20)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_CXX_EXTENSIONS OFF)
set(CMAKE_EXPORT_COMPILE_COMMANDS ON)

option(SPOOF_BUILD_UI "Build the ImGui + D3D11 desktop menu (Windows only)" ON)
option(SPOOF_BUILD_CLI "Build the headless CLI / recovery tool (Windows only)" ON)

# Verifiable, immutable dependency pins (tarball SHA-256 checked by CMake).
# nlohmann/json v3.12.0 (2025-04-11), commit 55f93686c01528224f448c19128836e7df245f72
set(JSON_BuildTests OFF CACHE INTERNAL "")
set(JSON_Install OFF CACHE INTERNAL "")
FetchContent_Declare(
    nlohmann_json
    URL "https://codeload.github.com/nlohmann/json/tar.gz/55f93686c01528224f448c19128836e7df245f72"
    URL_HASH "SHA256=67f4cdd9ca930c9c1e130af4a437c7fc98fab77a2846fc2d2a14b4943831f8ef"
    DOWNLOAD_EXTRACT_TIMESTAMP TRUE
)
FetchContent_MakeAvailable(nlohmann_json)

add_library(spoof_core STATIC
    src/core/Types.cpp
    src/core/Encoding.cpp
    src/core/IdentifierCatalog.cpp
    src/core/Profile.cpp
    src/core/Generators.cpp
    src/core/SmbiosParser.cpp
    src/core/BootSector.cpp
    src/core/RestorePoint.cpp
    src/core/TransactionPlanner.cpp
    src/core/PlatformResolver.cpp
)
target_include_directories(spoof_core PUBLIC "${CMAKE_CURRENT_SOURCE_DIR}/include")
target_link_libraries(spoof_core PRIVATE nlohmann_json::nlohmann_json)

function(spoof_enable_warnings target)
    if(MSVC)
        target_compile_options(${target} PRIVATE /W4 /permissive- /EHsc /utf-8 /Zc:__cplusplus /sdl)
        target_compile_definitions(${target} PRIVATE _CRT_SECURE_NO_WARNINGS)
    else()
        target_compile_options(${target} PRIVATE -Wall -Wextra -Wpedantic)
    endif()
endfunction()

spoof_enable_warnings(spoof_core)

if(WIN32)
    set(SPOOF_WIN_DEFINES
        UNICODE
        _UNICODE
        NOMINMAX
        WIN32_LEAN_AND_MEAN
    )

    add_library(spoof_win STATIC
        src/win/WinError.cpp
        src/win/Privileges.cpp
        src/win/RegistryBackend.cpp
        src/win/CryptoRandom.cpp
        src/win/FileJournal.cpp
        src/win/Inspectors.cpp
        src/win/Mutators.cpp
        src/win/TransactionEngine.cpp
        src/win/AppConfig.cpp
    )
    target_link_libraries(spoof_win
        PUBLIC spoof_core
        PRIVATE
            nlohmann_json::nlohmann_json
            advapi32
            bcrypt
            cfgmgr32
            crypt32
            dxgi
            iphlpapi
            ole32
            oleaut32
            psapi
            setupapi
            shell32
            user32
            uuid
            wbemuuid
    )
    target_compile_definitions(spoof_win PUBLIC ${SPOOF_WIN_DEFINES})
    spoof_enable_warnings(spoof_win)

    if(SPOOF_BUILD_CLI)
        # Console subsystem (int wmain) so stdout/stderr stream directly in PowerShell/cmd.
        # MSVC embeds a generated RT_MANIFEST (ID 1) by default; adding another ID 1 via .rc causes
        # CVT1100 / LNK1123. Listing the .manifest as a source lets MSBuild mt.exe merge it cleanly.
        if(MSVC)
            set(SPOOF_CLI_MANIFEST_SRC "${CMAKE_CURRENT_SOURCE_DIR}/manifest/SpoofCli.exe.manifest")
        else()
            set(SPOOF_CLI_MANIFEST_SRC src/app_cli/SpoofCli.rc)
        endif()
        add_executable(SpoofCli
            src/app_cli/main.cpp
            ${SPOOF_CLI_MANIFEST_SRC}
        )
        target_link_libraries(SpoofCli PRIVATE spoof_win)
        target_include_directories(SpoofCli PRIVATE "${CMAKE_CURRENT_SOURCE_DIR}/manifest")
        if(MINGW)
            target_link_options(SpoofCli PRIVATE -municode
                -Wl,--subsystem,console -Wl,--major-subsystem-version,10 -Wl,--minor-subsystem-version,0)
        endif()
        spoof_enable_warnings(SpoofCli)
    endif()

    if(SPOOF_BUILD_UI)
        # Dear ImGui v1.93.1 (2026-11-26), commit 1ddd7ee13d12cf2663ca175141e38398fab39711
        FetchContent_Declare(
            imgui
            URL "https://codeload.github.com/ocornut/imgui/tar.gz/1ddd7ee13d12cf2663ca175141e38398fab39711"
            URL_HASH "SHA256=746b8d9c2e5c636cb539b5495db4085b58bf724ec6d3f91d4a2dd2e02780196f"
            DOWNLOAD_EXTRACT_TIMESTAMP TRUE
        )
        FetchContent_MakeAvailable(imgui)

        add_library(imgui STATIC
            "${imgui_SOURCE_DIR}/imgui.cpp"
            "${imgui_SOURCE_DIR}/imgui_draw.cpp"
            "${imgui_SOURCE_DIR}/imgui_tables.cpp"
            "${imgui_SOURCE_DIR}/imgui_widgets.cpp"
            "${imgui_SOURCE_DIR}/backends/imgui_impl_win32.cpp"
            "${imgui_SOURCE_DIR}/backends/imgui_impl_dx11.cpp"
        )
        target_include_directories(imgui PUBLIC
            "${imgui_SOURCE_DIR}"
            "${imgui_SOURCE_DIR}/backends"
        )
        target_compile_definitions(imgui PUBLIC ${SPOOF_WIN_DEFINES})
        # D3DCompile (DX11 backend) and Dwm* (Win32 backend) use #pragma comment(lib) in MSVC headers,
        # but must be explicit for MinGW/Clang. MinGW names the inbox DLL import lib d3dcompiler_47.
        if(MINGW)
            set(SPOOF_D3DCOMPILER_LIB d3dcompiler_47)
        else()
            set(SPOOF_D3DCOMPILER_LIB d3dcompiler)
        endif()
        target_link_libraries(imgui PUBLIC d3d11 dxgi ${SPOOF_D3DCOMPILER_LIB} dwmapi user32)

        if(MSVC)
            set(SPOOF_UI_MANIFEST_SRC "${CMAKE_CURRENT_SOURCE_DIR}/manifest/SpoofUi.exe.manifest")
        else()
            set(SPOOF_UI_MANIFEST_SRC src/app_ui/SpoofUi.rc)
        endif()
        add_executable(SpoofUi WIN32
            src/app_ui/main.cpp
            src/app_ui/D3D11Context.cpp
            src/app_ui/MenuWindow.cpp
            ${SPOOF_UI_MANIFEST_SRC}
        )
        target_link_libraries(SpoofUi PRIVATE spoof_win imgui d3d11 dxgi shell32)
        target_include_directories(SpoofUi PRIVATE "${CMAKE_CURRENT_SOURCE_DIR}/manifest")
        if(MINGW)
            target_link_options(SpoofUi PRIVATE -municode -mwindows
                -Wl,--subsystem,windows -Wl,--major-subsystem-version,10 -Wl,--minor-subsystem-version,0)
        endif()
        spoof_enable_warnings(SpoofUi)
    endif()

    # Stage default configuration beside the binaries for out-of-the-box execution.
    if(SPOOF_BUILD_CLI)
        set(SPOOF_STAGE_TARGET SpoofCli)
    elseif(SPOOF_BUILD_UI)
        set(SPOOF_STAGE_TARGET SpoofUi)
    endif()
    if(SPOOF_STAGE_TARGET)
        add_custom_target(SpoofStageConfig ALL
            COMMAND "${CMAKE_COMMAND}" -E copy_directory
                "${CMAKE_CURRENT_SOURCE_DIR}/config"
                "$<TARGET_FILE_DIR:${SPOOF_STAGE_TARGET}>/config"
            COMMENT "Staging default profiles and catalog beside binaries"
            VERBATIM
        )
        add_dependencies(SpoofStageConfig ${SPOOF_STAGE_TARGET})
    endif()
endif()
