cmake_minimum_required(VERSION 3.24)
project(HachimiLoaderRebuilt LANGUAGES CXX RC)

set(CMAKE_CXX_STANDARD 20)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_CXX_EXTENSIONS OFF)

add_compile_definitions(UNICODE _UNICODE NOMINMAX WIN32_LEAN_AND_MEAN)
if(MINGW)
    add_compile_options(-Wall -Wextra -Wno-unused-parameter -O2)
    add_link_options(-static-libgcc -static-libstdc++)
endif()

# 1. Build-time packer for RCDATA 101 (libloader.dll -> rcdata_101.bin)
add_executable(pack_rcdata101 src/tools/pack_rcdata101.cpp)
target_include_directories(pack_rcdata101 PRIVATE include)

# 2. Target: upd.exe (RCDATA 102 self-updater)
add_executable(upd WIN32 src/updater/upd_main.cpp)
target_link_libraries(upd PRIVATE shell32 kernel32)
if(MINGW)
    target_link_options(upd PRIVATE -municode)
endif()

# 3. Target: libloader.dll (RCDATA 101 JVM manual-map loader DLL)
add_library(libloader SHARED src/libloader/libloader_main.cpp)
set_target_properties(libloader PROPERTIES PREFIX "")
target_include_directories(libloader PRIVATE include)
target_link_libraries(libloader PRIVATE kernel32)

# Generate encrypted rcdata_101.bin from built libloader.dll
set(RCDATA_101_BIN "${CMAKE_CURRENT_BINARY_DIR}/generated/rcdata_101.bin")
add_custom_command(
    OUTPUT "${RCDATA_101_BIN}"
    COMMAND ${CMAKE_COMMAND} -E make_directory "${CMAKE_CURRENT_BINARY_DIR}/generated"
    COMMAND $<TARGET_FILE:pack_rcdata101> $<TARGET_FILE:libloader> "${RCDATA_101_BIN}"
    DEPENDS pack_rcdata101 libloader
    COMMENT "Packing libloader.dll into RCDATA_101 format (magic + FNV-1a-64 + rolling XOR)"
)
add_custom_target(gen_rcdata101 DEPENDS "${RCDATA_101_BIN}")

# Configure resources.rc with exact forward-slash paths for windres
file(TO_CMAKE_PATH "${RCDATA_101_BIN}" RCDATA_101_PATH)
file(TO_CMAKE_PATH "${CMAKE_CURRENT_BINARY_DIR}/upd.exe" RCDATA_102_PATH)
file(TO_CMAKE_PATH "${CMAKE_CURRENT_SOURCE_DIR}/assets/fonts/font_103.ttf" FONT_103_PATH)
file(TO_CMAKE_PATH "${CMAKE_CURRENT_SOURCE_DIR}/assets/fonts/font_104.ttf" FONT_104_PATH)
configure_file(
    "${CMAKE_CURRENT_SOURCE_DIR}/assets/resources.rc.in"
    "${CMAKE_CURRENT_BINARY_DIR}/resources.rc"
    @ONLY
)
configure_file(
    "${CMAKE_CURRENT_SOURCE_DIR}/assets/app.manifest"
    "${CMAKE_CURRENT_BINARY_DIR}/app.manifest"
    COPYONLY
)

# 4. Target: HachimiLoader.exe (full clean-room reconstructed Win32 loader)
add_executable(HachimiLoader WIN32
    src/loader/main.cpp
    src/loader/ui_window.cpp
    src/common/config.cpp
    src/common/hwid.cpp
    src/common/envgate.cpp
    src/common/http_client.cpp
    src/common/callback_server.cpp
    src/common/auth_client.cpp
    src/common/browser_open.cpp
    src/common/logger_jlg2.cpp
    src/common/mc_scanner.cpp
    src/common/injector.cpp
    src/common/updater.cpp
    "${CMAKE_CURRENT_BINARY_DIR}/resources.rc"
)
add_dependencies(HachimiLoader gen_rcdata101 upd)
target_include_directories(HachimiLoader PRIVATE include)
target_link_libraries(HachimiLoader PRIVATE
    advapi32 bcrypt crypt32 d3d11 dcomp dwmapi
    gdi32 gdiplus kernel32 shell32 user32
    wevtapi winhttp ws2_32 psapi
)
if(MINGW)
    target_link_options(HachimiLoader PRIVATE -municode)
endif()

# 5. Target: hachimi.dll (JNI native library: OBS overlay + FNV-1a-64 + guard)
find_package(JNI QUIET)
if(NOT JNI_FOUND AND DEFINED ENV{JAVA_HOME})
    file(TO_CMAKE_PATH "$ENV{JAVA_HOME}" JDK_FROM_ENV)
    if(EXISTS "${JDK_FROM_ENV}/include/jni.h")
        set(JNI_INCLUDE_DIRS "${JDK_FROM_ENV}/include" "${JDK_FROM_ENV}/include/win32")
    endif()
endif()
if(NOT JNI_INCLUDE_DIRS)
    message(FATAL_ERROR "JNI headers (jni.h) not found. Please set JAVA_HOME to a valid JDK installation.")
endif()
add_library(hachimi SHARED src/hachimi_native/hachimi_native.cpp)
set_target_properties(hachimi PROPERTIES PREFIX "")
target_include_directories(hachimi PRIVATE include ${JNI_INCLUDE_DIRS})
target_link_libraries(hachimi PRIVATE gdi32 user32 kernel32)

# 6. Target: test_loader_core.exe (automated C++20 verification & differential tests)
add_executable(test_loader_core
    tests/test_loader_core.cpp
    src/common/config.cpp
    src/common/hwid.cpp
    src/common/envgate.cpp
    src/common/callback_server.cpp
    src/common/logger_jlg2.cpp
)
target_include_directories(test_loader_core PRIVATE include)
target_link_libraries(test_loader_core PRIVATE advapi32 bcrypt crypt32 kernel32 psapi user32 wevtapi ws2_32)
