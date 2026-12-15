cmake_minimum_required(VERSION 3.20)

project(ReconX
    VERSION 1.0.0
    DESCRIPTION "Advanced Network Reconnaissance Framework"
    LANGUAGES CXX
)

# ─── Global C++ Standard ─────────────────────────────────────────────────────
set(CMAKE_CXX_STANDARD 20)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_CXX_EXTENSIONS OFF)

# ─── Output directories ──────────────────────────────────────────────────────
set(CMAKE_RUNTIME_OUTPUT_DIRECTORY ${CMAKE_BINARY_DIR}/bin)

# ─── Export compile commands (helps IDE/clangd) ──────────────────────────────
set(CMAKE_EXPORT_COMPILE_COMMANDS ON)

# ─── Platform detection ──────────────────────────────────────────────────────
if(WIN32)
    message(STATUS "ReconX: Windows build")
    add_compile_definitions(RECONX_PLATFORM_WINDOWS=1)
    add_compile_definitions(_WIN32_WINNT=0x0A00)
    add_compile_definitions(NOMINMAX)
    add_compile_definitions(WIN32_LEAN_AND_MEAN)
elseif(UNIX)
    message(STATUS "ReconX: Linux/Unix build")
    add_compile_definitions(RECONX_PLATFORM_LINUX=1)
endif()

# ═════════════════════════════════════════════════════════════════════════════
#  DEPENDENCIES
# ═════════════════════════════════════════════════════════════════════════════
include(FetchContent)

# ─── CLI11 : argument parser ────────────────────────────────────────────────
FetchContent_Declare(
    cli11
    GIT_REPOSITORY https://github.com/CLIUtils/CLI11.git
    GIT_TAG        v2.4.2
)
FetchContent_MakeAvailable(cli11)

# ─── nlohmann/json : JSON report generation ─────────────────────────────────
FetchContent_Declare(
    nlohmann_json
    GIT_REPOSITORY https://github.com/nlohmann/json.git
    GIT_TAG        v3.11.3
)
FetchContent_MakeAvailable(nlohmann_json)

# ─── Asio : async networking (standalone, header-only) ──────────────────────
FetchContent_Declare(
    asio
    GIT_REPOSITORY https://github.com/chriskohlhoff/asio.git
    GIT_TAG        asio-1-30-2
)
FetchContent_MakeAvailable(asio)

add_library(asio_standalone INTERFACE)
target_include_directories(asio_standalone INTERFACE
    ${asio_SOURCE_DIR}/asio/include
)
target_compile_definitions(asio_standalone INTERFACE
    ASIO_STANDALONE
    ASIO_NO_DEPRECATED
)
if(WIN32)
    target_compile_definitions(asio_standalone INTERFACE _WIN32_WINNT=0x0A00)
    target_link_libraries(asio_standalone INTERFACE ws2_32 mswsock)
endif()

# ─── OpenSSL : TLS inspection ──────────────────────────────────────────────
find_package(OpenSSL REQUIRED)

# ═════════════════════════════════════════════════════════════════════════════
#  RECONX EXECUTABLE
# ═════════════════════════════════════════════════════════════════════════════
set(RECONX_SOURCES
    src/main.cpp
    src/modules/PortScanner.cpp
    src/modules/ServiceDetector.cpp
    src/modules/DnsRecon.cpp
    src/modules/HttpAnalyzer.cpp
    src/modules/TlsInspector.cpp
    src/report/Reporter.cpp
    src/core/Engine.cpp  
    src/modules/HostIntel.cpp
    src/modules/SubdomainEnum.cpp
    src/modules/GeoIP.cpp
    src/modules/CveMatcher.cpp
    src/modules/NvdApi.cpp
)

add_executable(reconx ${RECONX_SOURCES})

target_include_directories(reconx PRIVATE
    ${CMAKE_SOURCE_DIR}/src
)

target_link_libraries(reconx PRIVATE
    CLI11::CLI11
    nlohmann_json::nlohmann_json
    asio_standalone
    OpenSSL::SSL
    OpenSSL::Crypto

)

# ─── Warnings ───────────────────────────────────────────────────────────────
if(MSVC)
    target_compile_options(reconx PRIVATE /W4 /permissive-)
else()
    target_compile_options(reconx PRIVATE -Wall -Wextra -Wpedantic)
endif()

# ─── Threads ────────────────────────────────────────────────────────────────
find_package(Threads REQUIRED)
# ─── Install Rule ───────────────────────────────────────────────────────────
install(TARGETS reconx RUNTIME DESTINATION bin)
target_link_libraries(reconx PRIVATE Threads::Threads)
