# CMake build for i2pbox — one binary from the i2pd-tools sources.
#
# The Makefile stays the primary build (sanitizer/fuzz/interop targets live
# there); this file exists for packaging and for platforms where the Makefile
# branches are untested. Both build the same sources and link the same pinned
# libi2pd from the i2pd submodule.

cmake_minimum_required(VERSION 3.16)
project(i2pbox LANGUAGES CXX)

set(CMAKE_CXX_STANDARD 20)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_CXX_EXTENSIONS OFF)

set(I2PD_DIR "${CMAKE_CURRENT_SOURCE_DIR}/i2pd")
if(NOT EXISTS "${I2PD_DIR}/libi2pd/Identity.h")
    message(FATAL_ERROR "i2pd submodule missing: git submodule update --init")
endif()

# The Makefile applies this patch when the pinned i2pd lacks the guard
# (i2pd#1997). Keep CMake builds identical instead of silently shipping the
# unpatched verifier.
file(READ "${I2PD_DIR}/libi2pd/Signature.cpp" SIGNATURE_CPP)
string(FIND "${SIGNATURE_CPP}" "if (!m_PublicKey) return false" GUARD_POS)
if(GUARD_POS EQUAL -1 AND EXISTS "${CMAKE_CURRENT_SOURCE_DIR}/patches/i2pd-ecdsa-null-pkey.patch")
    message(STATUS "Applying patches/i2pd-ecdsa-null-pkey.patch to the i2pd submodule")
    execute_process(
        COMMAND git -C "${I2PD_DIR}" apply "${CMAKE_CURRENT_SOURCE_DIR}/patches/i2pd-ecdsa-null-pkey.patch"
        RESULT_VARIABLE PATCH_RC)
    if(NOT PATCH_RC EQUAL 0)
        message(FATAL_ERROR "failed to apply patches/i2pd-ecdsa-null-pkey.patch (already applied?)")
    endif()
endif()

find_package(OpenSSL REQUIRED)
find_package(Boost REQUIRED COMPONENTS program_options)
find_package(ZLIB REQUIRED)
find_package(Threads REQUIRED)

execute_process(COMMAND git describe --tags --always --dirty
    WORKING_DIRECTORY "${CMAKE_CURRENT_SOURCE_DIR}"
    OUTPUT_VARIABLE I2PBOX_VERSION OUTPUT_STRIP_TRAILING_WHITESPACE ERROR_QUIET)
if(NOT I2PBOX_VERSION)
    set(I2PBOX_VERSION "dev")
endif()
execute_process(COMMAND git describe --tags --always --dirty
    WORKING_DIRECTORY "${I2PD_DIR}"
    OUTPUT_VARIABLE I2PD_VERSION OUTPUT_STRIP_TRAILING_WHITESPACE ERROR_QUIET)
if(NOT I2PD_VERSION)
    set(I2PD_VERSION "unknown")
endif()
# The build applies patches/i2pd-ecdsa-null-pkey.patch, which git describes
# as -dirty. Name that state when it is the only modification.
execute_process(COMMAND git -C "${I2PD_DIR}" diff --name-only
    OUTPUT_VARIABLE I2PD_DIRTY_FILES OUTPUT_STRIP_TRAILING_WHITESPACE ERROR_QUIET)
if(I2PD_VERSION MATCHES "-dirty$" AND I2PD_DIRTY_FILES STREQUAL "libi2pd/Signature.cpp")
    string(REGEX REPLACE "-dirty$" "+i2pbox-patch" I2PD_VERSION "${I2PD_VERSION}")
endif()

file(GLOB LIBI2PD_SOURCES CONFIGURE_DEPENDS "${I2PD_DIR}/libi2pd/*.cpp")
add_library(libi2pd STATIC ${LIBI2PD_SOURCES})
target_include_directories(libi2pd PUBLIC
    "${I2PD_DIR}/libi2pd"
    "${I2PD_DIR}/libi2pd_client")
target_compile_definitions(libi2pd PRIVATE OPENSSL_SUPPRESS_DEPRECATED NO_TORRENTS)
target_link_libraries(libi2pd PUBLIC OpenSSL::SSL OpenSSL::Crypto ZLIB::ZLIB Boost::program_options Threads::Threads)

add_executable(i2pbox
    main.cpp
    vain.cpp
    keygen.cpp
    keyinfo.cpp
    famtool.cpp
    routerinfo.cpp
    regaddr.cpp
    regaddr_3ld.cpp
    i2pbase64.cpp
    offlinekeys.cpp
    b33offlinekeys.cpp
    b33address.cpp
    regaddralias.cpp
    x25519.cpp
    verifyhost.cpp
    autoconf_i2pd.cpp
    ctl.cpp)
target_include_directories(i2pbox PRIVATE "${I2PD_DIR}/libi2pd" "${I2PD_DIR}/libi2pd_client")
target_compile_definitions(i2pbox PRIVATE
    OPENSSL_SUPPRESS_DEPRECATED
    I2PBOX_VERSION="${I2PBOX_VERSION}"
    I2PD_VERSION="${I2PD_VERSION}")
target_compile_options(i2pbox PRIVATE
    $<$<CXX_COMPILER_ID:GNU,Clang>:-Wall -Wextra -Wno-unused-parameter>)
target_link_libraries(i2pbox PRIVATE libi2pd Boost::program_options OpenSSL::SSL OpenSSL::Crypto ZLIB::ZLIB Threads::Threads)
if(WIN32)
    target_link_libraries(i2pbox PRIVATE ws2_32 iphlpapi)
endif()

include(GNUInstallDirs)
install(TARGETS i2pbox RUNTIME DESTINATION "${CMAKE_INSTALL_BINDIR}")
install(FILES contrib/completion/bash/i2pbox
    DESTINATION "${CMAKE_INSTALL_DATADIR}/bash-completion/completions"
    RENAME i2pbox)
install(FILES contrib/completion/zsh/_i2pbox
    DESTINATION "${CMAKE_INSTALL_DATADIR}/zsh/site-functions")

# Test helper + regression suite: ctest runs the same script as `make test`.
add_executable(gen_router_info tests/gen_router_info.cpp)
target_include_directories(gen_router_info PRIVATE "${I2PD_DIR}/libi2pd" "${I2PD_DIR}/libi2pd_client")
target_compile_definitions(gen_router_info PRIVATE OPENSSL_SUPPRESS_DEPRECATED)
target_link_libraries(gen_router_info PRIVATE libi2pd OpenSSL::SSL OpenSSL::Crypto ZLIB::ZLIB Threads::Threads)

enable_testing()
add_test(NAME cli
    COMMAND "${CMAKE_CURRENT_SOURCE_DIR}/tests/test_cli.sh"
            "$<TARGET_FILE:i2pbox>" "$<TARGET_FILE:gen_router_info>")
