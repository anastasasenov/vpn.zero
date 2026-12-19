cmake_minimum_required(VERSION 3.20)
project(vpn_zero VERSION 1.0.0 LANGUAGES C)

set(CMAKE_C_STANDARD 11)
set(CMAKE_C_STANDARD_REQUIRED ON)
set(CMAKE_C_EXTENSIONS OFF)

if(NOT CMAKE_BUILD_TYPE)
    set(CMAKE_BUILD_TYPE Release CACHE STRING "Build type (Debug, Release)" FORCE)
endif()

add_compile_options(-Wall -Wextra -Wpedantic)
set(CMAKE_C_FLAGS_RELEASE "-O2 -DNDEBUG")
set(CMAKE_C_FLAGS_DEBUG "-g -O0")

set(OPENSSL_ROOT_DIR "/usr/local/ssl" CACHE PATH "Path to OpenSSL 4.1.1 installation")

set(CMAKE_INSTALL_RPATH_USE_LINK_PATH TRUE)
set(CMAKE_BUILD_RPATH_USE_ORIGIN TRUE)

find_package(OpenSSL 4.1.1 REQUIRED)
find_package(Threads REQUIRED)

message(STATUS "Found OpenSSL version: ${OPENSSL_VERSION}")
message(STATUS "OpenSSL include dir:   ${OPENSSL_INCLUDE_DIR}")
message(STATUS "OpenSSL libraries:     ${OPENSSL_LIBRARIES}")

add_executable(vpn_zero vpn_zero.c)
target_link_libraries(vpn_zero
    PRIVATE
        OpenSSL::SSL
        OpenSSL::Crypto
        Threads::Threads
)

add_executable(vpn_zero_test vpn_zero_test.c)

enable_testing()
add_test(NAME IntegrationTests COMMAND vpn_zero_test)

# Installation rules (sudo cmake --install build)
install(TARGETS vpn_zero
    RUNTIME DESTINATION bin
)
