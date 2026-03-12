cmake_minimum_required(VERSION 3.22.1)
project("fclient")


add_library(fclient SHARED
    native-lib.cpp)


find_library(log-lib log)


add_library(mbedcrypto SHARED IMPORTED)
set_target_properties(mbedcrypto PROPERTIES IMPORTED_LOCATION
    ${CMAKE_CURRENT_SOURCE_DIR}/../nativeLibs/${ANDROID_ABI}/libmbedcrypto.so)

add_library(spdlog STATIC IMPORTED)
set_target_properties(spdlog PROPERTIES IMPORTED_LOCATION
    ${CMAKE_CURRENT_SOURCE_DIR}/../nativeLibs/${ANDROID_ABI}/libspdlog.a)


target_include_directories(fclient PUBLIC
    ${CMAKE_SOURCE_DIR}/../../../../../libs/spdlog/include
    ${CMAKE_SOURCE_DIR}/../../../../../libs/mbedtls/mbedtls/include)


target_link_libraries(fclient
    mbedcrypto
    spdlog
    ${log-lib}
    c
    )