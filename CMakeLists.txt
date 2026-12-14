cmake_minimum_required(VERSION 3.20)

# CMake initializes Apple deployment defaults during the first project() call.
# Explicit settings and toolchains retain ownership of their target platform.
if (CMAKE_HOST_APPLE AND (NOT CMAKE_SYSTEM_NAME OR CMAKE_SYSTEM_NAME STREQUAL "Darwin")
        AND NOT CMAKE_TOOLCHAIN_FILE AND "$ENV{CMAKE_TOOLCHAIN_FILE}" STREQUAL ""
        AND NOT DEFINED CMAKE_OSX_DEPLOYMENT_TARGET AND "$ENV{MACOSX_DEPLOYMENT_TARGET}" STREQUAL "")
    set(CMAKE_OSX_DEPLOYMENT_TARGET "12.0" CACHE STRING "Minimum macOS deployment target")
endif ()

project(secure_storage VERSION 0.1.0 LANGUAGES NONE)

include("${CMAKE_CURRENT_SOURCE_DIR}/HuxerUIProject.cmake")
if (HUXERUI_PROJECT_PLAN_ONLY)
    return()
endif ()

file(GLOB_RECURSE LIBRARY_SOURCE_FILES CONFIGURE_DEPENDS
        "${CMAKE_CURRENT_SOURCE_DIR}/src/*.cpp"
        "${CMAKE_CURRENT_SOURCE_DIR}/src/*.cc"
        "${CMAKE_CURRENT_SOURCE_DIR}/src/*.cxx"
)
if (ANDROID)
    file(GLOB_RECURSE LIBRARY_ANDROID_SOURCE_FILES CONFIGURE_DEPENDS
            "${CMAKE_CURRENT_SOURCE_DIR}/platform/android/src/main/cpp/*.cpp"
            "${CMAKE_CURRENT_SOURCE_DIR}/platform/android/src/main/cpp/*.cc"
            "${CMAKE_CURRENT_SOURCE_DIR}/platform/android/src/main/cpp/*.cxx"
    )
    list(APPEND LIBRARY_SOURCE_FILES ${LIBRARY_ANDROID_SOURCE_FILES})
endif ()
if (WIN32)
    file(GLOB_RECURSE LIBRARY_WINDOWS_SOURCE_FILES CONFIGURE_DEPENDS
            "${CMAKE_CURRENT_SOURCE_DIR}/platform/windows/src/*.cpp"
            "${CMAKE_CURRENT_SOURCE_DIR}/platform/windows/src/*.cc"
            "${CMAKE_CURRENT_SOURCE_DIR}/platform/windows/src/*.cxx"
    )
    list(APPEND LIBRARY_SOURCE_FILES ${LIBRARY_WINDOWS_SOURCE_FILES})
endif ()
if (CMAKE_SYSTEM_NAME STREQUAL "Linux" AND NOT ANDROID)
    file(GLOB_RECURSE LIBRARY_LINUX_SOURCE_FILES CONFIGURE_DEPENDS
            "${CMAKE_CURRENT_SOURCE_DIR}/platform/linux/src/*.cpp"
            "${CMAKE_CURRENT_SOURCE_DIR}/platform/linux/src/*.cc"
            "${CMAKE_CURRENT_SOURCE_DIR}/platform/linux/src/*.cxx"
    )
    list(APPEND LIBRARY_SOURCE_FILES ${LIBRARY_LINUX_SOURCE_FILES})
endif ()
if (APPLE AND NOT IOS)
    file(GLOB_RECURSE LIBRARY_MACOS_SOURCE_FILES CONFIGURE_DEPENDS
            "${CMAKE_CURRENT_SOURCE_DIR}/platform/macos/src/*.cpp"
            "${CMAKE_CURRENT_SOURCE_DIR}/platform/macos/src/*.cc"
            "${CMAKE_CURRENT_SOURCE_DIR}/platform/macos/src/*.cxx"
            "${CMAKE_CURRENT_SOURCE_DIR}/platform/macos/src/*.mm"
    )
    list(APPEND LIBRARY_SOURCE_FILES ${LIBRARY_MACOS_SOURCE_FILES})
endif ()
if (IOS)
    file(GLOB_RECURSE LIBRARY_IOS_SOURCE_FILES CONFIGURE_DEPENDS
            "${CMAKE_CURRENT_SOURCE_DIR}/platform/ios/src/*.cpp"
            "${CMAKE_CURRENT_SOURCE_DIR}/platform/ios/src/*.cc"
            "${CMAKE_CURRENT_SOURCE_DIR}/platform/ios/src/*.cxx"
            "${CMAKE_CURRENT_SOURCE_DIR}/platform/ios/src/*.mm"
    )
    list(APPEND LIBRARY_SOURCE_FILES ${LIBRARY_IOS_SOURCE_FILES})
endif ()
if (EMSCRIPTEN)
    file(GLOB_RECURSE LIBRARY_WEB_SOURCE_FILES CONFIGURE_DEPENDS
            "${CMAKE_CURRENT_SOURCE_DIR}/platform/web/src/*.cpp"
            "${CMAKE_CURRENT_SOURCE_DIR}/platform/web/src/*.cc"
            "${CMAKE_CURRENT_SOURCE_DIR}/platform/web/src/*.cxx"
    )
    list(APPEND LIBRARY_SOURCE_FILES ${LIBRARY_WEB_SOURCE_FILES})
endif ()

huxerui_add_library(huxerui_securestorage
        SOURCES
            ${LIBRARY_SOURCE_FILES}
        RESOURCES
            resources
        RESOURCE_NAMESPACE
            huxerui_securestorage
)

add_library(HuxerUI::SecureStorage ALIAS huxerui_securestorage)

if (HUXERUI_LIBRARY_GRAPH_ONLY)
    return()
endif ()

target_include_directories(huxerui_securestorage PUBLIC
        "$<BUILD_INTERFACE:${CMAKE_CURRENT_SOURCE_DIR}/include>"
        "$<INSTALL_INTERFACE:include>"
)

target_compile_features(huxerui_securestorage PUBLIC cxx_std_20)

if (WIN32)
    target_compile_definitions(huxerui_securestorage PRIVATE NOMINMAX WIN32_LEAN_AND_MEAN)
    target_link_libraries(huxerui_securestorage PRIVATE crypt32 ole32 runtimeobject shell32)
elseif (IOS)
    target_compile_options(huxerui_securestorage PRIVATE "$<$<COMPILE_LANGUAGE:OBJCXX>:-fobjc-arc>")
    target_link_libraries(huxerui_securestorage PRIVATE
            "-framework Foundation"
            "-framework LocalAuthentication"
            "-framework Security"
            "-framework UIKit"
    )
elseif (APPLE)
    target_compile_options(huxerui_securestorage PRIVATE "$<$<COMPILE_LANGUAGE:OBJCXX>:-fobjc-arc>")
    target_link_libraries(huxerui_securestorage PRIVATE
            "-framework AppKit"
            "-framework Foundation"
            "-framework LocalAuthentication"
            "-framework Security"
    )
elseif (CMAKE_SYSTEM_NAME STREQUAL "Linux" AND NOT ANDROID)
    find_package(PkgConfig REQUIRED)
    pkg_check_modules(HUXERUI_SECURESTORAGE_LIBSECRET REQUIRED IMPORTED_TARGET libsecret-1)
    target_link_libraries(huxerui_securestorage PRIVATE PkgConfig::HUXERUI_SECURESTORAGE_LIBSECRET)
endif ()

option(HUXERUI_SECURESTORAGE_BUILD_TESTS "Build the SecureStorage unit and platform tests" OFF)
if (HUXERUI_SECURESTORAGE_BUILD_TESTS)
    if (ANDROID OR IOS OR EMSCRIPTEN)
        find_package(HuxerUI REQUIRED COMPONENTS static testing)
    else ()
        find_package(HuxerUI REQUIRED COMPONENTS shared testing)
    endif ()
    enable_testing()
    add_executable(securestorage_tests tests/securestorage_tests.cpp)
    target_include_directories(securestorage_tests PRIVATE src)
    target_link_libraries(securestorage_tests PRIVATE HuxerUI::SecureStorage HuxerUI::testing)
    if (WIN32 AND TARGET HuxerUI::huxerui)
        add_custom_command(TARGET securestorage_tests POST_BUILD
                COMMAND ${CMAKE_COMMAND} -E copy_if_different
                        $<TARGET_FILE:HuxerUI::huxerui>
                        $<TARGET_FILE_DIR:securestorage_tests>
        )
    endif ()
    add_test(NAME securestorage_tests COMMAND securestorage_tests)
endif ()
