cmake_minimum_required(VERSION 3.24)
project(native VERSION 0.1.0 LANGUAGES CXX)

add_library(native STATIC src/decoder.cpp src/hook.cpp src/diagnostics.cpp)
add_library(NativeHook::native ALIAS native)
target_include_directories(native PUBLIC
    $<BUILD_INTERFACE:${CMAKE_CURRENT_SOURCE_DIR}/include>
    $<INSTALL_INTERFACE:include>)
target_compile_features(native PUBLIC cxx_std_23)

option(NATIVE_BUILD_EXAMPLES "Build the Native Hook examples" OFF)

if(PROJECT_IS_TOP_LEVEL)
    enable_testing()
    add_executable(native_tests tests/native_tests.cpp)
    add_executable(decoder_check tests/decoder_check.cpp)
    add_library(late_dll SHARED tests/late_dll.cpp)
    if(NATIVE_BUILD_EXAMPLES)
        add_executable(native_messagebox_example examples/messagebox_hook.cpp)
        target_link_libraries(native_messagebox_example PRIVATE native user32)
        add_executable(native_diagnostics_example examples/diagnostics.cpp)
        target_link_libraries(native_diagnostics_example PRIVATE native)
        add_executable(native_pattern_example examples/pattern_validation.cpp)
        target_link_libraries(native_pattern_example PRIVATE native)
        add_executable(native_group_example examples/hook_group.cpp)
        target_link_libraries(native_group_example PRIVATE native user32)
    endif()
    add_dependencies(native_tests late_dll)
    foreach(target native native_tests decoder_check late_dll)
        target_compile_options(${target} PRIVATE /W4 /WX /permissive-)
    endforeach()
    if(NATIVE_BUILD_EXAMPLES)
        foreach(target native_messagebox_example native_diagnostics_example native_pattern_example native_group_example)
            target_compile_options(${target} PRIVATE /W4 /WX /permissive-)
        endforeach()
    endif()
    target_include_directories(native_tests PRIVATE src)
    target_include_directories(decoder_check PRIVATE src)
    target_link_libraries(native_tests PRIVATE native)
    target_link_libraries(decoder_check PRIVATE native)
    add_test(NAME native_tests COMMAND native_tests)
endif()


include(GNUInstallDirs)
include(CMakePackageConfigHelpers)

install(TARGETS native
    EXPORT NativeHookTargets
    ARCHIVE DESTINATION ${CMAKE_INSTALL_LIBDIR}
    LIBRARY DESTINATION ${CMAKE_INSTALL_LIBDIR}
    RUNTIME DESTINATION ${CMAKE_INSTALL_BINDIR}
    INCLUDES DESTINATION ${CMAKE_INSTALL_INCLUDEDIR})

install(DIRECTORY include/ DESTINATION ${CMAKE_INSTALL_INCLUDEDIR})

install(EXPORT NativeHookTargets
    FILE NativeHookTargets.cmake
    NAMESPACE NativeHook::
    DESTINATION ${CMAKE_INSTALL_LIBDIR}/cmake/NativeHook)

configure_package_config_file(
    cmake/NativeHookConfig.cmake.in
    ${CMAKE_CURRENT_BINARY_DIR}/NativeHookConfig.cmake
    INSTALL_DESTINATION ${CMAKE_INSTALL_LIBDIR}/cmake/NativeHook)

write_basic_package_version_file(
    ${CMAKE_CURRENT_BINARY_DIR}/NativeHookConfigVersion.cmake
    VERSION ${PROJECT_VERSION}
    COMPATIBILITY SameMajorVersion)

install(FILES
    ${CMAKE_CURRENT_BINARY_DIR}/NativeHookConfig.cmake
    ${CMAKE_CURRENT_BINARY_DIR}/NativeHookConfigVersion.cmake
    DESTINATION ${CMAKE_INSTALL_LIBDIR}/cmake/NativeHook)
