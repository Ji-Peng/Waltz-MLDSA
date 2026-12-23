# emp-tool and emp-ot, pinned to fixed upstream commits (see
# third_party/README.md), and the `tpc_tinyot` static library built on them.
#
# The sources are fetched at configure time. For an offline build, point
# FETCHCONTENT_SOURCE_DIR_EMP-TOOL and FETCHCONTENT_SOURCE_DIR_EMP-OT (or the
# environment variables TPC_EMP_TOOL_SOURCE_DIR and TPC_EMP_OT_SOURCE_DIR, or
# local directories third_party/emp-tool and third_party/emp-ot) at checkouts
# of the same commits.

cmake_minimum_required(VERSION 3.25)
enable_language(CXX)
include(FetchContent)

set(TPC_EMP_TOOL_COMMIT 951a17c1b7362497909619d6a209d94dfeaff70f)
set(TPC_EMP_OT_COMMIT 9a370029f8fe523ed586dc58aeac854eba9d89ac)

if(NOT FETCHCONTENT_SOURCE_DIR_EMP-TOOL)
    if(EXISTS "${CMAKE_CURRENT_SOURCE_DIR}/third_party/emp-tool/CMakeLists.txt")
        set(FETCHCONTENT_SOURCE_DIR_EMP-TOOL
            "${CMAKE_CURRENT_SOURCE_DIR}/third_party/emp-tool"
            CACHE PATH "Local emp-tool source directory")
    elseif(DEFINED ENV{TPC_EMP_TOOL_SOURCE_DIR} AND EXISTS "$ENV{TPC_EMP_TOOL_SOURCE_DIR}/CMakeLists.txt")
        set(FETCHCONTENT_SOURCE_DIR_EMP-TOOL
            "$ENV{TPC_EMP_TOOL_SOURCE_DIR}"
            CACHE PATH "Pre-fetched emp-tool source directory")
    endif()
endif()
if(NOT FETCHCONTENT_SOURCE_DIR_EMP-OT)
    if(EXISTS "${CMAKE_CURRENT_SOURCE_DIR}/third_party/emp-ot/CMakeLists.txt")
        set(FETCHCONTENT_SOURCE_DIR_EMP-OT
            "${CMAKE_CURRENT_SOURCE_DIR}/third_party/emp-ot"
            CACHE PATH "Local emp-ot source directory")
    elseif(DEFINED ENV{TPC_EMP_OT_SOURCE_DIR} AND EXISTS "$ENV{TPC_EMP_OT_SOURCE_DIR}/CMakeLists.txt")
        set(FETCHCONTENT_SOURCE_DIR_EMP-OT
            "$ENV{TPC_EMP_OT_SOURCE_DIR}"
            CACHE PATH "Pre-fetched emp-ot source directory")
    endif()
endif()

# Subproject defaults: no tests, tools, install rules or auto-tuning.
set(EMP_TOOL_BUILD_TESTS OFF CACHE BOOL "" FORCE)
set(EMP_TOOL_BUILD_TOOLS OFF CACHE BOOL "" FORCE)
set(EMP_TOOL_BUILD_BENCHMARKS OFF CACHE BOOL "" FORCE)
set(EMP_TOOL_INSTALL OFF CACHE BOOL "" FORCE)
set(EMP_TOOL_NATIVE_ARCH ${TPC_MARCH_NATIVE} CACHE BOOL "" FORCE)
set(EMP_OT_BUILD_TESTS OFF CACHE BOOL "" FORCE)
set(EMP_OT_INSTALL OFF CACHE BOOL "" FORCE)
set(EMP_OT_AUTO_TUNE OFF CACHE BOOL "" FORCE)

set(_tpc_emp_tool_patch "")
if(ANDROID)
    set(_tpc_emp_tool_patch
        PATCH_COMMAND "${CMAKE_COMMAND}" -P "${CMAKE_CURRENT_LIST_DIR}/patch_emp_tool_android.cmake")
endif()

FetchContent_Declare(emp-tool
    URL "https://github.com/emp-toolkit/emp-tool/archive/${TPC_EMP_TOOL_COMMIT}.tar.gz"
    URL_HASH SHA256=c0bfe282afd4b2d89d65f0de037d03ba9ee1eeca12699aca73fe881f542593d3
    DOWNLOAD_EXTRACT_TIMESTAMP TRUE
    ${_tpc_emp_tool_patch}
    SYSTEM
    OVERRIDE_FIND_PACKAGE)
FetchContent_Declare(emp-ot
    URL "https://github.com/emp-toolkit/emp-ot/archive/${TPC_EMP_OT_COMMIT}.tar.gz"
    URL_HASH SHA256=4c846bab88535f9eaedb84ed28e368a494a757249be9de4955e605bcebf8ce10
    DOWNLOAD_EXTRACT_TIMESTAMP TRUE
    SYSTEM)
FetchContent_MakeAvailable(emp-tool emp-ot)

add_library(tpc_tinyot STATIC src/bool/tinyot.cpp)
target_include_directories(tpc_tinyot PUBLIC "${CMAKE_CURRENT_SOURCE_DIR}/src")
target_compile_features(tpc_tinyot PUBLIC cxx_std_20)
target_compile_options(tpc_tinyot PRIVATE
    $<$<CONFIG:Release>:-O3> -Wall -Wextra -Wno-unused-parameter)
target_link_libraries(tpc_tinyot PUBLIC tpc emp-ot::emp-ot Threads::Threads)

# Two-party preprocessing on the Boolean backend: circuits, table gates,
# Galois-ring commitments and their consistency check (C11).
add_library(tpc_gmw STATIC src/bool/gmw.c)
target_include_directories(tpc_gmw PUBLIC "${CMAKE_CURRENT_SOURCE_DIR}/src")
target_compile_options(tpc_gmw PRIVATE ${TPC_OPT_FLAGS} ${TPC_WARN_FLAGS})
target_link_libraries(tpc_gmw PUBLIC tpc_tinyot)

set(TPC_OFFLINE_SOURCES
    src/offline/session.c
    src/offline/grcom.c
    src/offline/link.c
    src/offline/table.c
    src/offline/circuit.c
    src/offline/keygen.c
    src/offline/prep.c
    src/offline/standin.c)

add_library(tpc_offline STATIC ${TPC_OFFLINE_SOURCES})
target_include_directories(tpc_offline PUBLIC "${CMAKE_CURRENT_SOURCE_DIR}/src")
target_compile_options(tpc_offline PRIVATE ${TPC_OPT_FLAGS} ${TPC_WARN_FLAGS})
target_link_libraries(tpc_offline PUBLIC tpc_gmw tpc_tinyot tpc)

if(TPC_TESTING)
    add_library(tpc_tinyot_testing ALIAS tpc_tinyot)
    add_library(tpc_gmw_testing ALIAS tpc_gmw)
    add_library(tpc_offline_testing ALIAS tpc_offline)
elseif(TPC_BUILD_TESTS)
    add_library(tpc_tinyot_testing STATIC src/bool/tinyot.cpp)
    target_include_directories(tpc_tinyot_testing PUBLIC "${CMAKE_CURRENT_SOURCE_DIR}/src")
    target_compile_features(tpc_tinyot_testing PUBLIC cxx_std_20)
    target_compile_options(tpc_tinyot_testing PRIVATE
        $<$<CONFIG:Release>:-O3> -Wall -Wextra -Wno-unused-parameter)
    target_link_libraries(tpc_tinyot_testing PUBLIC tpc_testing emp-ot::emp-ot Threads::Threads)

    add_library(tpc_gmw_testing STATIC src/bool/gmw.c)
    target_include_directories(tpc_gmw_testing PUBLIC "${CMAKE_CURRENT_SOURCE_DIR}/src")
    target_compile_options(tpc_gmw_testing PRIVATE ${TPC_OPT_FLAGS} ${TPC_WARN_FLAGS})
    target_link_libraries(tpc_gmw_testing PUBLIC tpc_tinyot_testing)

    add_library(tpc_offline_testing STATIC ${TPC_OFFLINE_SOURCES})
    target_include_directories(tpc_offline_testing PUBLIC "${CMAKE_CURRENT_SOURCE_DIR}/src")
    target_compile_options(tpc_offline_testing PRIVATE ${TPC_OPT_FLAGS} ${TPC_WARN_FLAGS})
    target_link_libraries(tpc_offline_testing PUBLIC tpc_gmw_testing tpc_tinyot_testing tpc_testing)
endif()
