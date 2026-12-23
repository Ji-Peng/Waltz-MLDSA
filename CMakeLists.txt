cmake_minimum_required(VERSION 3.16)
project(tpc C ASM)

set(CMAKE_C_STANDARD 11)
set(CMAKE_C_STANDARD_REQUIRED ON)
set(CMAKE_C_EXTENSIONS OFF)

if(NOT CMAKE_BUILD_TYPE AND NOT CMAKE_CONFIGURATION_TYPES)
    set(CMAKE_BUILD_TYPE Release CACHE STRING
        "Build type (Release, Debug, RelWithDebInfo, MinSizeRel)" FORCE)
endif()

option(TPC_BUILD_TESTS "Build unit and sanity tests" ON)
option(TPC_TESTING
    "Compile test-only accessors and fault-injection hooks into the production libraries"
    OFF)
option(TPC_BUILD_TINYOT
    "Build the authenticated Boolean triple backend (C++20, fetches emp-tool and emp-ot)"
    ON)
option(TPC_BUILD_BENCH "Build benchmarks" ON)
option(TPC_MARCH_NATIVE "Pass -march=native in Release builds" ON)
option(TPC_ASM "Enable hand-written assembly kernels when the ISA is available" ON)
option(TPC_USE_MLDSA_NATIVE_BACKEND
    "Enable native mldsa-native backend (x86-64 AVX2/BMI2 or AArch64 NEON) when supported"
    ON)
set(TPC_SANITIZE "" CACHE STRING
    "Optional compiler sanitizer list (e.g. address,undefined)")

include(CheckCCompilerFlag)
include(CheckCSourceRuns)
find_package(Threads REQUIRED)

if(NOT TPC_SANITIZE STREQUAL "")
    add_compile_options(
        $<$<COMPILE_LANGUAGE:C>:-fsanitize=${TPC_SANITIZE}>
        $<$<COMPILE_LANGUAGE:C>:-fno-omit-frame-pointer>
        $<$<COMPILE_LANGUAGE:C>:-fno-sanitize-recover=all>
        $<$<COMPILE_LANGUAGE:C>:-g>)
    add_link_options(-fsanitize=${TPC_SANITIZE})
    message(STATUS "Sanitizers enabled: ${TPC_SANITIZE}")
endif()

# Strip source and build directory paths from compiled binaries.
check_c_compiler_flag("-ffile-prefix-map=/a=b" TPC_HAVE_FILE_PREFIX_MAP)
if(TPC_HAVE_FILE_PREFIX_MAP)
    add_compile_options(
        "-ffile-prefix-map=${CMAKE_SOURCE_DIR}=."
        "-ffile-prefix-map=${CMAKE_BINARY_DIR}=build")
endif()

set(TPC_OPT_FLAGS $<$<CONFIG:Release>:-O3>)
if(TPC_MARCH_NATIVE AND NOT CMAKE_CROSSCOMPILING)
    check_c_compiler_flag("-march=native" TPC_CC_HAS_MARCH_NATIVE)
    if(TPC_CC_HAS_MARCH_NATIVE)
        list(APPEND TPC_OPT_FLAGS $<$<CONFIG:Release>:-march=native>)
    endif()
endif()

set(TPC_WARN_FLAGS
    -Wall
    -Wextra
    -Wpedantic
    -Wshadow
    -Wconversion
    -Wsign-conversion)

# ---------------------------------------------------------------------------
# Vendored mldsa-native (multi-level build: ML-DSA-44, ML-DSA-65, ML-DSA-87)
# ---------------------------------------------------------------------------

set(TPC_MLDSA_DIR "${CMAKE_CURRENT_SOURCE_DIR}/third_party/mldsa-native/mldsa")
set(TPC_MLDSA_NATIVE_ON OFF)
set(TPC_MLDSA_NATIVE_FLAGS "")
set(TPC_MLDSA_NATIVE_ARCH_DEF "")

if(TPC_USE_MLDSA_NATIVE_BACKEND AND
   CMAKE_SYSTEM_PROCESSOR MATCHES "^(x86_64|AMD64)$")
    if(CMAKE_CROSSCOMPILING)
        set(TPC_MLDSA_NATIVE_ON ON)
        list(APPEND TPC_MLDSA_NATIVE_FLAGS -mavx2 -mbmi2)
        set(TPC_MLDSA_NATIVE_ARCH_DEF MLD_FORCE_X86_64)
    else()
        set(CMAKE_REQUIRED_FLAGS "-mavx2 -mbmi2")
        check_c_source_runs("
            int main(void) {
                __asm__ volatile(\"vpxor %%ymm0, %%ymm1, %%ymm2\" ::: \"ymm0\", \"ymm1\", \"ymm2\");
                __asm__ volatile(\"pdep %%eax, %%ebx, %%ecx\" ::: \"eax\", \"ebx\", \"ecx\");
                return 0;
            }
        " TPC_HOST_AVX2_BMI2)
        set(CMAKE_REQUIRED_FLAGS "")
        if(TPC_HOST_AVX2_BMI2)
            set(TPC_MLDSA_NATIVE_ON ON)
            list(APPEND TPC_MLDSA_NATIVE_FLAGS -mavx2 -mbmi2)
            set(TPC_MLDSA_NATIVE_ARCH_DEF MLD_FORCE_X86_64)
            if(TPC_MARCH_NATIVE)
                set(CMAKE_REQUIRED_FLAGS "-mavx512f -mavx512vl -mavx512dq")
                check_c_source_runs("
                    int main(void) {
                        __asm__ volatile(\"vpternlogq \$0x96, %%ymm0, %%ymm1, %%ymm2\" ::: \"ymm0\", \"ymm1\", \"ymm2\");
                        __asm__ volatile(\"vprolq \$1, %%ymm0, %%ymm1\" ::: \"ymm0\", \"ymm1\");
                        return 0;
                    }
                " TPC_HOST_AVX512)
                set(CMAKE_REQUIRED_FLAGS "")
                if(TPC_HOST_AVX512)
                    list(APPEND TPC_MLDSA_NATIVE_FLAGS -mavx512f -mavx512vl -mavx512dq)
                endif()
            endif()
        endif()
    endif()
elseif(TPC_USE_MLDSA_NATIVE_BACKEND AND
       CMAKE_SYSTEM_PROCESSOR MATCHES "^(aarch64|arm64|ARM64)$")
    set(TPC_MLDSA_NATIVE_ON ON)
    set(TPC_MLDSA_NATIVE_ARCH_DEF MLD_FORCE_AARCH64)
endif()

if(TPC_MLDSA_NATIVE_ON)
    message(STATUS "mldsa-native native backend: ON (${TPC_MLDSA_NATIVE_ARCH_DEF})")
else()
    message(STATUS "mldsa-native native backend: OFF (portable C)")
endif()

set(TPC_MLDSA_COMMON_DEFS
    MLD_CONFIG_MULTILEVEL_BUILD
    MLD_CONFIG_NO_RANDOMIZED_API)
if(TPC_MLDSA_NATIVE_ON)
    list(APPEND TPC_MLDSA_COMMON_DEFS
        MLD_CONFIG_USE_NATIVE_BACKEND_ARITH
        MLD_CONFIG_USE_NATIVE_BACKEND_FIPS202
        ${TPC_MLDSA_NATIVE_ARCH_DEF})
endif()

# Level 44 carries the shared symbols (NTT, FIPS 202, assembly kernels);
# levels 65 and 87 compile only their parameter-set-specific code.
set(TPC_MLDSA_44_SOURCES "${TPC_MLDSA_DIR}/mldsa_native.c")
if(TPC_MLDSA_NATIVE_ON)
    list(APPEND TPC_MLDSA_44_SOURCES "${TPC_MLDSA_DIR}/mldsa_native_asm.S")
endif()

add_library(mldsa_native_44_obj OBJECT ${TPC_MLDSA_44_SOURCES})
target_include_directories(mldsa_native_44_obj PRIVATE
    "${TPC_MLDSA_DIR}" "${TPC_MLDSA_DIR}/src")
target_compile_definitions(mldsa_native_44_obj PRIVATE
    ${TPC_MLDSA_COMMON_DEFS}
    MLD_CONFIG_PARAMETER_SET=44
    MLD_CONFIG_MULTILEVEL_WITH_SHARED)
target_compile_options(mldsa_native_44_obj PRIVATE
    $<$<CONFIG:Release>:-O3> ${TPC_MLDSA_NATIVE_FLAGS})

add_library(mldsa_native_65_obj OBJECT "${TPC_MLDSA_DIR}/mldsa_native.c")
target_include_directories(mldsa_native_65_obj PRIVATE
    "${TPC_MLDSA_DIR}" "${TPC_MLDSA_DIR}/src")
target_compile_definitions(mldsa_native_65_obj PRIVATE
    ${TPC_MLDSA_COMMON_DEFS}
    MLD_CONFIG_PARAMETER_SET=65
    MLD_CONFIG_MULTILEVEL_NO_SHARED)
target_compile_options(mldsa_native_65_obj PRIVATE
    $<$<CONFIG:Release>:-O3> ${TPC_MLDSA_NATIVE_FLAGS})

add_library(mldsa_native_87_obj OBJECT "${TPC_MLDSA_DIR}/mldsa_native.c")
target_include_directories(mldsa_native_87_obj PRIVATE
    "${TPC_MLDSA_DIR}" "${TPC_MLDSA_DIR}/src")
target_compile_definitions(mldsa_native_87_obj PRIVATE
    ${TPC_MLDSA_COMMON_DEFS}
    MLD_CONFIG_PARAMETER_SET=87
    MLD_CONFIG_MULTILEVEL_NO_SHARED)
target_compile_options(mldsa_native_87_obj PRIVATE
    $<$<CONFIG:Release>:-O3> ${TPC_MLDSA_NATIVE_FLAGS})

add_library(mldsa_native STATIC
    $<TARGET_OBJECTS:mldsa_native_44_obj>
    $<TARGET_OBJECTS:mldsa_native_65_obj>
    $<TARGET_OBJECTS:mldsa_native_87_obj>)
target_include_directories(mldsa_native SYSTEM PUBLIC
    "${TPC_MLDSA_DIR}"
    "${TPC_MLDSA_DIR}/src")
target_compile_definitions(mldsa_native PUBLIC ${TPC_MLDSA_COMMON_DEFS})
if(TPC_MLDSA_NATIVE_FLAGS)
    target_compile_options(mldsa_native PUBLIC ${TPC_MLDSA_NATIVE_FLAGS})
endif()

# ---------------------------------------------------------------------------
# Hand-written assembly kernels (selected at build time via TPC_ASM)
# ---------------------------------------------------------------------------

set(TPC_ASM_SOURCES "")
set(TPC_ASM_ARCH_FLAGS "")
if(CMAKE_C_FLAGS)
    separate_arguments(TPC_C_FLAG_LIST NATIVE_COMMAND "${CMAKE_C_FLAGS}")
    foreach(FLG IN LISTS TPC_C_FLAG_LIST)
        if(FLG MATCHES "^-m")
            list(APPEND TPC_ASM_ARCH_FLAGS "${FLG}")
        endif()
    endforeach()
endif()

if(TPC_ASM)
    if(CMAKE_SYSTEM_PROCESSOR MATCHES "^(x86_64|AMD64)$")
        list(APPEND TPC_ASM_SOURCES
            src/asm/x86_64/gf128_vpclmul.S
            src/asm/x86_64/gf128_pclmul.S
            src/asm/x86_64/f68_vpclmul.S
            src/asm/x86_64/f68_pclmul.S
            src/asm/x86_64/chal_mul_avx512.S
            src/asm/x86_64/chal_mul_avx2.S
            src/asm/x86_64/gmw_avx512.S
            src/asm/x86_64/gmw_avx2.S)
    elseif(CMAKE_SYSTEM_PROCESSOR MATCHES "^(aarch64|arm64|ARM64)$")
        list(APPEND TPC_ASM_SOURCES
            src/asm/aarch64/gf128_pmull.S
            src/asm/aarch64/f68_pmull.S
            src/asm/aarch64/chal_mul_neon.S
            src/asm/aarch64/gmw_neon.S)
    endif()
endif()

if(TPC_ASM_SOURCES)
    message(STATUS "Hand-written assembly kernels: ON (${CMAKE_SYSTEM_PROCESSOR})")
else()
    message(STATUS "Hand-written assembly kernels: OFF (intrinsics/C fallback)")
endif()

# ---------------------------------------------------------------------------
# Core static library: tpc
# ---------------------------------------------------------------------------

set(TPC_CORE_SOURCES
    src/params.c
    src/poly.c
    src/net.c
    src/prg.c
    src/bshare.c
    src/fips204.c
    src/oracle.c
    src/party.c
    src/sign.c
    src/dealer.c
    src/runner.c
    ${TPC_ASM_SOURCES})

add_library(tpc STATIC ${TPC_CORE_SOURCES})
target_include_directories(tpc PUBLIC "${CMAKE_CURRENT_SOURCE_DIR}/src")
if(TPC_TESTING)
    target_compile_definitions(tpc PUBLIC TPC_TESTING=1)
endif()
if(TPC_ASM_SOURCES)
    target_compile_definitions(tpc PUBLIC TPC_USE_ASM=1)
endif()
target_compile_options(tpc PRIVATE
    ${TPC_OPT_FLAGS}
    $<$<COMPILE_LANGUAGE:C>:${TPC_WARN_FLAGS}>
    $<$<COMPILE_LANGUAGE:ASM>:${TPC_ASM_ARCH_FLAGS}>)
find_library(TPC_MATH_LIB m)
if(TPC_MATH_LIB)
    target_link_libraries(tpc PUBLIC mldsa_native Threads::Threads m)
else()
    target_link_libraries(tpc PUBLIC mldsa_native Threads::Threads)
endif()

if(TPC_TESTING)
    add_library(tpc_testing ALIAS tpc)
elseif(TPC_BUILD_TESTS)
    add_library(tpc_testing STATIC ${TPC_CORE_SOURCES})
    target_include_directories(tpc_testing PUBLIC "${CMAKE_CURRENT_SOURCE_DIR}/src")
    target_compile_definitions(tpc_testing PUBLIC TPC_TESTING=1)
    if(TPC_ASM_SOURCES)
        target_compile_definitions(tpc_testing PUBLIC TPC_USE_ASM=1)
    endif()
    target_compile_options(tpc_testing PRIVATE
        ${TPC_OPT_FLAGS}
        $<$<COMPILE_LANGUAGE:C>:${TPC_WARN_FLAGS}>
        $<$<COMPILE_LANGUAGE:ASM>:${TPC_ASM_ARCH_FLAGS}>)
    if(TPC_MATH_LIB)
        target_link_libraries(tpc_testing PUBLIC mldsa_native Threads::Threads m)
    else()
        target_link_libraries(tpc_testing PUBLIC mldsa_native Threads::Threads)
    endif()
endif()

# ---------------------------------------------------------------------------
# Authenticated Boolean triples (C++ backend over emp-ot Ferret COT)
# ---------------------------------------------------------------------------

if(TPC_BUILD_TINYOT)
    include(cmake/emp.cmake)
endif()

# ---------------------------------------------------------------------------
# Benchmarks
# ---------------------------------------------------------------------------

if(TPC_BUILD_BENCH)
    add_executable(bench_online bench/bench_online.c)
    target_link_libraries(bench_online PRIVATE tpc)
    target_compile_options(bench_online PRIVATE ${TPC_OPT_FLAGS} ${TPC_WARN_FLAGS})

    add_executable(bench_kernels
        bench/bench_kernels.c
        tests/simd_test_stubs.c
        src/bool/gmw.c
        src/offline/table.c
        src/offline/link.c
        src/offline/grcom.c)
    target_compile_definitions(bench_kernels PRIVATE TPC_SIMD_TEST_HARNESS=1)
    target_link_libraries(bench_kernels PRIVATE tpc)
    target_compile_options(bench_kernels PRIVATE ${TPC_OPT_FLAGS} ${TPC_WARN_FLAGS})
endif()

# ---------------------------------------------------------------------------
# Tests (CTest)
# ---------------------------------------------------------------------------

if(TPC_BUILD_TESTS)
    enable_testing()

    set(TPC_TESTS
        test_params
        test_net
        test_wan
        test_fips
        test_primitives
        test_online
        test_attacks
        test_durable_state)

    foreach(TEST_NAME IN LISTS TPC_TESTS)
        add_executable(${TEST_NAME} "tests/${TEST_NAME}.c")
        target_link_libraries(${TEST_NAME} PRIVATE tpc_testing)
        target_compile_options(${TEST_NAME} PRIVATE ${TPC_OPT_FLAGS} ${TPC_WARN_FLAGS})
        add_test(NAME ${TEST_NAME} COMMAND ${TEST_NAME})
    endforeach()
    add_test(NAME test_online_full COMMAND test_online --full)
    set_tests_properties(test_online_full PROPERTIES LABELS "slow" TIMEOUT 600)

    add_executable(test_simd_kernels
        tests/test_simd_kernels.c
        tests/simd_test_stubs.c
        src/bool/gmw.c
        src/offline/table.c
        src/offline/link.c
        src/offline/grcom.c)
    target_compile_definitions(test_simd_kernels PRIVATE TPC_SIMD_TEST_HARNESS=1)
    target_link_libraries(test_simd_kernels PRIVATE tpc_testing)
    target_compile_options(test_simd_kernels PRIVATE ${TPC_OPT_FLAGS} ${TPC_WARN_FLAGS})
    add_test(NAME test_simd_kernels COMMAND test_simd_kernels)

    add_executable(reject_monitor_cli tests/reject_monitor_cli.c)
    target_link_libraries(reject_monitor_cli PRIVATE tpc_testing)
    target_compile_options(reject_monitor_cli PRIVATE ${TPC_OPT_FLAGS} ${TPC_WARN_FLAGS})

    if(TPC_BUILD_TINYOT)
        foreach(TEST_NAME IN ITEMS test_tinyot test_tinyot_comm)
            add_executable(${TEST_NAME} "tests/${TEST_NAME}.c")
            target_link_libraries(${TEST_NAME} PRIVATE tpc_tinyot_testing)
            target_compile_options(${TEST_NAME} PRIVATE ${TPC_OPT_FLAGS} ${TPC_WARN_FLAGS})
            add_test(NAME ${TEST_NAME} COMMAND ${TEST_NAME})
        endforeach()
        set_tests_properties(test_tinyot_comm PROPERTIES TIMEOUT 900)
        add_test(NAME test_tinyot_full COMMAND test_tinyot --full)
        set_tests_properties(test_tinyot_full PROPERTIES LABELS "slow" TIMEOUT 900)
        add_test(NAME test_tinyot_comm_full COMMAND test_tinyot_comm --full)
        set_tests_properties(test_tinyot_comm_full PROPERTIES LABELS "slow" TIMEOUT 900)

        add_executable(test_gmw tests/test_gmw.c)
        target_link_libraries(test_gmw PRIVATE tpc_gmw_testing)
        target_compile_options(test_gmw PRIVATE ${TPC_OPT_FLAGS} ${TPC_WARN_FLAGS})
        add_test(NAME test_gmw COMMAND test_gmw
            WORKING_DIRECTORY "${CMAKE_CURRENT_SOURCE_DIR}")
        set_tests_properties(test_gmw PROPERTIES TIMEOUT 600 COST 20)
        foreach(TEST_NAME IN ITEMS test_offline_units test_offline test_offline_cheat test_e2e test_rushing test_mux_security)
            add_executable(${TEST_NAME} "tests/${TEST_NAME}.c")
            target_link_libraries(${TEST_NAME} PRIVATE tpc_offline_testing)
            target_compile_options(${TEST_NAME} PRIVATE ${TPC_OPT_FLAGS} ${TPC_WARN_FLAGS})
            add_test(NAME ${TEST_NAME} COMMAND ${TEST_NAME}
                WORKING_DIRECTORY "${CMAKE_CURRENT_SOURCE_DIR}")
        endforeach()
        set_tests_properties(test_offline test_offline_cheat test_e2e PROPERTIES TIMEOUT 3600)
        set_tests_properties(test_e2e PROPERTIES COST 100)
        set_tests_properties(test_offline_cheat PROPERTIES COST 50)
        set_tests_properties(test_offline PROPERTIES COST 45)
        set_tests_properties(test_offline_units PROPERTIES COST 40)
        foreach(TEST_NAME IN ITEMS test_offline test_offline_cheat test_e2e)
            add_test(NAME "${TEST_NAME}_full" COMMAND ${TEST_NAME} --full
                WORKING_DIRECTORY "${CMAKE_CURRENT_SOURCE_DIR}")
            set_tests_properties("${TEST_NAME}_full" PROPERTIES LABELS "slow" TIMEOUT 3600)
        endforeach()
    endif()

    add_executable(test_layouts tests/test_layouts.c)
    if(TPC_BUILD_TINYOT)
        target_link_libraries(test_layouts PRIVATE tpc_offline_testing)
        target_compile_definitions(test_layouts PRIVATE TPC_HAVE_OFFLINE=1)
    else()
        target_link_libraries(test_layouts PRIVATE tpc_testing)
    endif()
    target_compile_options(test_layouts PRIVATE ${TPC_OPT_FLAGS} ${TPC_WARN_FLAGS})
    add_test(NAME test_layouts COMMAND test_layouts)

    find_package(Python3 COMPONENTS Interpreter)
    if(Python3_FOUND)
        add_test(NAME test_triptych_model
            COMMAND ${Python3_EXECUTABLE}
                "${CMAKE_CURRENT_SOURCE_DIR}/tests/test_triptych_model.py")
        add_test(NAME test_ablations
            COMMAND ${Python3_EXECUTABLE}
                "${CMAKE_CURRENT_SOURCE_DIR}/tests/test_ablations.py")
        add_test(NAME test_gen_tables_real
            COMMAND ${Python3_EXECUTABLE}
                "${CMAKE_CURRENT_SOURCE_DIR}/tests/test_gen_tables_real.py")
        add_test(NAME test_gen_tables_trip
            COMMAND ${Python3_EXECUTABLE}
                "${CMAKE_CURRENT_SOURCE_DIR}/tests/test_gen_tables_trip.py")
        add_test(NAME test_bounds
            COMMAND ${Python3_EXECUTABLE}
                "${CMAKE_CURRENT_SOURCE_DIR}/tools/bounds/interval_bounds.py")
        set_tests_properties(test_bounds PROPERTIES TIMEOUT 180)
        add_test(NAME test_bounds_monitor
            COMMAND ${Python3_EXECUTABLE}
                "${CMAKE_CURRENT_SOURCE_DIR}/tests/test_bounds_monitor.py")
        set_tests_properties(test_bounds_monitor PROPERTIES TIMEOUT 120)
        add_test(NAME test_reject_monitor
            COMMAND ${Python3_EXECUTABLE}
                "${CMAKE_CURRENT_SOURCE_DIR}/tests/test_reject_monitor.py")
        set_tests_properties(test_reject_monitor PROPERTIES
            ENVIRONMENT "TPC_REJECT_MONITOR_BIN=$<TARGET_FILE:reject_monitor_cli>"
            TIMEOUT 180)
        add_test(NAME test_equiv
            COMMAND ${Python3_EXECUTABLE}
                "${CMAKE_CURRENT_SOURCE_DIR}/tools/circuit/equiv_check.py"
                --subset fast)
        set_tests_properties(test_equiv PROPERTIES TIMEOUT 60)
        add_test(NAME test_equiv_full
            COMMAND ${Python3_EXECUTABLE}
                "${CMAKE_CURRENT_SOURCE_DIR}/tools/circuit/equiv_check.py"
                --subset full)
        set_tests_properties(test_equiv_full PROPERTIES
            LABELS "slow"
            TIMEOUT 600)
    endif()
endif()

# ---------------------------------------------------------------------------
# Benchmarks
# ---------------------------------------------------------------------------

if(TPC_BUILD_TINYOT)
    add_executable(bench_tinyot bench/bench_tinyot.c)
    target_include_directories(bench_tinyot PRIVATE "${CMAKE_CURRENT_SOURCE_DIR}/tests")
    target_link_libraries(bench_tinyot PRIVATE tpc_tinyot)
    target_compile_options(bench_tinyot PRIVATE ${TPC_OPT_FLAGS} ${TPC_WARN_FLAGS})

    add_executable(bench_gmw bench/bench_gmw.c)
    target_include_directories(bench_gmw PRIVATE "${CMAKE_CURRENT_SOURCE_DIR}/tests")
    target_link_libraries(bench_gmw PRIVATE tpc_gmw)
    target_compile_options(bench_gmw PRIVATE ${TPC_OPT_FLAGS} ${TPC_WARN_FLAGS})
    add_executable(bench_offline bench/bench_offline.c)
    target_include_directories(bench_offline PRIVATE "${CMAKE_CURRENT_SOURCE_DIR}/tests")
    target_link_libraries(bench_offline PRIVATE tpc_offline)
    target_compile_options(bench_offline PRIVATE ${TPC_OPT_FLAGS} ${TPC_WARN_FLAGS})

    if(TPC_BUILD_BENCH)
        add_executable(bench_sign bench/bench_sign.c)
        target_link_libraries(bench_sign PRIVATE tpc_offline)
        target_compile_options(bench_sign PRIVATE ${TPC_OPT_FLAGS} ${TPC_WARN_FLAGS})
        if(TPC_BUILD_TESTS AND Python3_FOUND)
            add_test(NAME test_crosshost
                COMMAND ${Python3_EXECUTABLE}
                    "${CMAKE_CURRENT_SOURCE_DIR}/tests/test_crosshost.py")
            set_tests_properties(test_crosshost PROPERTIES
                ENVIRONMENT "TPC_BENCH_SIGN=$<TARGET_FILE:bench_sign>;TPC_BENCH_OFFLINE=$<TARGET_FILE:bench_offline>"
                COST 35
                TIMEOUT 300)
            add_test(NAME test_crosshost_full
                COMMAND ${Python3_EXECUTABLE}
                    "${CMAKE_CURRENT_SOURCE_DIR}/tests/test_crosshost.py")
            set_tests_properties(test_crosshost_full PROPERTIES
                ENVIRONMENT "TPC_BENCH_SIGN=$<TARGET_FILE:bench_sign>;TPC_BENCH_OFFLINE=$<TARGET_FILE:bench_offline>;TPC_CROSSHOST_FULL=1"
                LABELS "slow"
                TIMEOUT 300)
        endif()
    endif()
endif()

# ---------------------------------------------------------------------------
# Optional calibration tools (not part of default `all` or CTest)
# ---------------------------------------------------------------------------

add_executable(reject_stats EXCLUDE_FROM_ALL tools/calib/reject_stats.c)
target_link_libraries(reject_stats PRIVATE tpc)
target_compile_options(reject_stats PRIVATE ${TPC_OPT_FLAGS} ${TPC_WARN_FLAGS})
