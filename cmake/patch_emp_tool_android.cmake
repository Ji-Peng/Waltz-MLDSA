# Allow emp-tool's top-level platform guard to accept Android NDK builds,
# which provide the same POSIX/AArch64 runtime surface as Linux.

set(_cm "${CMAKE_CURRENT_BINARY_DIR}/CMakeLists.txt")
if(NOT EXISTS "${_cm}")
    set(_cm "CMakeLists.txt")
endif()

file(READ "${_cm}" _content)
string(REPLACE
    "CMAKE_SYSTEM_NAME MATCHES \"^(Linux|Darwin)$\""
    "CMAKE_SYSTEM_NAME MATCHES \"^(Linux|Darwin|Android)$\""
    _updated
    "${_content}")
if(NOT _updated STREQUAL _content)
    file(WRITE "${_cm}" "${_updated}")
endif()
