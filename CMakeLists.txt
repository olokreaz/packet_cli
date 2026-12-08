cmake_minimum_required(VERSION 3.20)
project(packet_cli LANGUAGES C CXX)

set(CMAKE_CXX_STANDARD 17)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_CXX_EXTENSIONS OFF)
if(NOT CMAKE_BUILD_TYPE)
  set(CMAKE_BUILD_TYPE RelWithDebInfo)
endif()
set(CMAKE_EXPORT_COMPILE_COMMANDS ON)

find_package(LLVM REQUIRED CONFIG)
find_package(Clang REQUIRED CONFIG)
message(STATUS "Using LLVM ${LLVM_PACKAGE_VERSION} at ${LLVM_DIR}")

# clang++ used for --engine native and as argument source for --engine jit
find_program(PK_CLANGXX NAMES clang++ HINTS ${LLVM_TOOLS_BINARY_DIR} /usr/bin REQUIRED)
execute_process(COMMAND ${PK_CLANGXX} -print-resource-dir
                OUTPUT_VARIABLE PK_CLANG_RESOURCE_DIR
                OUTPUT_STRIP_TRAILING_WHITESPACE)

set(PK_SOURCES
  src/main.cpp
  src/engine.cpp
  src/net.cpp
  src/format.cpp
)

add_executable(packet_cli ${PK_SOURCES})
target_include_directories(packet_cli PRIVATE
  ${CMAKE_CURRENT_SOURCE_DIR}/include
  ${LLVM_INCLUDE_DIRS}
  ${CLANG_INCLUDE_DIRS}
)
target_compile_definitions(packet_cli PRIVATE
  PK_SCRIPT_INCLUDE_DIR="${CMAKE_CURRENT_SOURCE_DIR}/include"
  PK_DEFAULT_CLANGXX="${PK_CLANGXX}"
  PK_CLANG_RESOURCE_DIR="${PK_CLANG_RESOURCE_DIR}"
  ${LLVM_DEFINITIONS}
)
target_compile_options(packet_cli PRIVATE -Wall -Wextra -Wno-unused-parameter)
target_link_libraries(packet_cli PRIVATE clang-cpp LLVM)

install(TARGETS packet_cli RUNTIME DESTINATION bin)
install(DIRECTORY include/ DESTINATION include)
