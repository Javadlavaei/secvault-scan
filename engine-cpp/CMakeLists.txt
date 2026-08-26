cmake_minimum_required(VERSION 3.16)
project(secvault_core LANGUAGES CXX)

set(CMAKE_CXX_STANDARD 20)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_CXX_EXTENSIONS OFF)

add_library(secvault_core SHARED src/core.cpp)
target_include_directories(secvault_core PUBLIC include)
target_compile_options(secvault_core PRIVATE -O3 -Wall -Wextra -Werror)

enable_testing()
add_executable(test_core src/core.cpp tests/test_core.cpp)
target_include_directories(test_core PRIVATE include)
target_compile_options(test_core PRIVATE -O3 -Wall -Wextra -Werror)
add_test(NAME core_unit COMMAND test_core)

add_executable(bench_core src/core.cpp bench/bench_core.cpp)
target_include_directories(bench_core PRIVATE include)
target_compile_options(bench_core PRIVATE -O3 -Wall -Wextra -Werror)
