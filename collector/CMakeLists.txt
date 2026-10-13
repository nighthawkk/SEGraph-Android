cmake_minimum_required(VERSION 3.16)
project(segraph_native_probe LANGUAGES C)

set(CMAKE_C_STANDARD 11)
set(CMAKE_C_STANDARD_REQUIRED ON)
set_source_files_properties(native_probe.cpp PROPERTIES LANGUAGE C)

add_executable(native_probe native_probe.cpp)
target_compile_options(native_probe PRIVATE -Wall -Wextra -O2)
