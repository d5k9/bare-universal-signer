cmake_minimum_required(VERSION 4.0)

# variable_watch(CMAKE_OSX_SYSROOT)

find_package(cmake-bare REQUIRED PATHS node_modules/cmake-bare)

project(bare_signer C)

add_bare_module(bare_signer)

string(REPLACE "-nostdinc++" "" CMAKE_CXX_FLAGS "${CMAKE_CXX_FLAGS}")

add_subdirectory(external/signer)

target_sources(
  ${bare_signer}
  PRIVATE
    binding.c
    binding_darwin.c
    shared.c
)

message(STATUS "WTF3 ${CMAKE_OSX_SYSROOT}")

target_link_libraries(${bare_signer}
    PUBLIC
        signer::signer_static
)

