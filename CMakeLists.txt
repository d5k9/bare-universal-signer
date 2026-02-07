cmake_minimum_required(VERSION 4.0)

find_package(cmake-bare REQUIRED PATHS node_modules/cmake-bare)

project(bare_signer C)

add_bare_module(bare_signer)

target_sources(
  ${bare_signer}
  PRIVATE
    binding.c
    binding_android.c
    binding_darwin.c
    shared.c
)
