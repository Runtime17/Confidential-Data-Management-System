cmake_minimum_required(VERSION 3.15)
project(cpp_postgres_encryption LANGUAGES CXX)

set(CMAKE_CXX_STANDARD 17)
set(CMAKE_CXX_STANDARD_REQUIRED ON)

find_package(PkgConfig REQUIRED)
pkg_check_modules(PQXX REQUIRED libpqxx)
find_package(OpenSSL REQUIRED)

add_executable(enc_demo
  src/main.cpp
  src/aes_gcm.cpp
)

target_include_directories(enc_demo PRIVATE
  ${PQXX_INCLUDE_DIRS}
  ${OPENSSL_INCLUDE_DIR}
  ${CMAKE_CURRENT_SOURCE_DIR}/src
)

target_link_libraries(enc_demo PRIVATE
  ${PQXX_LIBRARIES}
  OpenSSL::Crypto
)

set_target_properties(enc_demo PROPERTIES RUNTIME_OUTPUT_DIRECTORY ${CMAKE_BINARY_DIR}/../bin)
