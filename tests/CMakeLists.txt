cmake_minimum_required(VERSION 3.20)
project(ThroneForkTests LANGUAGES CXX)

set(CMAKE_CXX_STANDARD 20)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_INCLUDE_CURRENT_DIR ON)
set(CMAKE_AUTOMOC ON)

find_package(Qt6 REQUIRED COMPONENTS Core Network Widgets Test)

set(THRONE_ROOT "${CMAKE_CURRENT_LIST_DIR}/..")

add_executable(test_provider_routing_and_ks
    test_provider_routing_and_ks.h
    test_provider_routing_and_ks.cpp
    test_stubs.cpp
    "${THRONE_ROOT}/src/configs/ProviderRouting.cpp"
    "${THRONE_ROOT}/src/database/SettingsSchema.cpp"
    "${THRONE_ROOT}/src/sys/KillSwitchState.cpp"
)

target_include_directories(test_provider_routing_and_ks PRIVATE "${THRONE_ROOT}")
target_link_libraries(test_provider_routing_and_ks PRIVATE Qt6::Core Qt6::Network Qt6::Widgets Qt6::Test)

enable_testing()
add_test(NAME provider_routing_and_ks COMMAND test_provider_routing_and_ks)
