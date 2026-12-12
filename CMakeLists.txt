cmake_minimum_required(VERSION 3.15)
project(QSMS_ProofOfConcept LANGUAGES C)
set(CMAKE_C_STANDARD 11)
set(CMAKE_C_STANDARD_REQUIRED ON)
set(CMAKE_C_EXTENSIONS OFF)

# An explicitly supplied local dependency supports reproducible offline builds.
# The ordinary checkout continues to use the existing QSC FetchContent target.
if(DEFINED QSC_LIBRARY AND DEFINED QSC_INCLUDE_DIR)
    if(NOT EXISTS "${QSC_LIBRARY}" OR NOT EXISTS "${QSC_INCLUDE_DIR}/qsccommon.h")
        message(FATAL_ERROR "QSC_LIBRARY and QSC_INCLUDE_DIR must identify real files")
    endif()
    add_library(qsmp_qsc STATIC IMPORTED GLOBAL)
    set_target_properties(qsmp_qsc PROPERTIES
        IMPORTED_LOCATION "${QSC_LIBRARY}"
        INTERFACE_INCLUDE_DIRECTORIES "${QSC_INCLUDE_DIR}")
    set(QSMP_QSC_TARGET qsmp_qsc)
else()
    include(FetchContent)
    FetchContent_Declare(QSC
        GIT_REPOSITORY https://github.com/QRCS-CORP/QSC.git
        GIT_TAG master)
    FetchContent_MakeAvailable(QSC)
    if(NOT TARGET qsc)
        message(FATAL_ERROR "The QSC dependency must export target qsc")
    endif()
    set(QSMP_QSC_TARGET qsc)
endif()

file(GLOB SOURCES CONFIGURE_DEPENDS "Source/QSMS/*.c")
file(GLOB HEADERS CONFIGURE_DEPENDS "Source/QSMS/*.h")
add_library(qsms STATIC ${SOURCES} ${HEADERS})
target_include_directories(qsms PUBLIC "${CMAKE_CURRENT_SOURCE_DIR}/Source/QSMS")
target_link_libraries(qsms PUBLIC ${QSMP_QSC_TARGET})
if(MSVC)
    target_compile_options(qsms PRIVATE /W4)
else()
    target_compile_options(qsms PRIVATE -Wall -Wextra -Wpedantic)
endif()

# Only the public protocol library is built. The former interactive sample
# targets were removed. Real tests are run through Tests/run-native.py and
# .github/workflows/native-assurance.yml, not an empty CTest registration.

option(QSMP_BUILD_NATIVE_TESTS "Register Windows-portable native regression tests" OFF)
if(QSMP_BUILD_NATIVE_TESTS)
    enable_testing()
    add_subdirectory(Tests)
endif()
