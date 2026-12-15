cmake_minimum_required(VERSION 3.20)
project(bee2_provider VERSION 0.1.0 LANGUAGES C)

include(GNUInstallDirs)

set(CMAKE_C_STANDARD 11)
set(CMAKE_C_STANDARD_REQUIRED ON)

# Find OpenSSL 3.x (required for provider API)
find_package(OpenSSL 3.0 REQUIRED)

# Build the upstream Bee2 backend supplied as a Git submodule.
if(NOT EXISTS "${CMAKE_CURRENT_SOURCE_DIR}/bee2/CMakeLists.txt")
    message(FATAL_ERROR
        "Bee2 submodule is missing. Run: git submodule update --init --recursive")
endif()

# Bee2 uses option() for these settings. Normal variables are inherited
# by its subdirectory without overwriting the parent project's cache.
set(BUILD_SHARED_LIBS OFF)
set(BUILD_CMD OFF)
set(BUILD_TESTS OFF)
set(BUILD_DOC OFF)
set(INSTALL_HEADERS OFF)
set(BUILD_PIC ON)
add_subdirectory(bee2 EXCLUDE_FROM_ALL)

# ---- Platform compatibility ----------------------------------------
# Provide symbols missing from the target toolchain (e.g. explicit_bzero
# on Windows/MinGW). We build them as a separate OBJECT library and
# attach them to the provider module.
if(WIN32)
    add_library(bee2_compat OBJECT src/compat.c)
endif()

# ---- OpenSSL provider shared module --------------------------------
add_library(bee2_provider MODULE
    src/provider.c
    src/provider_util.c
    src/belt_cipher.c
    src/belt_digest.c
    src/belt_mac.c
    src/belt_pbkdf.c
    src/hmac_mac.c
    src/bash_digest.c
    src/belt_aead.c
    src/belt_kwp.c
    src/belt_sde.c
    src/bash_prgae.c
    src/brng_rand.c
    src/bign_common.c
    src/bign_keymgmt.c
    src/bign_keyexchange.c
    src/bign_signature.c
    src/bign_keytransport.c
    src/bign_keycodec.c
    src/bign_asn1.c
    src/bign_stb_pbes2.c
    src/bign_decoder.c
)

target_include_directories(bee2_provider PRIVATE
    src
    ${OPENSSL_INCLUDE_DIR}
)
target_include_directories(bee2_provider SYSTEM PRIVATE bee2/include)

target_compile_definitions(bee2_provider PRIVATE
    BEE2_PROVIDER_VERSION="${PROJECT_VERSION}"
)

# Warnings in the provider are errors. Third-party Bee2 sources keep their
# own warning policy rather than inheriting a blanket -Werror flag.
if(CMAKE_C_COMPILER_ID MATCHES "GNU|Clang")
    target_compile_options(bee2_provider PRIVATE -Wall -Wextra -Werror)
endif()

include(CheckCCompilerFlag)
check_c_compiler_flag("-ffile-prefix-map=/old=." BEE2_HAS_FILE_PREFIX_MAP)
if(BEE2_HAS_FILE_PREFIX_MAP)
    # OpenSSL errors embed __FILE__; keep source locations without recording
    # the checkout directory in the distributed module.
    foreach(target IN ITEMS bee2_provider bee2_static bee2_compat)
        if(TARGET ${target})
            target_compile_options(${target} PRIVATE
                "-ffile-prefix-map=${CMAKE_CURRENT_SOURCE_DIR}=.")
        endif()
    endforeach()
endif()

target_link_libraries(bee2_provider PRIVATE
    bee2_static
    $<$<BOOL:${WIN32}>:bee2_compat>
    # OpenSSL providers are loaded by libcrypto at runtime.
    # On Linux the OSSL_PARAM_* symbols resolve via the already-loaded
    # libcrypto; on Windows a DLL requires explicit linkage.
    OpenSSL::Crypto
)

# Do not re-export implementation symbols from the statically linked Bee2
# archive (including Bee2's own prngSTB* API).  The provider module exposes
# only its entry point and symbols compiled as part of the provider itself.
if(UNIX AND NOT APPLE)
    target_link_options(bee2_provider PRIVATE "-Wl,--exclude-libs,ALL")
endif()

# No "lib" prefix on any platform; keeps the filename predictable.
set_target_properties(bee2_provider PROPERTIES
    PREFIX ""
    C_STANDARD 11
    C_STANDARD_REQUIRED YES
    C_EXTENSIONS NO
    C_VISIBILITY_PRESET hidden
    VISIBILITY_INLINES_HIDDEN YES
)

# ---- Tests ----------------------------------------------------------

option(BEE2_PROVIDER_BUILD_TESTS "Build the provider test suite" OFF)
option(BEE2_PROVIDER_ENABLE_COVERAGE "Instrument provider source for line/branch coverage" OFF)

if(BEE2_PROVIDER_ENABLE_COVERAGE)
    if(NOT CMAKE_C_COMPILER_ID STREQUAL "GNU")
        message(FATAL_ERROR "Coverage instrumentation currently requires GCC/gcov")
    endif()
    if(NOT BEE2_PROVIDER_BUILD_TESTS)
        message(FATAL_ERROR "Coverage requires BEE2_PROVIDER_BUILD_TESTS=ON")
    endif()
    target_compile_options(bee2_provider PRIVATE --coverage -fprofile-update=atomic -O0 -g)
    target_link_options(bee2_provider PRIVATE --coverage)
endif()

if(BEE2_PROVIDER_BUILD_TESTS)
    if(NOT EXISTS "${CMAKE_CURRENT_SOURCE_DIR}/tests/CMakeLists.txt")
        message(FATAL_ERROR
            "Test sources are missing; use the complete GitHub source tree")
    endif()
    enable_testing()
    add_subdirectory(tests)
    if(BEE2_HAS_FILE_PREFIX_MAP)
        add_test(NAME bee2_module_no_absolute_source_path
            COMMAND ${CMAKE_COMMAND}
                "-DMODULE=$<TARGET_FILE:bee2_provider>"
                "-DSOURCE_ROOT=${CMAKE_CURRENT_SOURCE_DIR}"
                -P "${CMAKE_CURRENT_SOURCE_DIR}/tests/check_module_source_path.cmake")
        set_tests_properties(bee2_module_no_absolute_source_path PROPERTIES LABELS "packaging")
    endif()
endif()

# ---- Install -------------------------------------------------------

set(BEE2_PROVIDER_INSTALL_DIR "${CMAKE_INSTALL_LIBDIR}/ossl-modules"
    CACHE STRING "Installation directory for the OpenSSL provider module")

install(TARGETS bee2_provider
    LIBRARY DESTINATION "${BEE2_PROVIDER_INSTALL_DIR}" COMPONENT Runtime
    RUNTIME DESTINATION "${BEE2_PROVIDER_INSTALL_DIR}" COMPONENT Runtime
)

install(FILES LICENSE README.md CHANGELOG.md SECURITY.md THIRD_PARTY_NOTICES.md
    DESTINATION "${CMAKE_INSTALL_DOCDIR}"
    COMPONENT Runtime
)

install(DIRECTORY docs/
    DESTINATION "${CMAKE_INSTALL_DOCDIR}/docs"
    COMPONENT Runtime
)

install(FILES bee2/LICENSE.txt
    DESTINATION "${CMAKE_INSTALL_DOCDIR}"
    RENAME LICENSE.bee2.txt
    COMPONENT Runtime
)

set(CPACK_PACKAGE_NAME "bee2-provider")
set(CPACK_PACKAGE_VENDOR "Bee2 provider contributors")
set(CPACK_PACKAGE_VERSION "${PROJECT_VERSION}")
set(CPACK_PACKAGE_CHECKSUM SHA256)
set(CPACK_RESOURCE_FILE_LICENSE "${CMAKE_CURRENT_SOURCE_DIR}/LICENSE")
set(CPACK_GENERATOR TGZ)
set(CPACK_ARCHIVE_COMPONENT_INSTALL ON)
set(CPACK_COMPONENTS_ALL Runtime)
include(CPack)
