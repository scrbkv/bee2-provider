# Run OpenSSL itself, rather than a wrapper whose startup status can mask
# a missing executable or loader failure. Keep the tests independent of
# the host configuration and match the operation-specific diagnostic.
if(WIN32)
    set(ENV{OPENSSL_CONF} "NUL")
else()
    set(ENV{OPENSSL_CONF} "/dev/null")
endif()

function(openssl_ok)
    execute_process(COMMAND "${OPENSSL_EXECUTABLE}" ${ARGN}
        RESULT_VARIABLE result OUTPUT_VARIABLE out ERROR_VARIABLE err)
    if(NOT result STREQUAL "0")
        message(FATAL_ERROR "openssl ${ARGN}: ${result}\n${out}\n${err}")
    endif()
    set(OPENSSL_STDOUT "${out}" PARENT_SCOPE)
endfunction()

function(openssl_fail expected_exit diagnostic)
    execute_process(COMMAND "${OPENSSL_EXECUTABLE}" ${ARGN}
        RESULT_VARIABLE result OUTPUT_VARIABLE out ERROR_VARIABLE err)
    if(NOT result STREQUAL expected_exit OR NOT "${out}\n${err}" MATCHES "${diagnostic}")
        message(FATAL_ERROR
            "Expected openssl ${ARGN} to reject with exit ${expected_exit} and '${diagnostic}', got ${result}\n${out}\n${err}")
    endif()
endfunction()
