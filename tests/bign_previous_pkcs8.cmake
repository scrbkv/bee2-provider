foreach(required OPENSSL_EXECUTABLE PROVIDER_PATH WORK_DIRECTORY)
    if(NOT DEFINED ${required})
        message(FATAL_ERROR "Missing ${required}")
    endif()
endforeach()

file(MAKE_DIRECTORY "${WORK_DIRECTORY}")
set(fixture "${CMAKE_CURRENT_LIST_DIR}/fixtures/bign-pkcs8")
set(provider -provider-path "${PROVIDER_PATH}" -provider default -provider bee2_provider)

include("${CMAKE_CURRENT_LIST_DIR}/openssl_cli_test.cmake")

foreach(bits IN ITEMS 256 384 512)
    foreach(cipher IN ITEMS belt-kwp256 aes-256-cbc)
        set(name "bign-${bits}-${cipher}")
        set(der "${WORK_DIRECTORY}/${name}.pkcs8.der")
        # Preserve the previous build's encrypted bytes; don't decode/re-encode the key.
        openssl_ok(asn1parse -inform PEM -in "${fixture}/${name}.pem" -noout -out "${der}")

        foreach(format IN ITEMS PEM DER)
            if(format STREQUAL "PEM")
                set(input "${fixture}/${name}.pem")
            else()
                set(input "${der}")
            endif()
            # Comparing the PEM representation directly to the historical file ensures
            # that the expected key does not rely on the current provider's decoder.
            set(actual_pem "${WORK_DIRECTORY}/${name}.${format}.spki.pem")
            openssl_ok(pkey ${provider} -inform "${format}" -in "${input}"
                       -passin pass:bee2-test-fixture -pubout -out "${actual_pem}")
            file(STRINGS "${fixture}/${name}.spki.pem" expected_lines)
            file(STRINGS "${actual_pem}" actual_lines)
            if(NOT expected_lines STREQUAL actual_lines)
                message(FATAL_ERROR "${name} ${format}: public key differs from the original SPKI")
            endif()
            openssl_fail(1 "Could not read (private )?key|Could not find (or decode )?private key of key from|bad decrypt" pkey ${provider}
                -inform "${format}" -in "${input}"
                -passin pass:wrong-fixture-password -pubout)
        endforeach()
    endforeach()
endforeach()

# Published Annex E.5 protected scalar, compared with the Annex G.1 Q.
set(e5_pem "${fixture}/annex-e5.pem")
set(e5_der "${WORK_DIRECTORY}/annex-e5.der")
openssl_ok(asn1parse -inform PEM -in "${e5_pem}" -noout -out "${e5_der}")
file(STRINGS "${fixture}/annex-e5.spki.pem" expected_lines)
foreach(format IN ITEMS PEM DER)
    string(TOLOWER "${format}" suffix)
    set(actual "${WORK_DIRECTORY}/annex-e5.${suffix}.spki.pem")
    openssl_ok(pkey ${provider} -inform "${format}" -in "${e5_${suffix}}"
               -passin pass:B194BAC80A08F53B -pubout -out "${actual}")
    file(STRINGS "${actual}" actual_lines)
    if(NOT expected_lines STREQUAL actual_lines)
        message(FATAL_ERROR "Annex E.5 ${format}: public key differs from Annex G.1")
    endif()
endforeach()

# Keep the envelope, parameters and password intact; change only ciphertext.
openssl_fail(1 "Could not read (private )?key|Could not find (or decode )?private key of key from|bad decrypt" pkey ${provider}
    -in "${fixture}/annex-e5.changed.pem" -passin pass:B194BAC80A08F53B -pubout)
