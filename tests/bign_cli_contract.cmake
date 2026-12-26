# BIGN command-line integration without a Python dependency.
foreach(required OPENSSL_EXECUTABLE PROVIDER_PATH WORK_DIRECTORY CASE)
    if(NOT DEFINED ${required})
        message(FATAL_ERROR "Missing ${required}")
    endif()
endforeach()
file(MAKE_DIRECTORY "${WORK_DIRECTORY}")

set(prov -provider-path "${PROVIDER_PATH}" -provider default
    -provider bee2_provider)

include("${CMAKE_CURRENT_LIST_DIR}/openssl_cli_test.cmake")

function(identical a b)
    file(SHA256 "${a}" sha_a)
    file(SHA256 "${b}" sha_b)
    if(NOT sha_a STREQUAL sha_b)
        message(FATAL_ERROR "BIGN encoding changed between ${a} and ${b}")
    endif()
endfunction()

if(CASE STREQUAL "options")
    foreach(bits 256 384 512)
        openssl_ok(genpkey ${prov} -algorithm "bign-${bits}"
            -out "${WORK_DIRECTORY}/bign-${bits}.pem")
    endforeach()
    set(named "${WORK_DIRECTORY}/bign-256.pem")
    set(explicit "${WORK_DIRECTORY}/bign-256-explicit.pem")
    openssl_ok(genpkey ${prov} -algorithm bign-256
        -pkeyopt encoding:explicit -pkeyopt enc_params:cofactor
        -out "${explicit}")
    openssl_ok(asn1parse -in "${explicit}" -inform PEM -i)
    string(FIND "${OPENSSL_STDOUT}" "1.2.112.0.2.0.34.101.45.4.1" field_oid)
    string(FIND "${OPENSSL_STDOUT}" "INTEGER           :01" cofactor)
    if(field_oid EQUAL -1 OR cofactor EQUAL -1)
        message(FATAL_ERROR "Explicit BIGN field OID or cofactor missing")
    endif()
    file(SIZE "${explicit}" explicit_size)
    file(SIZE "${named}" named_size)
    if(NOT explicit_size GREATER named_size)
        message(FATAL_ERROR "Explicit curve parameters are not larger")
    endif()
    openssl_fail(1 "Error initializing bign context|Error generating|Error setting|key generation failed" genpkey ${prov} -algorithm bign)
    openssl_fail(1 "Error setting|Error generating|parameter error" genpkey ${prov} -algorithm bign-256
        -pkeyopt group:bign-384 -out "${WORK_DIRECTORY}/invalid.pem")
elseif(CASE STREQUAL "bake")
    foreach(bits 256 384 512)
        set(prefix "${WORK_DIRECTORY}/bign-${bits}")
        foreach(role alice bob)
            openssl_ok(genpkey ${prov} -algorithm "bign-${bits}"
                -out "${prefix}.${role}.pem")
            openssl_ok(pkey ${prov} -in "${prefix}.${role}.pem" -pubout
                -out "${prefix}.${role}.pub.pem")
        endforeach()
        # Control: the identical CLI keys must also work without a KDF.
        foreach(role alice bob)
            if(role STREQUAL "alice")
                set(peer bob)
            else()
                set(peer alice)
            endif()
            openssl_ok(pkeyutl ${prov} -derive -inkey "${prefix}.${role}.pem"
                -peerkey "${prefix}.${peer}.pub.pem" -out "${prefix}.${role}.raw")
            file(SIZE "${prefix}.${role}.raw" size)
            math(EXPR point_size "${bits} / 4")
            if(NOT size EQUAL point_size)
                message(FATAL_ERROR "Wrong raw point size for BIGN-${bits}")
            endif()
        endforeach()
        identical("${prefix}.alice.raw" "${prefix}.bob.raw")
        foreach(number IN ITEMS 7 8)
            foreach(role alice bob)
                if(role STREQUAL "alice")
                    set(peer bob)
                else()
                    set(peer alice)
                endif()
                set(out "${prefix}.${role}.${number}.bin")
                openssl_ok(pkeyutl ${prov} -derive -inkey "${prefix}.${role}.pem"
                    -peerkey "${prefix}.${peer}.pub.pem"
                    -pkeyopt kdf-type:bake-kdf -pkeyopt kdf-outlen:32
                    -pkeyopt "kdf-num:${number}" -out "${out}")
                file(SIZE "${out}" size)
                if(NOT size EQUAL 32)
                    message(FATAL_ERROR "Wrong BAKE-KDF output size for BIGN-${bits}")
                endif()
            endforeach()
            identical("${prefix}.alice.${number}.bin" "${prefix}.bob.${number}.bin")
        endforeach()
        file(SHA256 "${prefix}.alice.7.bin" k7)
        file(SHA256 "${prefix}.alice.8.bin" k8)
        if(k7 STREQUAL k8)
            message(FATAL_ERROR "BAKE-KDF ignored kdf-num for BIGN-${bits}")
        endif()
    endforeach()
elseif(CASE STREQUAL "roundtrip")
    foreach(bits 256 384 512)
        set(prefix "${WORK_DIRECTORY}/bign-${bits}")
        set(key_pem "${prefix}.key.pem")
        set(key_der "${prefix}.key.der")
        set(key_reencoded "${prefix}.reencoded.pem")
        set(key_roundtrip "${prefix}.roundtrip.der")
        set(pub_der "${prefix}.pub.der")
        set(pub_pem "${prefix}.pub.pem")
        set(pub_roundtrip "${prefix}.pub.roundtrip.der")
        set(pub_again "${prefix}.pub.again.der")

        openssl_ok(genpkey ${prov} -algorithm "bign-${bits}" -out "${key_pem}")
        openssl_ok(pkey ${prov} -in "${key_pem}" -outform DER -out "${key_der}")
        openssl_ok(pkey ${prov} -inform DER -in "${key_der}"
            -outform PEM -out "${key_reencoded}")
        openssl_ok(pkey ${prov} -in "${key_reencoded}"
            -outform DER -out "${key_roundtrip}")
        identical("${key_der}" "${key_roundtrip}")

        openssl_ok(pkey ${prov} -in "${key_pem}" -pubout
            -outform DER -out "${pub_der}")
        openssl_ok(pkey ${prov} -pubin -inform DER -in "${pub_der}"
            -pubout -outform PEM -out "${pub_pem}")
        openssl_ok(pkey ${prov} -pubin -in "${pub_pem}"
            -pubout -outform DER -out "${pub_roundtrip}")
        openssl_ok(pkey ${prov} -in "${key_reencoded}" -pubout
            -outform DER -out "${pub_again}")
        identical("${pub_der}" "${pub_roundtrip}")
        identical("${pub_der}" "${pub_again}")

        set(explicit_pem "${prefix}.explicit.pem")
        set(explicit_der "${prefix}.explicit.der")
        set(explicit_roundtrip "${prefix}.explicit.roundtrip.pem")
        set(explicit_reencoded_der "${prefix}.explicit.reencoded.der")
        openssl_ok(genpkey ${prov} -algorithm "bign-${bits}"
            -pkeyopt encoding:explicit -pkeyopt enc_params:cofactor
            -out "${explicit_pem}")
        openssl_ok(pkey ${prov} -in "${explicit_pem}"
            -outform DER -out "${explicit_der}")
        openssl_ok(pkey ${prov} -inform DER -in "${explicit_der}"
            -out "${explicit_roundtrip}")
        openssl_ok(pkey ${prov} -in "${explicit_roundtrip}"
            -outform DER -out "${explicit_reencoded_der}")
        identical("${explicit_der}" "${explicit_reencoded_der}")

        foreach(key_path IN ITEMS "${key_pem}" "${key_der}" "${explicit_pem}"
                "${explicit_der}" "${pub_pem}" "${pub_der}")
            if(key_path STREQUAL pub_pem OR key_path STREQUAL pub_der)
                set(expected "-----BEGIN PUBLIC KEY-----")
            else()
                set(expected "-----BEGIN PRIVATE KEY-----")
            endif()
            foreach(uri IN ITEMS "file:${key_path}" "${key_path}")
                openssl_ok(storeutl ${prov} "${uri}")
                string(FIND "${OPENSSL_STDOUT}" "${expected}" marker)
                string(FIND "${OPENSSL_STDOUT}" "Total found: 1" count)
                if(marker EQUAL -1 OR count EQUAL -1)
                    message(FATAL_ERROR "OpenSSL STORE could not load ${uri}")
                endif()
            endforeach()
        endforeach()
    endforeach()
elseif(CASE STREQUAL "signatures")
    foreach(profile IN ITEMS "256;belt-hash" "256;bash256" "384;bash384" "512;bash512")
        list(GET profile 0 bits)
        list(GET profile 1 digest)
        set(prefix "${WORK_DIRECTORY}/${digest}")
        openssl_ok(genpkey ${prov} -algorithm "bign-${bits}" -out "${prefix}.key")
        openssl_ok(req ${prov} -new "-${digest}" -subj "/CN=BIGN ${digest}"
            -key "${prefix}.key" -out "${prefix}.csr")
        openssl_ok(req ${prov} -verify -in "${prefix}.csr" -noout)
        openssl_ok(req ${prov} -new -x509 "-${digest}" -subj "/CN=BIGN ${digest}"
            -key "${prefix}.key" -out "${prefix}.crt")
        openssl_ok(verify ${prov} -check_ss_sig -CAfile "${prefix}.crt" "${prefix}.crt")
    endforeach()
    # Exercise issuance and trust, not just self-signature verification.
    set(pki "${WORK_DIRECTORY}/pki")
    file(MAKE_DIRECTORY "${pki}")
    file(WRITE "${pki}/extensions.cnf" [=[
[req]
distinguished_name = req_dn
[req_dn]
commonName = Common Name
[root_ca]
basicConstraints = critical,CA:TRUE,pathlen:1
keyUsage = critical,keyCertSign,cRLSign
subjectKeyIdentifier = hash
[issuing_ca]
basicConstraints = critical,CA:TRUE,pathlen:0
keyUsage = critical,keyCertSign,cRLSign
subjectKeyIdentifier = hash
authorityKeyIdentifier = keyid:always
[server_leaf]
basicConstraints = critical,CA:FALSE
keyUsage = critical,digitalSignature
extendedKeyUsage = serverAuth
subjectKeyIdentifier = hash
authorityKeyIdentifier = keyid:always
subjectAltName = DNS:bee2.example.invalid
]=])
    foreach(role IN ITEMS root wrong-root issuing leaf)
        openssl_ok(genpkey ${prov} -algorithm bign-256 -out "${pki}/${role}.key")
    endforeach()
    foreach(role IN ITEMS root wrong-root)
        openssl_ok(req ${prov} -new -x509 -belt-hash -days 2 -set_serial 1
            -config "${pki}/extensions.cnf" -extensions root_ca
            -subj "/CN=Bee2 test ${role}" -key "${pki}/${role}.key" -out "${pki}/${role}.crt")
    endforeach()
    openssl_ok(req ${prov} -new -belt-hash -subj "/CN=Bee2 test issuing CA"
        -key "${pki}/issuing.key" -out "${pki}/issuing.csr")
    openssl_ok(x509 ${prov} -req -belt-hash -days 2 -set_serial 2
        -in "${pki}/issuing.csr" -CA "${pki}/root.crt" -CAkey "${pki}/root.key"
        -extfile "${pki}/extensions.cnf" -extensions issuing_ca -out "${pki}/issuing.crt")
    openssl_ok(req ${prov} -new -belt-hash -subj "/CN=bee2.example.invalid"
        -key "${pki}/leaf.key" -out "${pki}/leaf.csr")
    openssl_ok(x509 ${prov} -req -belt-hash -days 2 -set_serial 3
        -in "${pki}/leaf.csr" -CA "${pki}/issuing.crt" -CAkey "${pki}/issuing.key"
        -extfile "${pki}/extensions.cnf" -extensions server_leaf -out "${pki}/leaf.crt")
    set(verify_args ${prov} -x509_strict -check_ss_sig -purpose sslserver
        -verify_hostname bee2.example.invalid)
    openssl_ok(verify ${verify_args} -trusted "${pki}/root.crt"
        -untrusted "${pki}/issuing.crt" "${pki}/leaf.crt")
    openssl_fail(2 "error 20 at|unable to get local issuer certificate" verify ${verify_args} -trusted "${pki}/wrong-root.crt"
        -untrusted "${pki}/issuing.crt" "${pki}/leaf.crt")
    openssl_fail(2 "error 20 at|unable to get local issuer certificate" verify ${verify_args} -trusted "${pki}/root.crt" "${pki}/leaf.crt")
else()
    message(FATAL_ERROR "Unsupported BIGN test case: ${CASE}")
endif()
