#!/usr/bin/env bash
# Certificates a strict verifier takes. Python 3.13 and later verify with VERIFY_X509_STRICT, and refuse a CA without
# keyUsage ("CA cert does not include key usage extension") as OpenSSL's -x509_strict does; the tests' certificates
# were made with openssl's defaults, which give a self-signed certificate basicConstraints and nothing else.
#
# So `openssl` in a test is this function: what a test mints is given what it lacks, and every other use goes to the
# program as it is.
#
#   req -x509 ...     a self-signed certificate: basicConstraints critical CA:true, keyUsage critical keyCertSign,
#                     cRLSign and digitalSignature (keyEncipherment for RSA), since a test may serve it as well as trust
#                     it; with a subjectAltName also extendedKeyUsage serverAuth, clientAuth
#   x509 -req ...     a certificate a CA signs: what its -extfile does not say, added -- for a leaf basicConstraints
#                     CA:false, keyUsage critical digitalSignature (and keyEncipherment for RSA), extendedKeyUsage
#                     serverAuth, clientAuth; for one its extfile makes a CA, keyUsage critical keyCertSign, cRLSign --
#                     and the key identifiers both ways
#
# An extension a test gives itself (-addext, its extfile) is kept as it gave it; a signing that names -extensions is
# left alone, its section the test's whole say.

openssl() {
    local args=("$@")
    if [ "${1:-}" = req ] && [[ " $* " == *" -x509 "* ]]; then
        local have=" $* " rsa=0
        [[ "$have" == *"rsa:"* ]] && rsa=1
        [[ "$have" == *"-key "* ]] && command openssl pkey -in "$(sed -n 's/.* -key \([^ ]*\).*/\1/p' <<<"$have")" -noout -text 2>/dev/null | grep -q 'RSA' && rsa=1
        if [[ "$have" != *"basicConstraints"* ]]; then args+=(-addext "basicConstraints=critical,CA:true"); fi
        if [[ "$have" != *"keyUsage"* ]]; then
            args+=(-addext "keyUsage=critical,digitalSignature,keyCertSign,cRLSign$([ $rsa = 1 ] && echo ,keyEncipherment)")
        fi
        if [[ "$have" == *"subjectAltName"* && "$have" != *"extendedKeyUsage"* ]]; then
            args+=(-addext "extendedKeyUsage=serverAuth,clientAuth")
        fi
        command openssl "${args[@]}"
        return
    fi
    if [ "${1:-}" = x509 ] && [[ " $* " == *" -req "* ]] && [[ " $* " != *" -extensions "* ]]; then
        local i ext="" csr="" signkey=0
        for ((i = 0; i < ${#args[@]}; i++)); do
            case "${args[$i]}" in
                -extfile) ext="${args[$((i + 1))]}" ;;
                -in) csr="${args[$((i + 1))]}" ;;
                -signkey) signkey=1 ;;
            esac
        done
        local merged
        merged=$(mktemp "${SOCKETLEY_TMPD:-/tmp}/certext.XXXXXX")
        [ -n "$ext" ] && [ -f "$ext" ] && cat "$ext" > "$merged"
        local said
        said=$(cat "$merged")
        local ca=0 rsa=0
        grep -qiE 'basicConstraints *= *(critical *, *)?CA *: *true' <<<"$said" && ca=1
        [ -n "$csr" ] && command openssl req -in "$csr" -noout -text 2>/dev/null | grep -q 'rsaEncryption' && rsa=1
        grep -qi '^ *basicConstraints' <<<"$said" || echo "basicConstraints=CA:false" >> "$merged"
        if ! grep -qiE '^ *keyUsage' <<<"$said"; then
            if [ $ca = 1 ]; then echo "keyUsage=critical,keyCertSign,cRLSign" >> "$merged"
            else echo "keyUsage=critical,digitalSignature$([ $rsa = 1 ] && echo ,keyEncipherment)" >> "$merged"; fi
        fi
        if [ $ca = 0 ] && ! grep -qi '^ *extendedKeyUsage' <<<"$said"; then
            echo "extendedKeyUsage=serverAuth,clientAuth" >> "$merged"
        fi
        grep -qi '^ *subjectKeyIdentifier' <<<"$said" || echo "subjectKeyIdentifier=hash" >> "$merged"
        # A certificate signed with its own key (-signkey) has no other authority to name.
        if [ $signkey = 0 ] && ! grep -qi '^ *authorityKeyIdentifier' <<<"$said"; then
            echo "authorityKeyIdentifier=keyid,issuer" >> "$merged"
        fi
        if [ -n "$ext" ]; then
            for ((i = 0; i < ${#args[@]}; i++)); do [ "${args[$i]}" = -extfile ] && args[$((i + 1))]="$merged"; done
        else
            args+=(-extfile "$merged")
        fi
        command openssl "${args[@]}"
        local rc=$?
        rm -f "$merged"
        return $rc
    fi
    command openssl "$@"
}
