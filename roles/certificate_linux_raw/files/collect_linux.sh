#!/usr/bin/env bash
set -uo pipefail
export LC_ALL=C
export LANG=C
umask 077

CONFIG="$(printf '%s' "${CERT_INV_CONFIG_B64:-}" | base64 -d 2>/dev/null || true)"
config_value() {
    printf '%s\n' "$CONFIG" | sed -n "s/^$1=//p" | tail -1
}

COLLECT_APACHE="$(config_value APACHE)"
COLLECT_NGINX="$(config_value NGINX)"
COLLECT_TOMCAT="$(config_value TOMCAT)"
COLLECT_JAVA="$(config_value JAVA)"
MAX_FILES="$(config_value MAX_FILES)"
MAX_RESULTS="$(config_value MAX_RESULTS)"
CONFIG_ROOTS="$(config_value CONFIG_ROOTS)"
KEYSTORE_ROOTS="$(config_value KEYSTORE_ROOTS)"
MAX_FILES="${MAX_FILES:-20000}"
MAX_RESULTS="${MAX_RESULTS:-5000}"

json_escape() {
    awk 'BEGIN { ORS="" }
    {
        gsub(/\\/, "\\\\")
        gsub(/\"/, "\\\"")
        gsub(/\t/, "\\t")
        gsub(/\r/, "\\r")
        if (NR > 1) printf "\\n"
        printf "%s", $0
    }'
}

json_string() {
    printf '"'
    printf '%s' "$1" | json_escape
    printf '"'
}

emit_dependency_error() {
    local missing="$1"
    printf '{"schema_version":"1.2","collected_at":%s,"hostname":%s,"os":"Linux","collectors":[],"metrics":{"files_examined":0,"result_limit_reached":false},"certificates":[],"bindings":[],"keystores":[],"findings":[],"errors":[{"collector":"DEPENDENCIES","message":%s}]}\n' \
        "$(json_string "$(date -u +%Y-%m-%dT%H:%M:%SZ 2>/dev/null || printf unknown)")" \
        "$(json_string "$(hostname -f 2>/dev/null || hostname 2>/dev/null || printf unknown)")" \
        "$(json_string "Missing required command: $missing")"
}

for command_name in bash base64 find awk sed grep openssl mktemp; do
    if ! command -v "$command_name" >/dev/null 2>&1; then
        emit_dependency_error "$command_name"
        exit 0
    fi
done

CERT_FILE="$(mktemp)"
BINDING_FILE="$(mktemp)"
KEYSTORE_FILE="$(mktemp)"
FINDING_FILE="$(mktemp)"
ERROR_FILE="$(mktemp)"
trap 'rm -f "$CERT_FILE" "$BINDING_FILE" "$KEYSTORE_FILE" "$FINDING_FILE" "$ERROR_FILE"' EXIT

FILES_EXAMINED=0
RESULT_COUNT=0
RESULT_LIMIT_REACHED=false
FILE_LIMIT_REACHED=false

append_json() {
    local destination="$1"
    local value="$2"
    if [ -s "$destination" ]; then
        printf ',' >> "$destination"
    fi
    printf '%s' "$value" >> "$destination"
}

may_add_result() {
    if [ "$RESULT_COUNT" -ge "$MAX_RESULTS" ]; then
        RESULT_LIMIT_REACHED=true
        return 1
    fi
    RESULT_COUNT=$((RESULT_COUNT + 1))
    return 0
}

parse_certificate() {
    local path="$1"
    local output subject issuer serial fingerprint not_before not_after

    output="$(openssl x509 -in "$path" -noout -subject -issuer -serial \
        -fingerprint -sha256 -startdate -enddate -nameopt RFC2253 2>/dev/null)" || return 1

    subject="$(printf '%s\n' "$output" | sed -n 's/^subject=//p' | head -1)"
    issuer="$(printf '%s\n' "$output" | sed -n 's/^issuer=//p' | head -1)"
    serial="$(printf '%s\n' "$output" | sed -n 's/^serial=//p' | head -1)"
    fingerprint="$(printf '%s\n' "$output" | sed -n 's/^.*Fingerprint=//p' | tr -d ':' | head -1)"
    not_before="$(printf '%s\n' "$output" | sed -n 's/^notBefore=//p' | head -1)"
    not_after="$(printf '%s\n' "$output" | sed -n 's/^notAfter=//p' | head -1)"

    if may_add_result; then
        append_json "$CERT_FILE" "{\"source_type\":\"LINUX_X509_FILE\",\"source_path\":$(json_string "$path"),\"subject\":$(json_string "$subject"),\"issuer\":$(json_string "$issuer"),\"serial_number\":$(json_string "$serial"),\"fingerprint_sha256\":$(json_string "$fingerprint"),\"valid_from_raw\":$(json_string "$not_before"),\"valid_until_raw\":$(json_string "$not_after")}" 
    fi

    printf '%s' "$fingerprint"
}

strip_quotes() {
    local value="$1"
    value="${value#\"}"
    value="${value%\"}"
    value="${value#\'}"
    value="${value%\'}"
    printf '%s' "$value"
}

scan_web_configuration() {
    local root path line clean line_number server_name listen_value virtual_host
    local directive reference fingerprint status
    IFS=':' read -r -a root_array <<< "$CONFIG_ROOTS"

    for root in "${root_array[@]}"; do
        [ -d "$root" ] || continue

        while IFS= read -r -d '' path; do
            FILES_EXAMINED=$((FILES_EXAMINED + 1))
            if [ "$FILES_EXAMINED" -gt "$MAX_FILES" ]; then
                FILE_LIMIT_REACHED=true
                return
            fi

            line_number=0
            server_name=''
            listen_value=''
            virtual_host=''

            while IFS= read -r line || [ -n "$line" ]; do
                line_number=$((line_number + 1))
                clean="${line%%#*}"

                if [ "$COLLECT_NGINX" = true ]; then
                    if [[ "$clean" =~ server_name[[:space:]]+([^\;]+) ]]; then
                        server_name="${BASH_REMATCH[1]}"
                    fi
                    if [[ "$clean" =~ listen[[:space:]]+([^\;]+) ]]; then
                        listen_value="${BASH_REMATCH[1]}"
                    fi
                    if [[ "$clean" =~ (ssl_certificate|ssl_trusted_certificate|ssl_client_certificate)[[:space:]]+([^\;]+) ]]; then
                        directive="${BASH_REMATCH[1]}"
                        reference="$(strip_quotes "${BASH_REMATCH[2]}")"
                        fingerprint=''
                        status='PATH_NOT_PARSED'

                        if [[ "$reference" == *'$'* ]]; then
                            status='UNRESOLVED_VARIABLE'
                        elif [ -f "$reference" ]; then
                            fingerprint="$(parse_certificate "$reference" || true)"
                            [ -n "$fingerprint" ] && status='RESOLVED'
                        else
                            status='FILE_NOT_FOUND_OR_DENIED'
                        fi

                        if may_add_result; then
                            append_json "$BINDING_FILE" "{\"product\":\"NGINX\",\"config_file\":$(json_string "$path"),\"line\":$line_number,\"server_name\":$(json_string "$server_name"),\"listen\":$(json_string "$listen_value"),\"directive\":$(json_string "$directive"),\"certificate_path\":$(json_string "$reference"),\"certificate_fingerprint_sha256\":$(json_string "$fingerprint"),\"status\":$(json_string "$status")}" 
                        fi
                    fi
                fi

                if [ "$COLLECT_APACHE" = true ]; then
                    if [[ "$clean" =~ \<VirtualHost[[:space:]]+([^\>]+)\> ]]; then
                        virtual_host="${BASH_REMATCH[1]}"
                    fi
                    if [[ "$clean" =~ ^[[:space:]]*ServerName[[:space:]]+(.+) ]]; then
                        server_name="${BASH_REMATCH[1]}"
                    fi
                    if [[ "$clean" =~ ^[[:space:]]*(SSLCertificateFile|SSLCertificateChainFile|SSLCACertificateFile)[[:space:]]+(.+) ]]; then
                        directive="${BASH_REMATCH[1]}"
                        reference="${BASH_REMATCH[2]}"
                        reference="${reference%%[[:space:]]*}"
                        reference="$(strip_quotes "$reference")"
                        fingerprint=''
                        status='PATH_NOT_PARSED'

                        if [[ "$reference" == *'$'* ]]; then
                            status='UNRESOLVED_VARIABLE'
                        elif [ -f "$reference" ]; then
                            fingerprint="$(parse_certificate "$reference" || true)"
                            [ -n "$fingerprint" ] && status='RESOLVED'
                        else
                            status='FILE_NOT_FOUND_OR_DENIED'
                        fi

                        if may_add_result; then
                            append_json "$BINDING_FILE" "{\"product\":\"APACHE\",\"config_file\":$(json_string "$path"),\"line\":$line_number,\"virtual_host\":$(json_string "$virtual_host"),\"server_name\":$(json_string "$server_name"),\"directive\":$(json_string "$directive"),\"certificate_path\":$(json_string "$reference"),\"certificate_fingerprint_sha256\":$(json_string "$fingerprint"),\"status\":$(json_string "$status")}" 
                        fi
                    fi
                fi
            done < "$path"
        done < <(
            find "$root" -xdev -type f \
                \( -name '*.conf' -o -name 'httpd.conf' -o -name 'apache2.conf' -o -name 'nginx.conf' \) \
                -print0 2>/dev/null
        )
    done
}

attribute_value() {
    local block="$1"
    local attribute="$2"
    printf '%s' "$block" | sed -n "s/.*$attribute=\"\([^\"]*\)\".*/\\1/p"
}

scan_tomcat() {
    local root path block element port keystore_type keystore_path key_alias truststore_path
    IFS=':' read -r -a root_array <<< "$CONFIG_ROOTS"
    [ "$COLLECT_TOMCAT" = true ] || return

    for root in "${root_array[@]}"; do
        [ -d "$root" ] || continue

        while IFS= read -r -d '' path; do
            FILES_EXAMINED=$((FILES_EXAMINED + 1))
            if [ "$FILES_EXAMINED" -gt "$MAX_FILES" ]; then
                FILE_LIMIT_REACHED=true
                return
            fi

            while IFS= read -r block; do
                case "$block" in
                    '<Connector'*) element='CONNECTOR' ;;
                    '<Certificate'*) element='CERTIFICATE' ;;
                    *) continue ;;
                esac

                if [ "$element" = 'CONNECTOR' ] && \
                   [[ ! "$block" =~ SSLEnabled="true"|scheme="https" ]]; then
                    continue
                fi

                port="$(attribute_value "$block" port)"
                keystore_path="$(attribute_value "$block" keystoreFile)"
                [ -n "$keystore_path" ] || keystore_path="$(attribute_value "$block" certificateKeystoreFile)"
                keystore_type="$(attribute_value "$block" keystoreType)"
                [ -n "$keystore_type" ] || keystore_type="$(attribute_value "$block" certificateKeystoreType)"
                key_alias="$(attribute_value "$block" keyAlias)"
                [ -n "$key_alias" ] || key_alias="$(attribute_value "$block" certificateKeyAlias)"
                truststore_path="$(attribute_value "$block" truststoreFile)"

                if may_add_result; then
                    append_json "$BINDING_FILE" "{\"product\":\"TOMCAT\",\"element\":$(json_string "$element"),\"config_file\":$(json_string "$path"),\"port\":$(json_string "$port"),\"keystore_path\":$(json_string "$keystore_path"),\"keystore_type\":$(json_string "$keystore_type"),\"key_alias\":$(json_string "$key_alias"),\"truststore_path\":$(json_string "$truststore_path"),\"status\":\"CONFIGURED\"}" 
                fi
            done < <(
                tr '\n' ' ' < "$path" |
                    grep -oE '<Connector[^>]*>|<Certificate[^>]*>' || true
            )
        done < <(find "$root" -xdev -type f -name 'server.xml' -print0 2>/dev/null)
    done
}

scan_java_keystores() {
    local root path output aliases alias owner issuer serial valid fingerprint first
    IFS=':' read -r -a root_array <<< "$KEYSTORE_ROOTS"
    [ "$COLLECT_JAVA" = true ] || return

    if ! command -v keytool >/dev/null 2>&1; then
        append_json "$KEYSTORE_FILE" '{"status":"TOOL_MISSING","tool":"keytool"}'
        return
    fi

    for root in "${root_array[@]}"; do
        [ -d "$root" ] || continue

        while IFS= read -r -d '' path; do
            FILES_EXAMINED=$((FILES_EXAMINED + 1))
            if [ "$FILES_EXAMINED" -gt "$MAX_FILES" ]; then
                FILE_LIMIT_REACHED=true
                return
            fi

            output="$(keytool -J-Duser.language=en -J-Duser.country=US \
                -list -v -keystore "$path" -storepass '' 2>/dev/null)" || {
                if may_add_result; then
                    append_json "$KEYSTORE_FILE" "{\"path\":$(json_string "$path"),\"status\":\"LOCKED_OR_UNREADABLE\",\"credential_supplied\":false}"
                fi
                continue
            }

            aliases='['
            first=true
            alias=''
            owner=''
            issuer=''
            serial=''
            valid=''
            fingerprint=''

            flush_alias() {
                [ -n "$alias" ] || return
                if [ "$first" = false ]; then aliases+=','; fi
                first=false
                aliases+="{\"alias\":$(json_string "$alias"),\"subject\":$(json_string "$owner"),\"issuer\":$(json_string "$issuer"),\"serial_number\":$(json_string "$serial"),\"validity_raw\":$(json_string "$valid"),\"fingerprint_sha256\":$(json_string "$fingerprint")}" 
            }

            while IFS= read -r line; do
                case "$line" in
                    'Alias name:'*)
                        flush_alias
                        alias="${line#Alias name: }"
                        owner=''; issuer=''; serial=''; valid=''; fingerprint=''
                        ;;
                    'Owner:'*) owner="${line#Owner: }" ;;
                    'Issuer:'*) issuer="${line#Issuer: }" ;;
                    'Serial number:'*) serial="${line#Serial number: }" ;;
                    'Valid from:'*) valid="${line#Valid from: }" ;;
                    *'SHA256:'*)
                        fingerprint="${line#*SHA256: }"
                        fingerprint="${fingerprint//:/}"
                        ;;
                esac
            done <<< "$output"

            flush_alias
            aliases+=']'

            if may_add_result; then
                append_json "$KEYSTORE_FILE" "{\"path\":$(json_string "$path"),\"status\":\"PARSED\",\"credential_supplied\":false,\"aliases\":$aliases}"
            fi
        done < <(
            find "$root" -xdev -type f \
                \( -iname '*.jks' -o -iname '*.jceks' -o -iname '*.p12' \
                   -o -iname '*.pfx' -o -iname '*.keystore' -o -iname '*.truststore' \
                   -o -iname '*.bcfks' -o -name 'cacerts' -o -name 'keystore' \
                   -o -name 'truststore' \) -print0 2>/dev/null
        )
    done
}

scan_web_configuration
scan_tomcat
scan_java_keystores

if [ "$FILE_LIMIT_REACHED" = true ]; then
    append_json "$FINDING_FILE" "{\"severity\":\"WARNING\",\"code\":\"FILE_LIMIT_REACHED\",\"limit\":$MAX_FILES}"
fi
if [ "$RESULT_LIMIT_REACHED" = true ]; then
    append_json "$FINDING_FILE" "{\"severity\":\"WARNING\",\"code\":\"RESULT_LIMIT_REACHED\",\"limit\":$MAX_RESULTS}"
fi

printf '{"schema_version":"1.2","collected_at":%s,"hostname":%s,"os":"Linux","collectors":["APACHE","NGINX","TOMCAT","JAVA_KEYSTORES"],"metrics":{"files_examined":%d,"results_emitted":%d,"file_limit_reached":%s,"result_limit_reached":%s},"certificates":[%s],"bindings":[%s],"keystores":[%s],"findings":[%s],"errors":[%s]}\n' \
    "$(json_string "$(date -u +%Y-%m-%dT%H:%M:%SZ)")" \
    "$(json_string "$(hostname -f 2>/dev/null || hostname)")" \
    "$FILES_EXAMINED" "$RESULT_COUNT" "$FILE_LIMIT_REACHED" "$RESULT_LIMIT_REACHED" \
    "$(cat "$CERT_FILE")" "$(cat "$BINDING_FILE")" "$(cat "$KEYSTORE_FILE")" \
    "$(cat "$FINDING_FILE")" "$(cat "$ERROR_FILE")"
