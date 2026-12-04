#!/usr/bin/env bash
set -euo pipefail

config_file="revr.yaml"

if ! command -v cargo >/dev/null 2>&1 || ! command -v rustc >/dev/null 2>&1; then
    printf 'Rust and Cargo are required. Install the Rust toolchain with rustup: https://rustup.rs/\n' >&2
    exit 1
fi

printf 'Rust toolchain found:\n'
cargo --version
rustc --version

if [[ -e "$config_file" || -L "$config_file" ]]; then
    if [[ -L "$config_file" || ! -f "$config_file" ]]; then
        printf '%s exists and is not a regular file; refusing to overwrite it.\n' "$config_file" >&2
        exit 1
    fi

    read -r -p "$config_file already exists. Overwrite it? [y/N]: " answer
    case "$answer" in
        y|Y|yes|YES|Yes) ;;
        *) printf 'Leaving %s unchanged.\n' "$config_file"; exit 0 ;;
    esac
fi

if command -v just >/dev/null 2>&1; then
    printf 'Just is already installed: '
    just --version
else
    printf 'Installing Just with Cargo...\n'
    cargo install just
fi

valid_dns_name() {
    local value=$1
    local label
    local -a labels

    [[ ${#value} -le 253 ]] || return 1
    [[ "$value" != .* && "$value" != *. && "$value" != *..* ]] || return 1
    [[ "$value" =~ ^[A-Za-z0-9.-]+$ ]] || return 1

    IFS='.' read -r -a labels <<< "$value"
    for label in "${labels[@]}"; do
        [[ ${#label} -le 63 ]] || return 1
        [[ "$label" =~ ^[A-Za-z0-9]([A-Za-z0-9-]*[A-Za-z0-9])?$ ]] || return 1
    done
}

valid_ipv4() {
    local address=$1
    local octet
    local -a octets

    [[ "$address" =~ ^[0-9]{1,3}(\.[0-9]{1,3}){3}$ ]] || return 1
    IFS='.' read -r -a octets <<< "$address"
    for octet in "${octets[@]}"; do
        (( 10#$octet <= 255 )) || return 1
    done
}

yaml_quote() {
    local value=$1
    value=${value//\\/\\\\}
    value=${value//\"/\\\"}
    printf '"%s"' "$value"
}

valid_port() {
    [[ "$1" =~ ^[0-9]{1,5}$ ]] && (( 10#$1 > 0 && 10#$1 <= 65535 ))
}

prompt_port() {
    local prompt=$1
    local default=${2:-}
    local answer

    while true; do
        if [[ -n "$default" ]]; then
            read -r -p "$prompt [$default]: " answer
            answer=${answer:-$default}
        else
            read -r -p "$prompt: " answer
        fi

        if valid_port "$answer"; then
            REPLY=$((10#$answer))
            return
        fi
        printf 'Enter a port from 1 to 65535.\n' >&2
    done
}

declare -a service_names=()
declare -a service_ports=()
declare -a whitelist_result=()
declare -a http_whitelist=()
declare -a websocket_whitelist=()

is_service_name() {
    local candidate=$1
    local service
    for service in "${service_names[@]}"; do
        [[ "$candidate" == "$service" ]] && return 0
    done
    return 1
}

read_whitelist() {
    local prompt=$1
    local input
    local candidate
    local invalid
    local -a candidates

    while true; do
        read -r -p "$prompt (comma/space separated; blank for none): " input
        input=${input//,/ }
        candidates=()
        read -r -a candidates <<< "$input"
        whitelist_result=()
        invalid=0

        for candidate in "${candidates[@]}"; do
            candidate=$(printf '%s' "$candidate" | tr '[:upper:]' '[:lower:]')
            if ! is_service_name "$candidate"; then
                printf 'Not a configured service name: %s\n' "$candidate" >&2
                invalid=1
            else
                whitelist_result+=("$candidate")
            fi
        done

        if (( invalid == 0 )); then
            return
        fi
        printf 'Use only names from the configured services above.\n' >&2
    done
}

write_yaml_list() {
    local key=$1
    shift
    local value

    if (( $# == 0 )); then
        printf '  %s: []\n' "$key"
        return
    fi

    printf '  %s:\n' "$key"
    for value in "$@"; do
        printf '    - %s\n' "$(yaml_quote "$value")"
    done
}

while true; do
    read -r -p 'Local TLD without a leading dot [hub]: ' tld
    tld=${tld:-hub}
    tld=$(printf '%s' "$tld" | tr '[:upper:]' '[:lower:]')
    if valid_dns_name "$tld"; then
        break
    fi
    printf 'Invalid TLD: %s\n' "$tld" >&2
done

printf 'Enter one service per line as name:port or name=port (for example: books:13378 or music=4533). Press Enter on a blank line when finished.\n'
while IFS= read -r entry; do
    entry=${entry//$'\r'/}
    [[ -z "$entry" ]] && break

    if [[ "$entry" =~ ^[[:space:]]*([^:=[:space:]]+)[[:space:]]*[:=][[:space:]]*([0-9]+)[[:space:]]*$ ]]; then
        service=${BASH_REMATCH[1]}
        service_port=${BASH_REMATCH[2]}
    else
        printf 'Enter a service as name:port or name=port.\n' >&2
        continue
    fi

    service=$(printf '%s' "$service" | tr '[:upper:]' '[:lower:]')

    if ! valid_dns_name "$service"; then
        printf 'Invalid service name: %s\n' "$service" >&2
        continue
    fi

    if ! valid_port "$service_port"; then
        printf 'Invalid port for %s: enter a port from 1 to 65535.\n' "$service" >&2
        continue
    fi

    duplicate=0
    for existing in "${service_names[@]}"; do
        if [[ "$existing" == "$service" ]]; then
            duplicate=1
            break
        fi
    done
    if (( duplicate )); then
        printf 'Service name already entered: %s\n' "$service" >&2
        continue
    fi

    service_names+=("$service")
    service_ports+=("$((10#$service_port))")
done

if (( ${#service_names[@]} == 0 )); then
    printf 'At least one service name is required.\n' >&2
    exit 1
fi

read -r -p 'TLS certificate path [./certs/revr-server.crt]: ' tls_cert
tls_cert=${tls_cert:-./certs/revr-server.crt}
read -r -p 'TLS private key path [./certs/revr-server.key]: ' tls_key
tls_key=${tls_key:-./certs/revr-server.key}

ca_cert=
ca_key=
while true; do
    read -r -p 'CA certificate path for automatic SAN certificate refresh (blank to skip): ' ca_cert
    if [[ -z "$ca_cert" ]]; then
        break
    fi

    read -r -p 'Matching CA private key path: ' ca_key
    if [[ -n "$ca_key" ]]; then
        break
    fi
    printf 'A CA private key is required to sign the generated server certificate.\n' >&2
done

if [[ -n "$ca_cert" ]] && ! command -v openssl >/dev/null 2>&1; then
    printf 'OpenSSL is required for CA-backed certificate generation and config verification.\n' >&2
    exit 1
fi

while true; do
    read -r -p 'Listener IPv4 address [0.0.0.0]: ' listen_address
    listen_address=${listen_address:-0.0.0.0}
    if valid_ipv4 "$listen_address"; then
        break
    fi
    printf 'Enter a valid IPv4 address, such as 0.0.0.0 or 127.0.0.1.\n' >&2
done
prompt_port 'HTTP listening port' 80
http_port=$REPLY

while true; do
    prompt_port 'HTTPS listening port' 443
    https_port=$REPLY
    if [[ "$http_port" != "$https_port" ]]; then
        break
    fi
    printf 'HTTP and HTTPS ports must be different.\n' >&2
done

while true; do
    read -r -p 'Redirect HTTP to HTTPS? [Y/n]: ' answer
    case "$answer" in
        ''|y|Y|yes|YES|Yes) https_redirect=true; break ;;
        n|N|no|NO|No) https_redirect=false; break ;;
        *) printf 'Answer yes or no.\n' >&2 ;;
    esac
done

read_whitelist 'HTTP whitelist service names'
http_whitelist=("${whitelist_result[@]}")
read_whitelist 'WebSocket whitelist service names'
websocket_whitelist=("${whitelist_result[@]}")

{
    printf 'system:\n  tld: %s\n\nnames:\n' "$(yaml_quote "$tld")"
    for index in "${!service_names[@]}"; do
        printf '  %s: %s\n' "$(yaml_quote "${service_names[$index]}")" "${service_ports[$index]}"
    done
    printf '\nlisten:\n'
    printf '  address: %s\n' "$(yaml_quote "$listen_address")"
    printf '  http_port: %s\n' "$http_port"
    printf '  https_port: %s\n' "$https_port"
    printf '  https_redirect: %s\n' "$https_redirect"
    write_yaml_list http_whitelist "${http_whitelist[@]}"
    write_yaml_list websocket_whitelist "${websocket_whitelist[@]}"
    printf '\ntls:\n'
    printf '  cert: %s\n' "$(yaml_quote "$tls_cert")"
    printf '  key: %s\n' "$(yaml_quote "$tls_key")"
    if [[ -n "$ca_cert" ]]; then
        printf '  ca_cert: %s\n' "$(yaml_quote "$ca_cert")"
        printf '  ca_key: %s\n' "$(yaml_quote "$ca_key")"
    fi
} > "$config_file"

printf '\nCreated %s.\n' "$config_file"
printf 'Run revr --test to check existing config/TLS files and system OpenSSL trust; it does not start listeners or write files.\n'
if [[ -n "$ca_cert" ]]; then
    printf 'The first normal Revr startup generates the route SAN certificate; --test reports missing/stale certificates without refreshing them.\n'
fi
printf 'For details on CA requirements and generated SANs, see TLS.md.\n'
