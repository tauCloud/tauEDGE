#!/bin/sh
# Local Linux/macOS deployment. Only the "current" symlink changes on activation.
set -eu
umask 077
fail() { echo "tauedge deploy: $*" >&2; exit 1; }
usage() {
    echo 'usage: deploy_gateway.sh install PREFIX BINARY SHA256 CONFIG
       deploy_gateway.sh upgrade PREFIX BINARY SHA256
       deploy_gateway.sh status|rollback PREFIX' >&2
    exit 2
}
[ "$#" -ge 2 ] || usage
action=$1
prefix=$2
case "$action:$#" in
    install:5|upgrade:4|status:2|rollback:2) ;;
    *) usage ;;
esac
case "$prefix" in /*) ;; *) fail 'use an absolute private prefix' ;; esac
[ ! -L "$prefix" ] || fail 'symlink prefix'
if [ "$action" = install ]; then mkdir -p "$prefix"; fi
[ -d "$prefix" ] || fail 'unknown prefix'
prefix=$(cd "$prefix" && pwd -P)
[ "$prefix" != / ] || fail 'use a dedicated prefix'

checksum() {
    if command -v sha256sum >/dev/null 2>&1; then
        hash=$(sha256sum < "$1")
    else
        hash=$(shasum -a 256 < "$1")
    fi
    printf '%s\n' "${hash%% *}"
}

verify() {
    [ -x "$1/tauedge" ] && [ -f "$1/tauedge" ] && [ ! -L "$1/tauedge" ] || fail 'missing binary'
    actual=$(checksum "$1/tauedge")
    [ "$actual" = "$(cat "$1/sha256")" ] || fail 'checksum mismatch'
    features=$("$1/tauedge" --features)
    case "$features" in 'tauedge gateway'|'tauedge gateway '*) ;; *) fail 'expected a standalone gateway' ;; esac
    "$1/tauedge" check -c "$config" >/dev/null
}

slot() {
    case "$1" in
        releases/slot.????????) ;;
        *) fail 'invalid release reference' ;;
    esac
    case "${1#releases/slot.}" in *[!a-zA-Z0-9]*) fail 'invalid release name' ;; esac
    [ -d "$prefix/$1" ] && [ ! -L "$prefix/$1" ] || fail 'unknown release'
}

if [ "$action" != status ]; then
    mkdir "$prefix/.deploy.lock" || fail 'deployment locked'
    staged=''
    cleanup() {
        # Cleanup only an unpublished directory created by this invocation.
        if [ -n "$staged" ]; then
            for f in tauedge sha256 previous config; do
                if [ -f "$staged/$f" ]; then unlink "$staged/$f"; fi
            done
            rmdir "$staged"
        fi
        if [ -L "$prefix/.deploy.lock/next" ]; then unlink "$prefix/.deploy.lock/next"; fi
        rmdir "$prefix/.deploy.lock"
    }
    trap cleanup EXIT
    trap 'exit 1' INT TERM HUP
fi
[ ! -L "$prefix/releases" ] || fail 'symlink release directory'
if [ "$action" = install ]; then
    [ ! -e "$prefix/current" ] && [ ! -L "$prefix/current" ] || fail 'already installed'
    mkdir -p "$prefix/releases"
    current=''
    config=$5
    case "$config" in /*) ;; *) fail 'use an absolute config path' ;; esac
    case "$config" in *'
'*) fail 'newline in config path' ;; esac
else
    current=$(readlink "$prefix/current") || fail 'no active release'
    slot "$current"
    config=$(cat "$prefix/$current/config")
fi
[ -f "$config" ] || fail 'configuration not found'

case "$action" in
    status)
        verify "$prefix/$current"
        "$prefix/$current/tauedge" --version
        printf 'features=%s\ncurrent=%s\nprevious=%s\nsha256=%s\nconfig=%s\n' \
            "$features" "$current" "$(cat "$prefix/$current/previous")" "$actual" "$config"
        exit 0 ;;
    rollback)
        next=$(cat "$prefix/$current/previous")
        [ -n "$next" ] || fail 'no previous version'
        slot "$next"
        [ "$(cat "$prefix/$next/config")" = "$config" ] || fail 'unexpected configuration reference'
        verify "$prefix/$next" ;;
    install|upgrade)
        case "$4" in *[!0-9a-f]*) fail 'expected lowercase SHA-256' ;; esac
        [ "${#4}" -eq 64 ] && [ -f "$3" ] || fail 'expected binary and SHA-256'
        [ "$(checksum "$3")" = "$4" ] || fail 'checksum mismatch'
        if [ -n "$current" ] && [ "$4" = "$(cat "$prefix/$current/sha256")" ]; then
            verify "$prefix/$current"
            echo "unchanged $current"
            exit 0
        fi
        stage=$(mktemp -d "$prefix/releases/slot.XXXXXXXX")
        staged=$stage
        next=releases/${stage##*/}
        cat < "$3" > "$stage/tauedge"
        chmod 700 "$stage/tauedge"
        printf '%s\n' "$4" > "$stage/sha256"
        printf '%s\n' "$current" > "$stage/previous"
        printf '%s\n' "$config" > "$stage/config"
        verify "$stage" ;;
esac

# Never remove a directory that might be the target of an atomic rename.
staged=''
ln -s "$next" "$prefix/.deploy.lock/next"
case "$(uname -s)" in
    Darwin) mv -fh "$prefix/.deploy.lock/next" "$prefix/current" ;;
    Linux) mv -fT "$prefix/.deploy.lock/next" "$prefix/current" ;;
    *) fail 'unsupported platform' ;;
esac
echo "activated $next"
