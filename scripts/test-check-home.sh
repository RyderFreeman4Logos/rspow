#!/usr/bin/env bash
# Stop each nested just check at its first Cargo call, before this test runs again.
set -euo pipefail
umask 077
mkdir -p "$HOME/tmp"
fixture=$(mktemp -d "$HOME/tmp/rspow-check-home.XXXXXXXX")
trap 'rm -rf -- "$fixture"' EXIT
mkdir "$fixture"/{bin,fresh,linked,backing,broken,file}
ln -s "$fixture/backing" "$fixture/linked/tmp"
ln -s "$fixture/missing" "$fixture/broken/tmp"
printf sentinel > "$fixture/file/tmp"

cat > "$fixture/bin/cargo" <<'PROBE'
#!/bin/sh
[ "$*" = 'fmt -- --check' ] || exit 2
echo 'reached cargo fmt'
exit 73
PROBE
chmod +x "$fixture/bin/cargo"
for kind in fresh linked broken file; do
    account="$fixture/$kind"
    output="$fixture/$kind.log"
    if env HOME="$account" PATH="$fixture/bin:$PATH" just check > "$output" 2>&1; then
        echo "unexpected successful probe: $kind" >&2
        exit 1
    fi
    case "$kind" in
        fresh|linked) grep -Fxq 'reached cargo fmt' "$output" || { cat "$output" >&2; exit 1; } ;;
        broken|file)
            grep -Fq "$account/tmp" "$output"
            if grep -Fxq 'reached cargo fmt' "$output"; then exit 1; fi
            ;;
    esac
done
[[ -d "$fixture/fresh/tmp" && -L "$fixture/linked/tmp" && -d "$fixture/backing/rspow-admission" ]]
[[ -L "$fixture/broken/tmp" && ! -e "$fixture/missing" && $(cat "$fixture/file/tmp") == sentinel ]]
