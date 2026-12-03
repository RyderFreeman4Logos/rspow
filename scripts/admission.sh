#!/usr/bin/env bash
set -euo pipefail
umask 077

fail() { printf '%s\n' "$*" >&2; exit 1; }
head=$(git rev-parse HEAD)
tree=$(git rev-parse 'HEAD^{tree}')
receipts="$HOME/tmp/rspow-admission"
gate="$receipts/$tree.gate"

clean_tree() {
    local status
    status=$(git status --porcelain --untracked-files=normal)
    [[ $(git rev-parse HEAD) == "$head" && -z "$status" ]] ||
        fail 'Run the gate on a clean committed tree.'
}

review_header() {
    local base digest
    base=$(git rev-parse origin/main)
    digest=$(git diff --no-color --no-ext-diff --binary --full-index "$base...$head" | sha256sum)
    printf 'PASS %s %s %s %s\n' "$base" "$head" "$tree" "${digest%% *}"
}

case "${1:-}" in
gate)
    clean_tree
    mkdir -p "$receipts"
    rm -f -- "$gate"
    just check
    clean_tree
    tmp=$(mktemp "$receipts/$tree.XXXXXXXX")
    trap 'rm -f -- "$tmp"' EXIT
    printf 'PASS %s\n' "$tree" > "$tmp"
    mv -- "$tmp" "$gate"
    ;;
review-input)
    review_header
    printf 'The independent reviewer saves their report at %s/%s.review\n' "$receipts" "$head" >&2
    ;;
pre-push)
    while read -r src object dst _; do
        [[ "$dst" != refs/heads/main ]] || fail 'Publish topic branches through a pull request.'
        [[ "$src" != '(delete)' ]] || continue
        [[ $(git rev-parse --verify "$object^{commit}") == "$head" ]] ||
            fail "Switch to the revision being pushed and run its gate and review."
        [[ -f "$gate" && $(cat -- "$gate") == "PASS $tree" ]] || fail 'A matching just gate is required.'
        review="$receipts/$head.review"
        [[ -f "$review" ]] && {
            IFS= read -r first && [[ "$first" == "$(review_header)" ]] && grep -q '[^[:space:]]'
        } < "$review" || fail 'A matching independent review with a nonblank report is required (just review-input).'
    done
    ;;
*) fail 'Expected gate, review-input or pre-push.' ;;
esac
