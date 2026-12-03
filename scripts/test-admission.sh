#!/usr/bin/env bash
# Exercise the release hook only against a throwaway, non-product Git repository.
set -euo pipefail
umask 077
script="$(dirname "$(realpath "$0")")/admission.sh"
mkdir -p "$HOME/tmp"
repo=$(mktemp -d "$HOME/tmp/rspow-admission-test.XXXXXXXX")
receipts="$HOME/tmp/rspow-admission"
gate= review=
cleanup() {
    [[ -z "$gate" ]] || rm -f -- "$gate"
    [[ -z "$review" ]] || rm -f -- "$review"
    rm -rf -- "$repo"
}
trap cleanup EXIT
cd "$repo"
git init --quiet --initial-branch=main
git config user.name 'Test Reviewer'
git config user.email test@example.invalid
git config commit.gpgSign false
printf 'check:\n    true\n' > justfile
git add justfile
git commit --quiet -m base
base=$(git rev-parse HEAD)
git update-ref refs/remotes/origin/main "$base"
git switch --quiet -c topic
basename "$repo" > input
git add input
git commit --quiet -m fixture
head=$(git rev-parse HEAD)
gate="$receipts/$(git rev-parse 'HEAD^{tree}').gate"
review="$receipts/$head.review"
push() {
    printf 'refs/heads/topic %s %s %s\n' "$1" "$2" "$base" | bash "$script" pre-push
}
reject() { if "$@"; then echo "unexpected pass: $*" >&2; exit 1; fi; }

reject push "$head" refs/heads/topic
bash "$script" gate
reject push "$head" refs/heads/topic
bash "$script" review-input > "$review"
reject push "$head" refs/heads/topic
printf '\n  \t\n' >> "$review"
reject push "$head" refs/heads/topic
echo 'Reviewed the fixture and its test.' >> "$review"
push "$head" refs/heads/topic
reject push "$head" refs/heads/main
reject push "$base" refs/heads/other
git update-ref refs/remotes/origin/main "$head"
reject push "$head" refs/heads/topic
echo dirty >> input
reject bash "$script" gate
