#!/bin/sh
# Run the pinned Skills checker against an exact candidate, without checkout.
set -eu

SKILLS_REVISION=97f23f270330e33b9849a2014cc5f9d82dadb827
base=$(git rev-parse --verify "$1^{commit}")
head=$(git rev-parse --verify "$2^{commit}")
objects=$(git rev-parse --path-format=absolute --git-path objects)
scratch=$(mktemp -d)
trap 'rm -rf "$scratch"' EXIT HUP INT TERM

# Reuse an existing Skills checkout. CI checks out this same pinned source.
skills=${DAIMON_AUDIENCE_SKILLS:-"$HOME/Projects/Skills"}
(
    # Git exports the current repository's location to pre-push hooks.
    unset $(git rev-parse --local-env-vars)
    git -C "$skills" show "$SKILLS_REVISION:scripts/audience_check.py"
) >"$scratch/check.py"

# The audit context has candidate objects but reads allowlist policy from base.
# An unmerged change therefore cannot exempt its own findings.
if git cat-file -e "$base:.audience-allow" 2>/dev/null; then
    git show "$base:.audience-allow" >"$scratch/.audience-allow"
fi
unset GIT_DIR GIT_WORK_TREE GIT_INDEX_FILE GIT_COMMON_DIR
export GIT_ALTERNATE_OBJECT_DIRECTORIES="$objects${GIT_ALTERNATE_OBJECT_DIRECTORIES:+:$GIT_ALTERNATE_OBJECT_DIRECTORIES}"
git init --quiet "$scratch"
git -C "$scratch" update-ref --no-deref HEAD "$head"
(
    cd "$scratch"
    python3 check.py --diff "$base" --mask
    if [ "$#" -eq 3 ]; then
        python3 -c 'import json, sys; pr = json.load(open(sys.argv[1]))["pull_request"]; print(pr["title"]); print(pr["body"] or "")' "$3" |
            python3 check.py --text --mask
    fi
)
