#!/bin/sh
# Check every commit in the given range (default: all history) against the rules the local
# commit-msg hook enforces: the allowed author, a conventional title and no co-author or tool trailers.
#   sh scripts/check-authorship.sh [revision-range]
set -eu

cd "$(dirname "$0")/.."
allowed=$(tr -d '\r\n' < .github/allowed-author)
range=${1:-HEAD}
status=0

for commit in $(git rev-list "$range"); do
  short=$(git rev-parse --short "$commit")
  author=$(git log -1 --format='%ae' "$commit")
  title=$(git log -1 --format='%s' "$commit")
  if [ "$author" != "$allowed" ]; then
    echo "FAIL $short: author is not the allowed author"
    status=1
  fi
  if ! printf '%s\n' "$title" | grep -Eq '^(feat|fix|docs|test|ci|chore|refactor|perf|build|security)(\([a-z0-9-]+\))?: .+'; then
    echo "FAIL $short: title is not in the conventional format: $title"
    status=1
  fi
  if git log -1 --format='%B' "$commit" | grep -Eiq '^(co-authored-by|generated[- ]by|signed-off-by: .*(bot|claude|copilot))'; then
    echo "FAIL $short: message carries a co-author, bot or tool trailer"
    status=1
  fi
done

[ "$status" -eq 0 ] && echo "authorship check passed for $(git rev-list --count "$range") commit(s)"
exit "$status"
