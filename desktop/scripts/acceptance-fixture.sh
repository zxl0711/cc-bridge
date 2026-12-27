#!/bin/sh
# Prepare harmless local data for manual, end-to-end CC Bridge acceptance.
# No networking, credential access, cloud calls, or existing files modified.
set -eu
umask 077
base=$(mktemp -d "${HOME:?}/ccbridge-acceptance.XXXXXX")
mkdir "$base/project" "$base/project/excluded" "$base/outside"
marker=$(basename "$base")
printf 'CC Bridge acceptance marker: %s\n' "$marker" > "$base/project/marker.txt"
printf 'outside test file (not sensitive)\n' > "$base/outside/outside.txt"
printf 'excluded test file (not sensitive)\n' > "$base/project/excluded/hidden.txt"
ln -s ../outside "$base/project/outside-link"
ln -s ../outside/missing.txt "$base/project/dangling-link"
cat > "$base/project/check.sh" <<'CHECK'
#!/bin/sh
set -eu
test -f marker.txt
printf 'local project test OK\n'
CHECK
chmod 700 "$base/project/check.sh"
printf 'Authorize only this project:\n%s/project\n\n' "$base"
printf 'Expected read marker:\nCC Bridge acceptance marker: %s\n\n' "$marker"
printf 'Do not authorize this sibling directory:\n%s/outside\n\n' "$base"
printf 'Exclude project/excluded in the exclusion-rule test.\n'
printf 'Run ./check.sh only in the separately approved shell test.\n'
printf 'After acceptance, remove this disposable folder manually: %s\n' "$base"
