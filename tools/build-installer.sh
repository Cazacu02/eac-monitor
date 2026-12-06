#!/bin/bash
# Builds the single-file installer for GitHub Releases: dist/eac-monitor-install.sh
# The files in src/ are embedded in place of the "FILES" block of install.sh.
set -euo pipefail
cd "$(dirname "$0")/.."
OUT=dist/eac-monitor-install.sh
mkdir -p dist
files=(eac-monitor eac-monitor-notify eac-monitor-uninstall eacm-pre.service eacm-session.service
       eac-snapshot eacm-updates.service eacm-updates.timer)
block=$(mktemp)
trap 'rm -f "$block"' EXIT
{
    echo '# >>> FILES — embedded by tools/build-installer.sh'
    echo 'extract_files() {'
    # shellcheck disable=SC2016   # literal text for the generated script
    echo '    local dest="$1"'
    for f in "${files[@]}"; do
        delim="__EACM_$(echo "$f" | tr 'a-z.-' 'A-Z__')_EOF__"
        if grep -qx "$delim" "src/$f"; then echo "delimiter clash in $f" >&2; exit 1; fi
        echo "    cat > \"\$dest/$f\" <<'$delim'"
        cat "src/$f"
        echo "$delim"
    done
    echo '}'
    echo '# <<< FILES'
} > "$block"
awk -v blockfile="$block" '
    /^# >>> FILES/ { while ((getline line < blockfile) > 0) print line; skip = 1; next }
    /^# <<< FILES/ { skip = 0; next }
    !skip { print }
' install.sh > "$OUT"
chmod 755 "$OUT"
( cd dist && sha256sum eac-monitor-install.sh > eac-monitor-install.sh.sha256 )
echo "built $OUT ($(wc -c < "$OUT") bytes)"
cat dist/eac-monitor-install.sh.sha256
