#! /bin/sh
# mkpages.sh -- make docs/index.md (the GitHub Pages site) from README.md: the same page, with the image
# paths relative to docs/, links to files pointed at the repository, and the front matter of the theme.
# Run it after changing README.md.
set -e
top=$(cd "$(dirname "$0")/.." && pwd)
repo=https://github.com/moebiusV/rushlight/blob/main
{
    printf -- '---\ntitle: rushlight\ndescription: "A lightweight encrypted TCP tunnel: good enough for simple jobs that need some security"\n---\n\n'
    sed -e 's|docs/img/|img/|g' \
        -e "s#](\(COPYING\|INSTALL\|HACKING\|NEWS\))#]($repo/\1)#g" \
        -e "s#](\(man\|src\)/\([^)]*\))#]($repo/\1/\2)#g" \
        "$top/README.md"
} > "$top/docs/index.md"
echo "wrote docs/index.md"
