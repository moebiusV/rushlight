#! /bin/sh
# test_cxx.sh LDFLAGS LIBS -- a C++ program that includes the installed headers with RUSH_DECL links to the library and runs.
# Skipped where there is no C++ compiler.  It takes the shared library when there is one.
top=$(pwd)
cxx=${CXX:-c++}
command -v "$cxx" >/dev/null 2>&1 || { echo "test_cxx: no C++ compiler, skipped"; exit 0; }
d=$(mktemp -d "${TMPDIR:-/tmp}/rushlight.XXXXXX") || exit 99
trap 'rm -rf "$d"' 0
cat > "$d/t.cc" <<'END'
#include <rushlight.h>
#include <rushlight-link.h>

int main()
{
    uint8_t len[RUSH_LEN] = { 0, 0, 0, 1 };
    rush_link_free(static_cast<rush_link *>(nullptr));
    return rush_record_len(len) > 0 && rush_equal(len, len, sizeof len) ? 0 : 1;
}
END
lib=$top/librushlight.a
[ -f "$top/librushlight.so.1" ] && lib=$top/librushlight.so.1
$cxx -std=c++17 -Wall -DRUSH_DECL -I"$top/src" $1 -o "$d/t" "$d/t.cc" "$lib" $2 || { echo "test_cxx: FAIL: does not build"; exit 1; }
LD_LIBRARY_PATH=$top "$d/t" || { echo "test_cxx: FAIL: does not run"; exit 1; }
echo "test_cxx: a C++17 program links and runs"
