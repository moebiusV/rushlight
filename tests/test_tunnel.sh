#! /bin/sh
# test_tunnel.sh -- helper echo <- rushlight serve <- rushlight connect <- helper send, on this machine.
# It starts only its own processes, on ports made from its process number, and stops exactly those.
top=$(pwd)
r=$top/rushlight h=$top/helper
d=$(mktemp -d "${TMPDIR:-/tmp}/rushlight.XXXXXX") || exit 99
pe= ps= pc= pc2= pl= es= ee= ec=
trap 'kill $pe $ps $pc $pc2 $pl $es $ee $ec 2>/dev/null; rm -rf "$d"' 0
base=$((20000 + $$ % 20000))
pe_port=$base sv_port=$((base + 1)) cl_port=$((base + 2)) cl2_port=$((base + 3))
fails=0 n=0
ok() { n=$((n + 1)); if [ "$1" -ne 0 ]; then fails=$((fails + 1)); echo "FAIL: $2"; fi; }

$r new-key box -s 127.0.0.1:$sv_port -k "$d/server.keys" > "$d/copy" 2>/dev/null; ok $? "new-key"
$r add-key "$d/copy" -k "$d/client.keys" >/dev/null; ok $? "add-key"
grep '^server "127.0.0.1:' "$d/client.keys" >/dev/null; ok $? "the server line is kept"
$r add-key "$d/copy" -k "$d/client.keys" >/dev/null 2>&1; [ $? -ne 0 ]; ok $? "a key is added once"
$r new-key box -k "$d/server.keys" >/dev/null 2>&1; [ $? -ne 0 ]; ok $? "a name is used once"
ls -l "$d/server.keys" | grep '^-rw-------' >/dev/null; ok $? "a key file is private"
$r new-key other -k "$d/wrong.keys" >/dev/null 2>&1

$h echo $pe_port & pe=$!
$r serve -l 127.0.0.1:$sv_port -t 127.0.0.1:$pe_port -k "$d/server.keys" 2>"$d/serve.log" & ps=$!
$r connect -l 127.0.0.1:$cl_port -k "$d/client.keys" 2>"$d/connect.log" & pc=$!
$r connect -l 127.0.0.1:$cl2_port -t 127.0.0.1:$sv_port -k "$d/wrong.keys" 2>"$d/connect2.log" & pc2=$!
sleep 2

echo hello | $h send $cl_port > "$d/out"; ok $? "a short exchange ends well"
[ "$(cat "$d/out")" = hello ]; ok $? "and brings the bytes back"
dd if=/dev/urandom of="$d/big" bs=1024 count=4096 2>/dev/null
$h send $cl_port < "$d/big" > "$d/out"; ok $? "4 MiB both ways"
cmp "$d/big" "$d/out"; ok $? "unchanged"
echo a | $h send $cl_port > "$d/o1" & a=$!; echo b | $h send $cl_port > "$d/o2"; wait $a
[ "$(cat "$d/o1")$(cat "$d/o2")" = ab ]; ok $? "two at once"

echo hello | $h send $cl2_port > "$d/out" 2>/dev/null; [ $? -ne 0 ]; ok $? "a wrong key is cut off"
[ ! -s "$d/out" ]; ok $? "and gets nothing"
sleep 1
grep 'refused a connection' "$d/serve.log" >/dev/null; ok $? "and is logged"

# the examples, with the key built in, each against rushlight and both together
ek=$top/embed_test.d/keys
$r serve -l 127.0.0.1:$((base + 4)) -t 127.0.0.1:$pe_port -k "$ek" 2>"$d/serve2.log" & es=$!
$top/test_server $((base + 5)) & ee=$!
$r connect -l 127.0.0.1:$((base + 6)) -t 127.0.0.1:$((base + 5)) -k "$ek" 2>"$d/connect3.log" & ec=$!
sleep 2
echo built-in | $top/test_client 127.0.0.1 $((base + 4)) > "$d/out"; ok $? "a built-in key reaches rushlight serve"
[ "$(cat "$d/out")" = built-in ]; ok $? "and brings the bytes back"
echo other-way | $h send $((base + 6)) > "$d/out"; ok $? "rushlight connect reaches a built-in server"
[ "$(cat "$d/out")" = other-way ]; ok $? "and brings the bytes back"
echo both | $top/test_client 127.0.0.1 $((base + 5)) > "$d/out"; ok $? "the example client reaches the example server"
[ "$(cat "$d/out")" = both ]; ok $? "and brings the bytes back"
$r embed -k "$d/server.keys" -n nobody >/dev/null 2>&1; [ $? -ne 0 ]; ok $? "embed refuses a name that is not there"

# a connection that is open when its key is removed is cut off
(echo first; sleep 12; echo second) | $h send $cl_port > "$d/live" 2>/dev/null & pl=$!
sleep 2
grep -v '^key "box"' "$d/server.keys" > "$d/new"; mv "$d/new" "$d/server.keys"
wait $pl; [ $? -ne 0 ]; ok $? "a removed key loses its open connection"
pl=
grep second "$d/live" >/dev/null; [ $? -ne 0 ]; ok $? "and carries no more"
echo hello | $h send $cl_port > "$d/out" 2>/dev/null; [ $? -ne 0 ]; ok $? "and makes no new one"

kill $ps; wait $ps 2>/dev/null; ps=
echo hello | $h send $cl_port > "$d/out" 2>/dev/null; [ $? -ne 0 ]; ok $? "a server that is gone is noticed"

echo "$n checks, $fails failed"
if [ $fails -ne 0 ]; then cat "$d/serve.log" "$d/connect.log"; exit 1; fi
