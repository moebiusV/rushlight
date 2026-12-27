#! /bin/sh
# test_tunnel.sh -- helper echo <- rushlight serve <- rushlight connect <- helper send, on this machine.
# It starts only its own processes, on ports made from its process number, and stops exactly those.
top=$(pwd)
r=$top/rushlight h=$top/helper
d=$(mktemp -d "${TMPDIR:-/tmp}/rushlight.XXXXXX") || exit 99
pe= ps= ps2= pc= pc2= pc3= pl= pu= es= ee= ec= h1= h2= h3=
trap 'kill $pe $ps $ps2 $pc $pc2 $pc3 $pl $pu $es $ee $ec $h1 $h2 $h3 2>/dev/null; rm -rf "$d"' 0
base=$((20000 + $$ % 20000))
pe_port=$base sv_port=$((base + 1)) cl_port=$((base + 2)) cl2_port=$((base + 3))
sv2_port=$((base + 7)) cl3_port=$((base + 8))
fails=0 n=0
ok() { n=$((n + 1)); if [ "$1" -ne 0 ]; then fails=$((fails + 1)); echo "FAIL: $2"; fi; }

$r new-key box -s 127.0.0.1:$sv_port -k "$d/server.keys" > "$d/copy" 2>/dev/null; ok $? "new-key"
$r add-key "$d/copy" -k "$d/client.keys" >/dev/null; ok $? "add-key"
grep '^key "box" .* "127\.0\.0\.1:' "$d/client.keys" >/dev/null; ok $? "the per-key server address is kept"
$r add-key "$d/copy" -k "$d/client.keys" >/dev/null 2>&1; [ $? -ne 0 ]; ok $? "a key is added once"
$r new-key box -k "$d/server.keys" >/dev/null 2>&1; [ $? -ne 0 ]; ok $? "a name is used once"
ls -l "$d/server.keys" | grep '^-rw-------' >/dev/null; ok $? "a key file is private"
$r new-key other -k "$d/wrong.keys" >/dev/null 2>&1

# add-key from stdin and per-key server routing with multiple keys
$r new-key box2 -s 127.0.0.1:$sv2_port -k "$d/server2.keys" > "$d/copy2" 2>/dev/null; ok $? "new-key box2"
$r add-key - -k "$d/client.keys" < "$d/copy2" >/dev/null; ok $? "add-key from stdin"

# missing keyfile and world-readable keyfile are refused by serve
$r serve -l 127.0.0.1:$((base + 9)) -t 127.0.0.1:$pe_port -k "$d/missing.keys" 2>/dev/null; [ $? -ne 0 ]; ok $? "serve refuses missing keyfile"
cp "$d/server.keys" "$d/insecure.keys"
chmod 644 "$d/insecure.keys"
$r serve -l 127.0.0.1:$((base + 9)) -t 127.0.0.1:$pe_port -k "$d/insecure.keys" 2>/dev/null; [ $? -ne 0 ]; ok $? "serve refuses insecure keyfile mode"
chmod 600 "$d/insecure.keys"

# an empty key file name is refused, and nothing is made
mkdir "$d/empty"
(cd "$d/empty" && $r new-key x -k "" 2>/dev/null); [ $? -ne 0 ]; ok $? "new-key refuses an empty -k"
(cd "$d/empty" && $r serve -l 127.0.0.1:$((base + 9)) -k "" 2>/dev/null); [ $? -ne 0 ]; ok $? "serve refuses an empty -k"
[ -z "$(ls -A "$d/empty")" ]; ok $? "and leaves no file behind"

# editing: comments stay, a last line without a newline stays whole, a file too big is refused
printf '# mine' > "$d/edit.keys"; chmod 600 "$d/edit.keys"
$r new-key one -k "$d/edit.keys" >/dev/null 2>&1; $r new-key two -k "$d/edit.keys" >/dev/null 2>&1
printf '# end' >> "$d/edit.keys"
$r del-key one -k "$d/edit.keys" 2>/dev/null; ok $? "del-key among comments"
[ "$(sed 's/^key "two".*/two/' "$d/edit.keys" | tr '\n' ,)" = "# mine,two,# end," ]; ok $? "the other lines are kept"
awk 'BEGIN { for (i = 0; i < 20000; i++) print "# ................................................................" }' > "$d/huge.keys"
chmod 600 "$d/huge.keys"
$r new-key x -k "$d/huge.keys" >/dev/null 2>&1; [ $? -ne 0 ]; ok $? "a key file over 1 MiB is refused"

$h echo $pe_port & pe=$!
$r serve -l 127.0.0.1:$sv_port -t 127.0.0.1:$pe_port -k "$d/server.keys" 2>"$d/serve.log" & ps=$!
$r serve -l 127.0.0.1:$sv2_port -t 127.0.0.1:$pe_port -k "$d/server2.keys" 2>"$d/serve2b.log" & ps2=$!
$r connect -l 127.0.0.1:$cl_port -n box -k "$d/client.keys" 2>"$d/connect.log" & pc=$!
$r connect -l 127.0.0.1:$cl3_port -n box2 -k "$d/client.keys" 2>"$d/connect3b.log" & pc3=$!
$r connect -l 127.0.0.1:$cl2_port -t 127.0.0.1:$sv_port -k "$d/wrong.keys" 2>"$d/connect2.log" & pc2=$!
sleep 2

echo hello | $h send $cl_port > "$d/out"; ok $? "a short exchange ends well"
[ "$(cat "$d/out")" = hello ]; ok $? "and brings the bytes back"
echo second-srv | $h send $cl3_port > "$d/out"; ok $? "multi-key connect routes box2 to its own server"
[ "$(cat "$d/out")" = second-srv ]; ok $? "and brings the bytes back"
dd if=/dev/urandom of="$d/big" bs=1024 count=4096 2>/dev/null
$h send $cl_port < "$d/big" > "$d/out"; ok $? "4 MiB both ways"
cmp "$d/big" "$d/out"; ok $? "unchanged"
echo a | $h send $cl_port > "$d/o1" & a=$!; echo b | $h send $cl_port > "$d/o2"; wait $a
[ "$(cat "$d/o1")$(cat "$d/o2")" = ab ]; ok $? "a second connection waits its turn and is carried"

echo hello | $h send $cl2_port > "$d/out" 2>/dev/null; [ $? -ne 0 ]; ok $? "a wrong key is cut off"
[ ! -s "$d/out" ]; ok $? "and gets nothing"
sleep 1
grep 'refused a connection' "$d/serve.log" >/dev/null; ok $? "and is logged"

# per-IP unproven cap: 2 idle connections held open, a 3rd from the same IP is closed right away
$h hold $sv_port & h1=$!
$h hold $sv_port & h2=$!
sleep 1
$h hold $sv_port & h3=$!
sleep 1
kill -0 $h3 2>/dev/null; [ $? -ne 0 ]; ok $? "third unproven connection from same IP is closed"
wait $h3 2>/dev/null; h3=
kill $h1 $h2 2>/dev/null; wait $h1 $h2 2>/dev/null; h1=; h2=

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
$r del-key nobody -k "$d/server.keys" >/dev/null 2>&1; [ $? -ne 0 ]; ok $? "del-key refuses a name that is not there"

# a connection that is open when its key is removed is cut off
(echo first; sleep 12; echo second) | $h send $cl_port > "$d/live" 2>/dev/null & pl=$!
sleep 2
$r del-key box -k "$d/server.keys" 2>/dev/null; ok $? "del-key"
wait $pl; [ $? -ne 0 ]; ok $? "a removed key loses its open connection"
pl=
grep second "$d/live" >/dev/null; [ $? -ne 0 ]; ok $? "and carries no more"
echo hello | $h send $cl_port > "$d/out" 2>/dev/null; [ $? -ne 0 ]; ok $? "and makes no new one"

# a Unix socket for connect, in front of its own server
$r connect -l "$d/sock" -n box2 -k "$d/client.keys" 2>"$d/unix.log" & pu=$!
sleep 1
ls -l "$d/sock" | grep '^srw-------' >/dev/null; ok $? "the Unix socket is private"
echo local | $h send "$d/sock" > "$d/out"; ok $? "a connection through a Unix socket"
[ "$(cat "$d/out")" = local ]; ok $? "and brings the bytes back"
kill -9 $pu; wait $pu 2>/dev/null
$r connect -l "$d/sock" -n box2 -k "$d/client.keys" 2>>"$d/unix.log" & pu=$!
sleep 1
echo again | $h send "$d/sock" > "$d/out"; ok $? "a socket left by an earlier run is replaced"
kill $pu; wait $pu 2>/dev/null; pu=

# no -l and no -t: the local sides are Unix sockets in the runtime directory, and a name without a port is a path
mkdir "$d/run"
XDG_RUNTIME_DIR="$d/run" $r connect -n box2 -k "$d/client.keys" 2>"$d/def.log" & pu=$!
sleep 1
[ -S "$d/run/rushlight/box2.sock" ]; ok $? "connect without -l makes a socket named for the key"
echo dflt | $h send "$d/run/rushlight/box2.sock" > "$d/out"; [ "$(cat "$d/out")" = dflt ]; ok $? "and carries through it"
kill $pu; wait $pu 2>/dev/null
(cd "$d" && exec $r connect -l here.sock -n box2 -k client.keys 2>>def.log) & pu=$!
sleep 1
[ -S "$d/here.sock" ]; ok $? "an address that is not a port is a path"
kill $pu; wait $pu 2>/dev/null; pu=
XDG_RUNTIME_DIR="$d/run" $r serve -l 127.0.0.1:$((base + 10)) -k "$d/server2.keys" 2>"$d/def2.log" & pu=$!
sleep 1
grep "passing on to $d/run/rushlight/service.sock" "$d/def2.log" >/dev/null; ok $? "serve without -t passes on to service.sock"
kill $pu; wait $pu 2>/dev/null; pu=

$r serve -l 127.0.0.1:$((base + 9)) -t 127.0.0.1:$pe_port -k "$d/server2.keys" -u no-such-user-here 2>/dev/null; [ $? -ne 0 ]; ok $? "-u refuses a user that is not there"

if [ "$(id -u)" -ne 0 ]; then
    $r serve -l 127.0.0.1:$((base + 11)) -t 127.0.0.1:$pe_port -k "$d/server2.keys" -u "$(id -un)" 2>"$d/self.log" & pu=$!
    sleep 1
    grep 'serving on' "$d/self.log" >/dev/null; ok $? "-u with the user it already is"
    kill $pu 2>/dev/null; wait $pu 2>/dev/null; pu=
fi

# stopping a server stops its tunnels, and they do not look like they ended well
(echo first; sleep 6; echo second) | $h send $cl3_port > "$d/live2" 2>/dev/null & pl=$!
sleep 2
kill $ps2; wait $ps2 2>/dev/null; ps2=
wait $pl; [ $? -ne 0 ]; ok $? "stopping the server cuts its tunnels"
pl=
grep second "$d/live2" >/dev/null; [ $? -ne 0 ]; ok $? "and nothing more gets through"
grep stopped "$d/serve2b.log" >/dev/null; ok $? "and the server says it stopped"

kill $ps; wait $ps 2>/dev/null; ps=
echo hello | $h send $cl_port > "$d/out" 2>/dev/null; [ $? -ne 0 ]; ok $? "a server that is gone is noticed"

# the installed service names real places
make -s -C "$top" install-openrc DESTDIR="$d/dest" >/dev/null 2>&1; ok $? "install-openrc"
grep -r '__BINDIR__\|__SYSCONFDIR__\|@bindir@\|@sysconfdir@' "$d/dest" >/dev/null; [ $? -ne 0 ]; ok $? "and leaves no placeholder"
grep -r '^command="/.*/rushlight"' "$d/dest" >/dev/null; ok $? "and the command is a path"
init=$(find "$d/dest" -type f -path '*/init.d/rushlight') confd=$(find "$d/dest" -type f -path '*/conf.d/rushlight')
sh -n "$init" && sh -n "$confd"; ok $? "and the shell reads them"
# the command line the service would run, with the settings given after its own
args() { sh -c 'RC_SVCNAME=rushlight; . "$2"; eval "$3"; . "$1"; eval "set -- $command_args"; echo "$*"' sh "$init" "$confd" "$1"; }
case $(args '') in "serve -l *:7000 -t 127.0.0.1:80 -k "*" -u rushlight") true ;; *) false ;; esac; ok $? "the default command line"
case $(args 'mode=connect listen= target= keyname=box user=') in "connect -n box -k "*/keys) true ;; *) false ;; esac; ok $? "empty settings are left out"

echo "$n checks, $fails failed"
if [ $fails -ne 0 ]; then cat "$d/serve.log" "$d/connect.log"; exit 1; fi
