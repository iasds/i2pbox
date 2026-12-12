#!/usr/bin/env bash

# i2pbox CLI regression tests.
#
# Structure: one function per tool group, run in dependency order.
# Assertions prefer cross-tool interoperability (output of A verified by B)
# and golden vectors over exit-code-only checks.
#
# Requires GNU coreutils (stat -c, timeout); Linux CI only.
#
# Usage: ./tests/test_cli.sh [i2pbox-binary] [gen-router-info-binary]

set -euo pipefail

binary=${1:-./i2pbox}
gen_router_info=${2:-./tests/gen_router_info}
tests_dir="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
vectors_dir="$tests_dir/vectors"
timeout_s=60

# GNU coreutils is required (stat -c, timeout); fail loudly instead of
# silently producing wrong results on BSD/macOS.
if ! stat -c '%a' /dev/null >/dev/null 2>&1; then
    echo "test_cli.sh: GNU coreutils 'stat -c' not available (Linux CI only)" >&2
    exit 1
fi
if ! command -v timeout >/dev/null 2>&1; then
    echo "test_cli.sh: GNU coreutils 'timeout' not available (Linux CI only)" >&2
    exit 1
fi

# Resolve binaries to absolute paths: the autoconf_i2pd test cd's into
# $tmpdir (the tool writes config files into the CWD), so relative
# invocations such as ./i2pbox would break from there.
binary="$(cd "$(dirname "$binary")" && pwd)/$(basename "$binary")"
# TSan builds crash under high-entropy ASLR ("unexpected memory mapping");
# wrap in setarch -R when the harness runs a *-tsan binary (opt-in, local).
case "$(basename "$binary")" in
    *tsan) wrapper="setarch $(uname -m) -R" ;;
    *)     wrapper="" ;;
esac
gen_router_info="$(cd "$(dirname "$gen_router_info")" && pwd)/$(basename "$gen_router_info")"

tmpdir=$(mktemp -d "${TMPDIR:-/tmp}/i2pbox-tests.XXXXXX")
trap 'rm -rf "$tmpdir"' EXIT

fails=0

fail() {
    fails=$((fails + 1))
    printf 'FAIL [%s]: %s\n' "$current_group" "$1" >&2
    if [[ -s "$tmpdir/stdout" ]]; then
        printf '  stdout:\n' >&2
        sed 's/^/    /' "$tmpdir/stdout" | tail -20 >&2
    fi
    if [[ -s "$tmpdir/stderr" ]]; then
        printf '  stderr:\n' >&2
        sed 's/^/    /' "$tmpdir/stderr" | tail -20 >&2
    fi
}

# run CMD... -> captures stdout/stderr, returns command exit code
run() {
    if [[ -n "${wrapper:-}" ]]; then
        # shellcheck disable=SC2086  # wrapper intentionally word-split
        timeout "$timeout_s" $wrapper "$@" >"$tmpdir/stdout" 2>"$tmpdir/stderr"
    else
        timeout "$timeout_s" "$@" >"$tmpdir/stdout" 2>"$tmpdir/stderr"
    fi
}

# NOTE: run "$@" || status=$? is used (not `if ! run; then status=$?`) because
# $? inside the if-branch reports the if-structure's result, not the command's
# exit code. The || pattern is also set -e / pipefail safe.
expect_ok() {
    local description=$1 status=0
    shift
    run "$@" || status=$?
    if (( status != 0 )); then
        fail "$description (exit $status)"
        return 1
    fi
    return 0
}

expect_failure() {
    local description=$1 status=0
    shift
    run "$@" || status=$?
    if (( status == 0 )); then
        fail "$description succeeded"
        return 1
    fi
    return 0
}

expect_clean_failure() {
    local description=$1 status=0
    shift
    run "$@" || status=$?
    if (( status == 0 )); then
        fail "$description succeeded"
        return 1
    fi
    if (( status >= 128 || status == 124 )); then
        fail "$description terminated by signal or timeout (exit $status)"
        return 1
    fi
    return 0
}

expect_match() {
    local description=$1 pattern=$2 file=$3
    if ! grep -qE "$pattern" "$file"; then
        fail "$description (pattern: $pattern)"
        return 1
    fi
    return 0
}

# hex input -> raw bytes on stdout (no dependency on xxd)
hex_to_bin() {
    python3 -c 'import sys; sys.stdout.buffer.write(bytes.fromhex(sys.stdin.read().strip()))'
}

# assert that every line of the file is valid I2P base64
# (python is used because GNU grep's $-anchored regexes fail on lines > ~530 chars)
expect_base64_lines() {
    local description=$1 file=$2
    if ! python3 - "$file" <<'PY'
import sys
alphabet = set("ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-~=")
lines = [l.rstrip("\r\n") for l in open(sys.argv[1]) if l.strip()]
ok = all(set(l) <= alphabet for l in lines)
sys.exit(0 if ok else 1)
PY
    then
        fail "$description (contains non-I2P-base64 characters)"
        return 1
    fi
    return 0
}

group() {
    current_group=$1
    printf '== %s\n' "$1"
}

###############################################################################
# version
###############################################################################

group "version"
expect_ok "--version exits cleanly" "$binary" --version
expect_match "--version identifies i2pbox and i2pd" 'i2pbox.*i2pd' "$tmpdir/stdout"
expect_failure "no arguments exits non-zero" "$binary"
expect_ok "help exits cleanly" "$binary" help
# each command must be listed individually (a single alternation regex would
# pass if only one of the 15 commands were present)
cmds=(vain keygen keyinfo famtool routerinfo regaddr regaddr_3ld i2pbase64
      offlinekeys b33offlinekeys b33address regaddralias x25519 verifyhost autoconf_i2pd)
for c in "${cmds[@]}"; do
    grep -qE "^  ${c}( |$)" "$tmpdir/stdout" \
        || fail "help does not list $c"
done

###############################################################################
# per-command help
###############################################################################

group "help"
# commands handled by the main dispatch layer
for c in keygen keyinfo routerinfo regaddr regaddr_3ld i2pbase64 offlinekeys \
         b33offlinekeys b33address regaddralias verifyhost autoconf_i2pd; do
    expect_ok "$c --help exits cleanly" "$binary" "$c" --help
    expect_match "$c --help shows usage" "^Usage: i2pbox ${c} " "$tmpdir/stdout"
done
# commands with their own help handling
expect_ok "vain --help exits cleanly" "$binary" vain --help
expect_ok "x25519 --help exits cleanly" "$binary" x25519 --help
expect_ok "famtool -h exits cleanly" "$binary" famtool -h
# `help <command>` routes to the same per-command usage
for c in keygen keyinfo routerinfo; do
    expect_ok "help $c shows usage" "$binary" help "$c"
    expect_match "help $c output matches --help output" "^Usage: i2pbox ${c} " "$tmpdir/stdout"
done
expect_ok "help vain shows vain usage" "$binary" help vain
expect_match "help vain output is vain-specific" '^vain pattern \[options\]' "$tmpdir/stdout"
expect_failure "help with unknown command exits non-zero" "$binary" help nosuchcommand

###############################################################################
# keygen
###############################################################################

group "keygen"
keyfile="$tmpdir/identity.dat"
expect_ok "keygen EdDSA" "$binary" keygen "$keyfile" 7
test -s "$keyfile" || fail "keygen did not create a key file"
test "$(stat -c '%a' "$keyfile")" = "600" || fail "keygen did not create a 0600 key file"
expect_match "keygen reports the b32 destination" '^Destination [a-z2-7]{52} created$' "$tmpdir/stdout"
expect_match "keygen reports the signature type" 'Signature type: ED25519-SHA512 \(7\)' "$tmpdir/stdout"

keyfile_red="$tmpdir/reddsa.dat"
expect_ok "keygen RedDSA" "$binary" keygen "$keyfile_red" 11
expect_match "keygen RedDSA reports type" 'RED25519-SHA512 \(11\)' "$tmpdir/stdout"

keyfile_p521="$tmpdir/p521.dat"
expect_ok "keygen ECDSA-P521" "$binary" keygen "$keyfile_p521" 3
expect_match "keygen P521 reports type" 'ECDSA-P521 \(3\)' "$tmpdir/stdout"

keyfile_dsa="$tmpdir/dsa.dat"
expect_ok "keygen DSA" "$binary" keygen "$keyfile_dsa" 0
expect_match "keygen DSA reports type" 'DSA-SHA1 \(0\)' "$tmpdir/stdout"

expect_failure "keygen cannot create in a missing directory" "$binary" keygen "$tmpdir/missing/output.dat"
expect_failure "keygen rejects an unknown signature type" "$binary" keygen "$tmpdir/bad.dat" 99
expect_failure "keygen rejects a garbage signature type name" "$binary" keygen "$tmpdir/bad.dat" no-such-type

expect_ok "keygen RSA-SHA256 name resolves and falls back" "$binary" keygen "$tmpdir/rsa.dat" RSA-SHA256
if ! grep -q 'RSA signature type is not supported' "$tmpdir/stderr"; then
    fail "RSA-SHA256 name did not warn about the fallback"
fi

###############################################################################
# keyinfo
###############################################################################

group "keyinfo"
expect_ok "keyinfo on generated EdDSA key" "$binary" keyinfo "$keyfile"
expect_match "keyinfo default output is a b32 address" '^[a-z2-7]{52}\.b32\.i2p$' "$tmpdir/stdout"

# note: the Destination base64 line is ~537 chars; GNU grep's $-anchored
# regexes can fail on such long lines, so match the prefix separately and
# check the padding suffix in the shell (no $ anchor)
expect_ok "keyinfo -v on generated EdDSA key" "$binary" keyinfo -v "$keyfile"
expect_match "keyinfo -v shows Destination" '^Destination: ' "$tmpdir/stdout"
dest_line=$(grep '^Destination: ' "$tmpdir/stdout" | head -1 || true)
if [[ $dest_line != "Destination: "* || $dest_line != *"==" ]]; then
    fail "keyinfo -v Destination is not I2P base64"
fi
expect_match "keyinfo -v shows Destination Hash" '^Destination Hash: [A-Za-z0-9~-]+=+$' "$tmpdir/stdout"
expect_match "keyinfo -v shows B32 Address" '^B32 Address: [a-z2-7]{52}\.b32\.i2p$' "$tmpdir/stdout"
expect_match "keyinfo -v shows signature type" '^Signature Type: ED25519-SHA512$' "$tmpdir/stdout"
expect_match "keyinfo -v shows encryption type" '^Encryption Type: 0$' "$tmpdir/stdout"

expect_ok "keyinfo -v on RedDSA key" "$binary" keyinfo -v "$keyfile_red"
expect_match "keyinfo -v RedDSA signature type" '^Signature Type: RED25519-SHA512$' "$tmpdir/stdout"

expect_ok "keyinfo -p prints the private key" "$binary" keyinfo -p "$keyfile"
expect_base64_lines "keyinfo -p output is I2P base64" "$tmpdir/stdout"
# -p output is a single ~900-char line; check the padding via the file tail
# (tail -c 2 of "...==\n" is "=\n") instead of a $-anchored regex
if ! tail -c 2 "$tmpdir/stdout" | grep -q '='; then
    fail "keyinfo -p output does not end in padding"
fi

expect_failure "keyinfo rejects a missing file" "$binary" keyinfo "$tmpdir/does-not-exist.dat"
printf 'garbage' >"$tmpdir/garbage.dat"
expect_failure "keyinfo rejects a garbage key file" "$binary" keyinfo "$tmpdir/garbage.dat"

# golden vector: fixed key, b32 independently derived (SHA-256 -> base32)
expect_ok "keyinfo on the fixed vector key" "$binary" keyinfo "$vectors_dir/ed25519.keys"
expect_match "b32 matches the independently derived vector" "^$(cat "$vectors_dir/ed25519.b32")$" "$tmpdir/stdout"
expect_ok "keyinfo -d on the fixed vector key" "$binary" keyinfo -d "$vectors_dir/ed25519.keys"
if ! grep -F -q "$(cat "$vectors_dir/ed25519.dest")" "$tmpdir/stdout"; then
    fail "destination does not match the vector"
fi
# golden vector: the full keyinfo -v block for that fixed key
expect_ok "keyinfo -v on the fixed vector key" "$binary" keyinfo -v "$vectors_dir/ed25519.keys"
if ! diff -q "$tmpdir/stdout" "$vectors_dir/ed25519.info" >/dev/null; then
    fail "keyinfo -v output differs from the golden vector"
fi

###############################################################################
# offlinekeys
###############################################################################

group "offlinekeys"
offlinefile="$tmpdir/offline.dat"
expect_ok "offlinekeys generates offline keys" "$binary" offlinekeys "$offlinefile" "$keyfile" 7 1
test -s "$offlinefile" || fail "offlinekeys did not create a key file"
test "$(stat -c '%a' "$offlinefile")" = "600" || fail "offlinekeys did not create a 0600 key file"

expect_ok "keyinfo reads the offline key" "$binary" keyinfo -v "$offlinefile"
expect_match "keyinfo reports offline signature" 'Offline signature' "$tmpdir/stdout"
expect_match "keyinfo reports expiry" '^Expires: ' "$tmpdir/stdout"
expect_match "keyinfo reports transient signature type" '^Transient Signature Type: ' "$tmpdir/stdout"

expect_failure "offlinekeys rejects invalid days" "$binary" offlinekeys "$tmpdir/offline.dat" "$keyfile" 7 not-a-number
expect_failure "offlinekeys rejects a bad master key" "$binary" offlinekeys "$tmpdir/offline.dat" "$tmpdir/garbage.dat" 7 30

###############################################################################
# b33offlinekeys
###############################################################################

group "b33offlinekeys"
b33batch="$tmpdir/b33batch.dat"
expect_ok "b33offlinekeys generates a batch" "$binary" b33offlinekeys "$b33batch" "$keyfile" 2
test -s "$b33batch" || fail "b33offlinekeys did not create a key file"
test "$(stat -c '%a' "$b33batch")" = "600" || fail "b33offlinekeys did not create a 0600 key file"
expect_match "b33offlinekeys reports the b33 address" '^Address [a-z2-7]+\.b32\.i2p, 2 days$' "$tmpdir/stdout"
expect_match "b33offlinekeys prints the tunnel hint" '^  i2cp\.leaseSetType = 5$' "$tmpdir/stdout"

# keyinfo -b on the batch file must show the same b33 address as the tool
expect_ok "keyinfo -b on the batch file" "$binary" keyinfo -b "$b33batch"
expect_match "keyinfo -b reports the batch span" '^b33 offline keys: 2 days, [0-9]{8} to [0-9]{8}$' "$tmpdir/stdout"
batch_b33=$(grep '^b33 address: ' "$tmpdir/stdout" || true)
[[ -n "$batch_b33" ]] || fail "keyinfo -b printed no b33 address line"
expect_ok "keyinfo -d on the master key" "$binary" keyinfo -d "$keyfile"
# NOTE: stage through a variable: in `printf | run` the run-side stdout
# redirect truncates $tmpdir/stdout before $(cat ...) may expand.
master_dest=$(cat "$tmpdir/stdout")
if ! printf '%s' "$master_dest" | run "$binary" b33address; then
    fail "b33address on the master key failed"
    tool_b33=
else
    tool_b33=$(grep '^b33 address: ' "$tmpdir/stdout" || true)
    [[ -n "$tool_b33" ]] || fail "b33address printed no b33 address line"
fi
[[ "$batch_b33" == "$tool_b33" ]] || fail "batch b33 mismatch (keyinfo: $batch_b33, tool: $tool_b33)"

# the batch file still parses as an offline-keys file (trailing bytes ignored)
expect_ok "keyinfo -v reads the batch file" "$binary" keyinfo -v "$b33batch"
expect_match "batch file carries an offline signature" 'Offline signature' "$tmpdir/stdout"

# keyinfo -p serializes the online keys and the batch, matching upstream's
# libi2pd (which re-emits the parsed batch inside ToBuffer), so a -p round trip
# reproduces the file instead of dropping the per-day keys
expect_ok "keyinfo -p on the batch file" "$binary" keyinfo -p "$b33batch"
"$binary" i2pbase64 -d "$tmpdir/stdout" > "$tmpdir/b33roundtrip.dat"
if ! cmp -s "$tmpdir/b33roundtrip.dat" "$b33batch"; then
    fail "keyinfo -p round trip did not reproduce the batch file"
fi

# A malformed batch must be ignored, not walked past its end. Upstream's
# keyinfo (i2pd-tools master) reads out of bounds on a truncated or inflated
# batch; this reader is bounds-checked and fuzz-covered by
# tests/fuzz/fuzz_b33offline.cpp.
python3 - "$b33batch" "$tmpdir" <<'PY'
import struct
import sys
src, out = sys.argv[1], sys.argv[2]
data = bytearray(open(src, "rb").read())
tail = len(data) - (35 + 2 * 134)  # 2-day batch, 134 bytes per entry
open(out + "/b33trunc.dat", "wb").write(data[:len(data) - 134])
inflated = bytearray(data)
inflated[tail + 33:tail + 35] = struct.pack(">H", 65535)
open(out + "/b33inflated.dat", "wb").write(inflated)
PY
expect_ok "keyinfo -b ignores a truncated batch" "$binary" keyinfo -b "$tmpdir/b33trunc.dat"
if grep -q '^b33 offline keys: ' "$tmpdir/stdout"; then
    fail "keyinfo -b reported a span for a truncated batch"
fi
expect_ok "keyinfo -b ignores an inflated day count" "$binary" keyinfo -b "$tmpdir/b33inflated.dat"
if grep -q '^b33 offline keys: ' "$tmpdir/stdout"; then
    fail "keyinfo -b reported a span for an inflated batch"
fi
# the online keys are untouched, so the file still loads as an offline-keys file
expect_ok "keyinfo -v still reads a truncated batch file" "$binary" keyinfo -v "$tmpdir/b33trunc.dat"
expect_match "truncated batch file still carries an offline signature" 'Offline signature' "$tmpdir/stdout"

# a RedDSA master key works too
expect_ok "keygen RedDSA for the batch" "$binary" keygen "$tmpdir/red.dat" 11
expect_ok "b33offlinekeys on a RedDSA key" "$binary" b33offlinekeys "$tmpdir/b33red.dat" "$tmpdir/red.dat" 1
expect_ok "keyinfo -b on the RedDSA batch" "$binary" keyinfo -b "$tmpdir/b33red.dat"
expect_match "keyinfo -b reports the 1-day RedDSA batch" '^b33 offline keys: 1 days, ' "$tmpdir/stdout"

expect_clean_failure "b33offlinekeys rejects zero days" "$binary" b33offlinekeys "$tmpdir/x.dat" "$keyfile" 0
expect_clean_failure "b33offlinekeys rejects too many days" "$binary" b33offlinekeys "$tmpdir/x.dat" "$keyfile" 70000
expect_clean_failure "b33offlinekeys rejects non-numeric days" "$binary" b33offlinekeys "$tmpdir/x.dat" "$keyfile" not-a-number
expect_clean_failure "b33offlinekeys rejects an offline-keys input" "$binary" b33offlinekeys "$tmpdir/x.dat" "$offlinefile" 2
expect_clean_failure "b33offlinekeys rejects a garbage key file" "$binary" b33offlinekeys "$tmpdir/x.dat" "$tmpdir/garbage.dat" 2
expect_ok "keygen ECDSA for rejection" "$binary" keygen "$tmpdir/ecdsa.dat" 1
expect_clean_failure "b33offlinekeys rejects a non-blindable key" "$binary" b33offlinekeys "$tmpdir/x.dat" "$tmpdir/ecdsa.dat" 2
expect_clean_failure "b33offlinekeys rejects identical output and input" "$binary" b33offlinekeys "$keyfile" "$keyfile" 2

# The day cap is the uint32 expiry horizon (~2106), not the 16-bit key-count
# field: 65535 used to be accepted and wrote a file whose inner offline
# signature expiry wrapped into the past, so no reader (i2pbox or i2pd) would
# load it while the command still reported success.
days_horizon=$(python3 -c 'import time; print((2**32 - 1 - int(time.time())) // 86400)')
expect_clean_failure "b33offlinekeys rejects the old 16-bit cap" "$binary" b33offlinekeys "$tmpdir/x.dat" "$keyfile" 65535
expect_match "b33offlinekeys reports a capped day count" '^days must be an integer between 1 and [0-9]+$' "$tmpdir/stderr"
reported_horizon=$(sed -n 's/^days must be an integer between 1 and \([0-9]*\)$/\1/p' "$tmpdir/stderr")
if [[ -z "$reported_horizon" ]]; then
    fail "b33offlinekeys did not report its day cap"
elif (( reported_horizon > days_horizon || reported_horizon + 1 < days_horizon )); then
    fail "b33offlinekeys day cap $reported_horizon is not the expiry horizon $days_horizon"
fi
# one day past the horizon is rejected (the horizon itself is accepted, but
# generating ~29k days takes ~20s, so the suite does not build that batch)
expect_clean_failure "b33offlinekeys rejects days past the horizon" "$binary" b33offlinekeys "$tmpdir/x.dat" "$keyfile" "$((days_horizon + 1))"

# default days (365) exercises the argc==3 path
expect_ok "b33offlinekeys defaults to 365 days" "$binary" b33offlinekeys "$tmpdir/b33default.dat" "$keyfile"
expect_match "b33offlinekeys reports 365 days" '^Address [a-z2-7]+\.b32\.i2p, 365 days$' "$tmpdir/stdout"
expect_ok "keyinfo -b on the default batch" "$binary" keyinfo -b "$tmpdir/b33default.dat"
expect_match "keyinfo -b reports the 365-day span" '^b33 offline keys: 365 days, [0-9]{8} to [0-9]{8}$' "$tmpdir/stdout"

# The committed fuzz seed is an offline-signed batch, so it carries an expiry:
# once it passes, PrivateKeys::FromBuffer rejects the file and fuzz_b33offline
# returns before reaching the batch parser, silently losing its coverage. Fail
# here (well before that happens) instead of discovering it years later.
b33_seed="$tests_dir/fuzz/corpus/b33offline/ed25519-batch.keys"
if [[ -f "$b33_seed" ]]; then
    if expect_ok "committed fuzz seed still loads" "$binary" keyinfo -b "$b33_seed"; then
        expect_match "committed fuzz seed still carries a batch" '^b33 offline keys: [0-9]+ days, [0-9]{8} to [0-9]{8}$' "$tmpdir/stdout"
        seed_last=$(sed -n 's/^b33 offline keys: .* to \([0-9]\{8\}\)$/\1/p' "$tmpdir/stdout")
        if [[ -z "$seed_last" ]]; then
            fail "committed fuzz seed has no readable batch span"
        elif ! python3 - "$seed_last" <<'PY'
import datetime
import sys
last = datetime.datetime.strptime(sys.argv[1], "%Y%m%d").replace(tzinfo=datetime.timezone.utc)
sys.exit(0 if (last - datetime.datetime.now(datetime.timezone.utc)).days >= 90 else 1)
PY
        then
            fail "committed fuzz seed expires soon ($seed_last), regenerate tests/fuzz/corpus/b33offline/ed25519-batch.keys"
        fi
    fi
fi

###############################################################################
# i2pbase64
###############################################################################

group "i2pbase64"
while read -r hex expected; do
    [[ $hex == \#* || -z $hex ]] && continue
    if ! printf '%s' "$hex" | hex_to_bin | run "$binary" i2pbase64; then
        fail "encode vector $hex -> $expected (i2pbase64 failed)"
        continue
    fi
    if ! grep -qx "$expected" "$tmpdir/stdout"; then
        fail "encode vector $hex -> $expected (got: $(cat "$tmpdir/stdout"))"
    fi
done < "$vectors_dir/i2pbase64.vectors"

while read -r hex expected; do
    [[ $hex == \#* || -z $hex ]] && continue
    if ! printf '%s' "$expected" | run "$binary" i2pbase64 -d; then
        fail "decode vector $expected -> $hex (i2pbase64 failed)"
        continue
    fi
    if ! printf '%s' "$hex" | hex_to_bin | cmp -s - "$tmpdir/stdout"; then
        fail "decode vector $expected -> $hex"
    fi
done < "$vectors_dir/i2pbase64.vectors"

# roundtrip on random bytes
head -c 2048 /dev/urandom >"$tmpdir/random.bin"
expect_ok "base64 roundtrip: encode random data" "$binary" i2pbase64 "$tmpdir/random.bin"
cp "$tmpdir/stdout" "$tmpdir/random.b64"
expect_ok "base64 roundtrip: decode random data" "$binary" i2pbase64 -d "$tmpdir/random.b64"
cp "$tmpdir/stdout" "$tmpdir/random.out"
cmp -s "$tmpdir/random.bin" "$tmpdir/random.out" || fail "base64 roundtrip mismatch on random data"

expect_failure "i2pbase64 rejects an invalid input alphabet" bash -c "printf '!!!' | '$binary' i2pbase64 -d"
expect_failure "i2pbase64 rejects an unknown flag" bash -c "printf 'aGVsbG8=' | '$binary' i2pbase64 -z -d"

###############################################################################
# x25519
###############################################################################

group "x25519"
expect_ok "x25519 generates a key pair" "$binary" x25519
expect_match "x25519 prints a public key" '^PublicKey: [A-Za-z0-9~-]+=+$' "$tmpdir/stdout"
expect_match "x25519 prints a private key" '^PrivateKey: [A-Za-z0-9~-]+=+$' "$tmpdir/stdout"

###############################################################################
# vain
###############################################################################

group "vain"
vain_out="$tmpdir/vain.dat"
expect_ok "vain finds a short prefix" "$binary" vain ej -t 2 -o "$vain_out"
test -s "$vain_out" || fail "vain did not create an output file"
expect_ok "vain output is a valid key" "$binary" keyinfo -v "$vain_out"
expect_match "vain output starts with the prefix" "^B32 Address: ej[a-z2-7]{50}\.b32\.i2p$" "$tmpdir/stdout"

# A single-threaded search must allocate its key buffer too. Upstream's fill
# loop covered threads-2..0, so -t 1 read from an unallocated pointer
# (i2pd-tools 8b63567); this drives the search on thread 0 alone.
vain_one_out="$tmpdir/vain-t1.dat"
expect_ok "vain works with a single thread" "$binary" vain ej -t 1 -o "$vain_one_out"
test -s "$vain_one_out" || fail "vain -t 1 did not create an output file"
expect_ok "vain -t 1 output is a valid key" "$binary" keyinfo -v "$vain_one_out"
expect_match "vain -t 1 output starts with the prefix" "^B32 Address: ej[a-z2-7]{50}\.b32\.i2p$" "$tmpdir/stdout"

# regex mode uses std::regex_match against the full 52-char b32 address
vain_regex_out="$tmpdir/vain-regex.dat"
expect_ok "vain regex mode" "$binary" vain '[a-z]{4}[a-z2-7]{48}' -r -t 2 -o "$vain_regex_out"
test -s "$vain_regex_out" || fail "vain regex did not create an output file"
expect_ok "vain regex output is a valid key" "$binary" keyinfo -v "$vain_regex_out"

expect_failure "vain rejects a missing pattern" "$binary" vain
expect_failure "vain rejects an unknown flag" bash -c "'$binary' vain ej -Z -o /dev/null"
expect_failure "vain rejects a non-numeric thread count" bash -c "'$binary' vain ej -t abc -o /dev/null"
expect_failure "vain rejects an out-of-range thread count" bash -c "'$binary' vain ej -t 99999999999999 -o /dev/null"
expect_ok "vain accepts a valid explicit thread count" bash -c "'$binary' vain ej -t 2 -o '$tmpdir'/vain-t2.dat"

# multi-mode: run briefly, stop with SIGINT, expect clean exit and valid keys.
# Guards two regressions: SIGINT killing the process mid-write, and the
# outer loop re-entering search with a stale suffixed output path (which
# used to spam numbered files without bound).
vain_m_dir="$tmpdir/vain-m"
mkdir -p "$vain_m_dir"
# shellcheck disable=SC2086  # wrapper intentionally word-split
$wrapper "$binary" vain ej -t 2 -m -o "$vain_m_dir/mm.dat" >"$tmpdir/stdout" 2>"$tmpdir/stderr" &
vain_m_pid=$!
sleep 3
kill -INT $vain_m_pid 2>/dev/null
if ! wait $vain_m_pid; then
    fail "vain -m did not exit cleanly after SIGINT"
fi
vain_m_count=$(find "$vain_m_dir" -name 'mm.dat*.dat' | wc -l)
(( vain_m_count >= 1 )) || fail "vain -m produced no key files (found $vain_m_count)"
# the file set must be finite and sequentially named, not unbounded spam
vain_m_files=$(find "$vain_m_dir" -type f | wc -l)
(( vain_m_files == vain_m_count )) || fail "vain -m left unexpected files ($vain_m_files files vs $vain_m_count mm*.dat)"
for f in "$vain_m_dir"/mm.dat*.dat; do
    expect_ok "vain -m output $(basename "$f") is a valid key" "$binary" keyinfo "$f"
done

###############################################################################
# regaddr
###############################################################################

group "regaddr"
expect_ok "regaddr generates a host record" "$binary" regaddr "$keyfile" myname.i2p
host_record=$(cat "$tmpdir/stdout")
# note: destination base64 ends with == before #!sig=, so the char class must
# include '=' (and the line is ~630 chars, so no trailing $ anchor)
printf '%s\n' "$host_record" | grep -qE '^myname\.i2p=[A-Za-z0-9~=-]+#!sig=[A-Za-z0-9~=-]+' \
    || fail "regaddr output format: got ${host_record:0:40}..."

expect_failure "regaddr rejects a missing address" "$binary" regaddr "$keyfile"
expect_failure "regaddr rejects a bad key file" "$binary" regaddr "$tmpdir/garbage.dat" myname.i2p

###############################################################################
# regaddr_3ld
###############################################################################

group "regaddr_3ld"
parent_key="$tmpdir/parent.dat"
expect_ok "regaddr_3ld needs a parent key" "$binary" keygen "$parent_key" 7
expect_ok "regaddr_3ld step1" "$binary" regaddr_3ld step1 "$keyfile" blog.myname.i2p
test -s "$tmpdir/stdout" || fail "regaddr_3ld step1 produced no output"
step1=$(cat "$tmpdir/stdout")
expect_ok "regaddr_3ld step2" "$binary" regaddr_3ld step2 <(printf '%s' "$step1") "$parent_key" myname.i2p
step2=$(cat "$tmpdir/stdout")
test -n "$step2" || fail "regaddr_3ld step2 produced no output"
expect_ok "regaddr_3ld step3" "$binary" regaddr_3ld step3 <(printf '%s' "$step2") "$keyfile"
test -n "$(cat "$tmpdir/stdout")" || fail "regaddr_3ld step3 produced no output"
expect_failure "regaddr_3ld step1 rejects a missing address" "$binary" regaddr_3ld step1 "$keyfile"
expect_failure "regaddr_3ld rejects an unknown step" "$binary" regaddr_3ld step9 "$keyfile" foo.i2p

###############################################################################
# regaddralias
###############################################################################

group "regaddralias"
new_keyfile="$tmpdir/new.dat"
expect_ok "regaddralias needs a fresh key" "$binary" keygen "$new_keyfile" 7
expect_ok "regaddralias generates an alias record" "$binary" regaddralias "$keyfile" "$new_keyfile" myname.i2p
alias_record=$(cat "$tmpdir/stdout")
printf '%s\n' "$alias_record" | grep -qE 'olddest=[A-Za-z0-9~-]+.*oldsig=[A-Za-z0-9~-]+' \
    || fail "regaddralias output format: got ${alias_record:0:40}..."
expect_failure "regaddralias rejects a missing address" "$binary" regaddralias "$keyfile" "$new_keyfile"

###############################################################################
# verifyhost (incl. the olddest branch covered by regaddralias)
###############################################################################

group "verifyhost"
expect_ok "verifyhost accepts a regaddr record" "$binary" verifyhost "$host_record"
expect_failure "verifyhost rejects a tampered record" "$binary" verifyhost "${host_record%?}X"
expect_ok "verifyhost accepts a regaddralias record" "$binary" verifyhost "$alias_record"
expect_failure "verifyhost rejects garbage" "$binary" verifyhost "not-a-record"

###############################################################################
# b33address
###############################################################################

group "b33address"
expect_ok "b33address from the fixed EdDSA vector" "$binary" keyinfo -d "$vectors_dir/ed25519.keys"
expected_b33=$(sed -n 1p "$vectors_dir/ed25519.b33")
b33_dest=$(cat "$tmpdir/stdout")
if ! printf '%s' "$b33_dest" | run "$binary" b33address; then
    fail "b33address from the fixed EdDSA vector failed"
    b33_out=
else
    b33_out=$(cat "$tmpdir/stdout")
fi
printf '%s\n' "$b33_out" | grep -q "^b33 address: ${expected_b33}$" || fail "b33 address mismatch (got: $b33_out)"
# The store hash rotates daily (BlindedPublicKey::GetStoreHash uses the
# current date), so the fixed vector value goes stale; assert format instead.
printf '%s\n' "$b33_out" | grep -qE "^Today's store hash: [A-Za-z0-9~-]+=+$" || fail "b33 store hash format (got: $b33_out)"

expect_ok "b33address from the fixed RedDSA vector" "$binary" keyinfo -d "$vectors_dir/reddsa.keys"
expected_red=$(sed -n 1p "$vectors_dir/reddsa.b33")
b33_red_dest=$(cat "$tmpdir/stdout")
if ! printf '%s' "$b33_red_dest" | run "$binary" b33address; then
    fail "b33address from the fixed RedDSA vector failed"
    b33_red=
else
    b33_red=$(cat "$tmpdir/stdout")
fi
printf '%s\n' "$b33_red" | grep -q "^b33 address: ${expected_red}$" || fail "RedDSA b33 address mismatch"

# keyinfo -b must agree with the b33address tool
expect_ok "keyinfo -b on the fixed vector key" "$binary" keyinfo -b "$vectors_dir/ed25519.keys"
expect_match "keyinfo -b b33 matches the b33address tool" "^b33 address: ${expected_b33}$" "$tmpdir/stdout"

###############################################################################
# famtool
###############################################################################

group "famtool"
family_cert="$tmpdir/test-family.crt"
family_key="$tmpdir/test-family.pem"
expect_ok "famtool generates a family key" "$binary" famtool -g -n testfamily -c "$family_cert" -k "$family_key"
test -s "$family_cert" || fail "famtool did not create the certificate"
test -s "$family_key" || fail "famtool did not create the private key"
test "$(stat -c '%a' "$family_key")" = "600" || fail "famtool did not create a 0600 family key"

printf 'not a router info' >"$tmpdir/invalid-router.info"
expect_clean_failure "famtool rejects an invalid router info" "$binary" famtool -V -n testfamily -c "$family_cert" -f "$tmpdir/invalid-router.info"

expect_ok "famtool generates a valid router.info" "$gen_router_info" "$keyfile" "$tmpdir/router.info"
expect_ok "famtool signs a router.info" "$binary" famtool -s -n testfamily -k "$family_key" -i "$keyfile" -f "$tmpdir/router.info"
expect_ok "famtool verifies the signed router.info" "$binary" famtool -V -n testfamily -c "$family_cert" -f "$tmpdir/router.info"
expect_match "famtool reports verified" '^verified$' "$tmpdir/stdout"
expect_clean_failure "famtool rejects the wrong family" "$binary" famtool -V -n wrongfamily -c "$family_cert" -f "$tmpdir/router.info"
expect_clean_failure "famtool rejects the wrong certificate" "$binary" famtool -V -n testfamily -c "$family_key" -f "$tmpdir/router.info"

# signed router.info must still parse as a valid router
expect_ok "signed router.info is still parseable" "$binary" routerinfo "$tmpdir/router.info"
expect_match "signed router.info reports a hash" '^Router Hash: [A-Za-z0-9~=-]+=+$' "$tmpdir/stdout"

# password-protected family keys (-P) and configurable validity (-e)
pw_key="$tmpdir/pwfam.pem"
pw_cert="$tmpdir/pwfam.crt"
expect_ok "famtool generates an encrypted family key" "$binary" famtool -g -n pwfam -c "$pw_cert" -k "$pw_key" -P s3cret -e 30
grep -q "ENCRYPTED" "$pw_key" || fail "famtool -P did not encrypt the private key"
test "$(stat -c '%a' "$pw_key")" = "600" || fail "famtool did not create a 0600 encrypted family key"
expect_ok "famtool signs with the correct password" "$binary" famtool -s -n pwfam -k "$pw_key" -P s3cret -i "$keyfile" -f "$tmpdir/router.info"
expect_ok "famtool verifies the password-protected family" "$binary" famtool -V -n pwfam -c "$pw_cert" -f "$tmpdir/router.info"
expect_failure "famtool rejects a wrong password" "$binary" famtool -s -n pwfam -k "$pw_key" -P wrong -i "$keyfile" -f "$tmpdir/router.info"
expect_failure "famtool refuses an encrypted key without a password" "$binary" famtool -s -n pwfam -k "$pw_key" -i "$keyfile" -f "$tmpdir/router.info"
expect_failure "famtool rejects -e 0" "$binary" famtool -g -n e0fam -c "$tmpdir/e0.crt" -k "$tmpdir/e0.pem" -e 0
expect_failure "famtool rejects a non-numeric -e" "$binary" famtool -g -n eafam -c "$tmpdir/ea.crt" -k "$tmpdir/ea.pem" -e abc

# -P -: passphrase from stdin (never visible in argv/process lists)
stdin_key="$tmpdir/stdinfam.pem"
stdin_cert="$tmpdir/stdinfam.crt"
expect_ok "famtool generates an encrypted key with -P -" bash -c "printf 's3cret\n' | '$binary' famtool -g -n stdinfam -c '$stdin_cert' -k '$stdin_key' -P -"
grep -q "ENCRYPTED" "$stdin_key" || fail "famtool -P - did not encrypt the private key"
expect_ok "famtool signs with the -P - password" bash -c "printf 's3cret\n' | '$binary' famtool -s -n stdinfam -k '$stdin_key' -P - -i '$keyfile' -f '$tmpdir/router.info'"
expect_ok "famtool verifies the -P - family" "$binary" famtool -V -n stdinfam -c "$stdin_cert" -f "$tmpdir/router.info"
expect_failure "famtool rejects a wrong -P - password" bash -c "printf 'wrong\n' | '$binary' famtool -s -n stdinfam -k '$stdin_key' -P - -i '$keyfile' -f '$tmpdir/router.info'"
expect_clean_failure "famtool rejects an empty stdin with -P -" bash -c "printf '' | '$binary' famtool -g -n nofam -c '$tmpdir/no.crt' -k '$tmpdir/no.key' -P -"

# overwrite protection (family keys must not be silently clobbered)
expect_failure "famtool refuses to overwrite an existing key" "$binary" famtool -g -n testfamily -c "$tmpdir/ow.crt" -k "$family_key"
expect_failure "famtool refuses to overwrite an existing cert" "$binary" famtool -g -n testfamily -c "$family_cert" -k "$tmpdir/ow.pem"
expect_ok "famtool generates a fresh family after removal" bash -c "rm -f '$tmpdir/ow2.pem' '$tmpdir/ow2.crt'; '$binary' famtool -g -n ow2fam -c '$tmpdir/ow2.crt' -k '$tmpdir/ow2.pem'"

###############################################################################
# routerinfo
###############################################################################

group "routerinfo"
expect_ok "routerinfo parses a non-published router.info" "$binary" routerinfo "$tmpdir/router.info"
expect_match "routerinfo reports a hash" '^Router Hash: [A-Za-z0-9~=-]+=+$' "$tmpdir/stdout"

# only a published router.info carries the NTCP2 address section
expect_ok "routerinfo generates a published router.info" "$gen_router_info" "$keyfile" "$tmpdir/published.info" 1.2.3.4
expect_ok "routerinfo parses the published router.info" "$binary" routerinfo "$tmpdir/published.info"
expect_match "routerinfo shows the NTCP2 address" '^NTCP2: 1\.2\.3\.4$' "$tmpdir/stdout"
expect_failure "routerinfo rejects flags-only invocation" "$binary" routerinfo -6
expect_failure "routerinfo rejects firewall flag without a file" "$binary" routerinfo -fp

expect_ok "routerinfo -fp emits iptables rules" "$binary" routerinfo -fp "$tmpdir/published.info"
expect_match "routerinfo -fp emits an ACCEPT rule" ' -A OUTPUT -p tcp -d 1\.2\.3\.4 --dport 12345 -j ACCEPT' "$tmpdir/stdout"

expect_failure "routerinfo rejects garbage" "$binary" routerinfo "$tmpdir/garbage.dat"
expect_failure "routerinfo rejects a missing file" "$binary" routerinfo "$tmpdir/nope.info"

###############################################################################
# autoconf_i2pd (non-interactive: feed answers on stdin)
###############################################################################

group "autoconf_i2pd"
# non-interactive: feed answers on stdin; the tool emits CRLF line endings and
# grep -E cannot express \r, so strip CR before matching
# run inside $tmpdir: the tool writes its config files into the CWD and must
# not pollute the repository root (binary is absolute, so the cd is safe)
if ! ( cd "$tmpdir" \
    && printf 'en\n2\n4\n5\n12345\n1\n1\n1\nN\nN\nN\n' | run "$binary" autoconf_i2pd ); then
    fail "autoconf_i2pd exited non-zero"
fi
if grep -qiE 'error|exception|panic|terminat' "$tmpdir/stderr"; then
    fail "autoconf_i2pd failed with errors: $(head -3 "$tmpdir/stderr")"
fi
tr -d '\r' < "$tmpdir/stdout" | grep -qE '^daemon=true$' \
    || fail "autoconf_i2pd does not emit daemon=true"

# Russian questionnaire: д/н are two-byte UTF-8 tokens. AskYN used to read one
# char, so none of the Cyrillic answers matched and the questionnaire
# desynchronised. Feed a complete normal-path run and check the output.
ac_ru="$tmpdir/ac-ru.conf"
if ! ( cd "$tmpdir" \
    && printf 'ru\n1\nн\nн\nн\nн\nн\nн\nд\nн\nн\n-\nн\nн\n-\n-\nд\nн\n0\n-\nн\n-\n' \
       | run "$binary" autoconf_i2pd -o ac-ru.conf ); then
    fail "autoconf_i2pd rejected Cyrillic y/n answers"
fi
tr -d '\r' < "$ac_ru" | grep -q '^ipv4=true$' \
    || fail "autoconf_i2pd Cyrillic config lacks ipv4=true"
tr -d '\r' < "$ac_ru" | grep -q '^enabled=true$' \
    || fail "autoconf_i2pd Cyrillic config lacks ntcp2 enabled=true"

###############################################################################
# bug-fix regressions (round of 2026-08: hardening + input validation)
###############################################################################

group "fix-regressions"
# directories must not crash the readers (was bad_alloc abort)
expect_failure "keyinfo rejects a directory" "$binary" keyinfo "$tmpdir"
expect_failure "regaddr rejects a directory" "$binary" regaddr "$tmpdir" myname.i2p
expect_clean_failure "keyinfo rejects a directory cleanly" "$binary" keyinfo "$tmpdir"

# address-name injection (was accepted verbatim)
expect_failure "regaddr rejects ';' in the address" "$binary" regaddr "$keyfile" 'bad;name'
expect_failure "regaddr rejects a 300-char address" "$binary" regaddr "$keyfile" "$(python3 -c 'print("x"*300)')"
expect_ok "regaddr accepts a dotted address" "$binary" regaddr "$keyfile" sub.myname.i2p

# offlinekeys hardening
expect_failure "offlinekeys rejects RSA transient type" "$binary" offlinekeys "$tmpdir/rsa-off.dat" "$keyfile" 4 30
test ! -e "$tmpdir/rsa-off.dat" || fail "offlinekeys produced a file for a rejected RSA type"
expect_ok "offlinekeys generates a first offline file" "$binary" offlinekeys "$tmpdir/off1.dat" "$keyfile" 7 1
expect_failure "offlinekeys rejects an offline input (nested)" "$binary" offlinekeys "$tmpdir/off2.dat" "$tmpdir/off1.dat" 7 30
expect_failure "offlinekeys rejects in-place conversion" "$binary" offlinekeys "$keyfile" "$keyfile" 7 30

# keygen overwrite protection and option-like names
expect_failure "keygen refuses to overwrite an existing key" "$binary" keygen "$keyfile"
expect_failure "keygen rejects a -- option as filename" "$binary" keygen --bogus

# signature type name parsing (exact match, no substring)
expect_failure "keygen rejects a substring signature name" "$binary" keygen "$tmpdir/s1.dat" NOTP256
expect_ok "keygen accepts the ECDSA-P521 full name" "$binary" keygen "$tmpdir/s2.dat" ECDSA-P521
expect_match "keygen ECDSA-P521 resolves" 'ECDSA-P521 \(3\)' "$tmpdir/stdout"
expect_ok "keygen accepts the ED25519 short alias" "$binary" keygen "$tmpdir/s3.dat" ED25519
expect_match "keygen ED25519 alias resolves" 'ED25519-SHA512 \(7\)' "$tmpdir/stdout"
expect_ok "keygen accepts the RED25519 short alias" "$binary" keygen "$tmpdir/s4.dat" RED25519
expect_match "keygen RED25519 alias resolves" 'RED25519-SHA512 \(11\)' "$tmpdir/stdout"
expect_ok "keygen accepts the P256 short alias" "$binary" keygen "$tmpdir/s5.dat" P256
expect_match "keygen P256 alias resolves" 'ECDSA-P256 \(1\)' "$tmpdir/stdout"

# i2pbase64 input validation
# shellcheck disable=SC2086  # wrapper intentionally word-split
printf 'ABCa\r\nBCDb\r\n' | $wrapper "$binary" i2pbase64 -d >"$tmpdir/crlf.raw"
# shellcheck disable=SC2086
if ! printf 'ABCaBCDb' | $wrapper "$binary" i2pbase64 -d | cmp -s - "$tmpdir/crlf.raw"; then
    fail "i2pbase64 CRLF multi-line decode differs from single-line"
fi
expect_failure "i2pbase64 rejects '+' in the alphabet" bash -c "printf 'ABCaBCDbABCaBCDb++' | '$binary' i2pbase64 -d"
expect_failure "i2pbase64 rejects a directory input" "$binary" i2pbase64 -d "$tmpdir"

# b33address trailing garbage (was silently accepted)
dest=$(cat "$vectors_dir/ed25519.dest")
expect_failure "b33address rejects trailing garbage" bash -c "printf '%sXXXX' '$dest' | '$binary' b33address"
expect_failure "x25519 rejects unknown arguments" "$binary" x25519 --bogus

# vain input validation (was: infinite loop / SIGABRT)
expect_failure "vain rejects a non-b32 pattern" $wrapper timeout 20 "$binary" vain 9x -t 1 -o "$tmpdir/v9.dat"
expect_failure "vain rejects an invalid regex" $wrapper timeout 20 "$binary" vain '(' -r -t 1 -o "$tmpdir/vr.dat"
expect_failure "vain rejects a removed -s option" $wrapper timeout 20 "$binary" vain ab -s 1 -t 1 -o "$tmpdir/vs.dat"

# famtool family-name case insensitivity (sign MiXeDFam, verify mixedfam)
expect_ok "famtool generates the mixed-case family" "$binary" famtool -g -n MiXeDFam -c "$tmpdir/mc.crt" -k "$tmpdir/mc.pem"
expect_ok "famtool signs with the mixed-case family" "$binary" famtool -s -n MiXeDFam -k "$tmpdir/mc.pem" -i "$keyfile" -f "$tmpdir/router.info"
expect_ok "famtool verifies with a differently-cased family" "$binary" famtool -V -n mixedfam -c "$tmpdir/mc.crt" -f "$tmpdir/router.info"

# autoconf EOF must fail fast (was: infinite prompt storm)
if ( cd "$tmpdir" && printf '' | run "$binary" autoconf_i2pd ); then
    fail "autoconf_i2pd accepted empty stdin"
fi
if (( $(wc -c < "$tmpdir/stdout") > 100000 )); then
    fail "autoconf_i2pd output storm on EOF"
fi

# -o writes the config directly (no save-name prompt that would swallow the
# next stdin answer) and refuses to clobber an existing file
ac_out="$tmpdir/ac-out.conf"
if ! ( cd "$tmpdir" && printf 'en\n2\n' | run "$binary" autoconf_i2pd -o ac-out.conf ); then
    fail "autoconf_i2pd -o (yggdrasil preset) exited non-zero"
fi
tr -d '\r' < "$ac_out" | grep -q '^meshnets.yggdrasil=true$' || fail "autoconf_i2pd -o config lacks yggdrasil flag"
expect_failure "autoconf_i2pd -o refuses to overwrite" \
    bash -c "cd '$tmpdir' && printf 'en\n2\n' | '$binary' autoconf_i2pd -o ac-out.conf"

# truncated answers mid-questionnaire must exit non-zero and save nothing
rm -f "$tmpdir/ac-trunc.conf"
if ( cd "$tmpdir" && printf 'en\n1\nn\nn\nn\nn\nn\nn\n' | run "$binary" autoconf_i2pd -o ac-trunc.conf ); then
    fail "autoconf_i2pd accepted truncated answers with a zero exit code"
fi
test ! -e "$tmpdir/ac-trunc.conf" || fail "autoconf_i2pd saved a config despite truncated input"

###############################################################################
# ctl: I2PControl JSON-RPC client against a local TLS mock
###############################################################################

group "ctl"
if command -v openssl >/dev/null 2>&1; then
    ctl_dir="$tmpdir/ctl"
    mkdir -p "$ctl_dir"
    openssl req -x509 -newkey rsa:2048 -nodes \
        -keyout "$ctl_dir/key.pem" -out "$ctl_dir/cert.pem" -days 1 \
        -subj "/CN=127.0.0.1" -addext "subjectAltName=IP:127.0.0.1" >/dev/null 2>&1

    python3 "$tests_dir/mock_i2pcontrol.py" --cert "$ctl_dir/cert.pem" --key "$ctl_dir/key.pem" \
        --port-file "$ctl_dir/port" >"$ctl_dir/server.log" 2>&1 &
    ctl_pid=$!
    for _ in $(seq 1 100); do
        [[ -s "$ctl_dir/port" ]] && break
        sleep 0.05
    done
    ctl_port=$(cat "$ctl_dir/port" 2>/dev/null || true)
    if [[ -z "$ctl_port" ]]; then
        fail "mock I2PControl server did not start"
        cat "$ctl_dir/server.log" >&2 || true
    else
        export I2PCONTROL_URL="https://127.0.0.1:$ctl_port/"
        export I2PCONTROL_PASSWORD="itoopie"

        expect_ok "ctl info" "$binary" ctl info
        expect_match "ctl info uptime" '^Uptime: 1 day, 1:01:01$' "$tmpdir/stdout"
        expect_match "ctl info status" '^Status: OK$' "$tmpdir/stdout"
        expect_match "ctl info bandwidth" '^Received: 1024\.0KB \(2\.0KB B/s\)  /  Sent: 2\.0MB \(1024B B/s\)$' "$tmpdir/stdout"
        expect_match "ctl info peers" '^Known routers: 123  /  Active: 45$' "$tmpdir/stdout"
        expect_match "ctl info interface on" '^- HTTPProxy: ON$' "$tmpdir/stdout"
        expect_match "ctl info interface off" '^- SOCKS: OFF$' "$tmpdir/stdout"
        expect_match "ctl info server tunnel" '^- mysite example\.i2p:8080$' "$tmpdir/stdout"

        expect_ok "ctl raw_info" "$binary" ctl raw_info RouterInfo
        expect_match "ctl raw_info emits one JSON object" '^\{"RouterInfo": \{"i2p\.router\.uptime": 90061000' "$tmpdir/stdout"

        expect_ok "ctl exec" "$binary" ctl exec Echo '{"Value":"x"}'
        expect_match "ctl exec pretty result" '^  "Value": "x",$' "$tmpdir/stdout"

        expect_ok "ctl exec -j" "$binary" ctl exec -j Echo '{"Value":"x"}'
        expect_match "ctl exec -j raw reply" '"result": \{' "$tmpdir/stdout"

        expect_clean_failure "ctl rejects a bad password" env I2PCONTROL_PASSWORD=wrong "$binary" ctl info
        expect_match "ctl bad password message" 'Invalid password' "$tmpdir/stderr"

        expect_clean_failure "ctl rejects a bad params JSON" "$binary" ctl exec Echo 'not-json'
        expect_match "ctl bad params message" 'parameters should be a valid JSON object' "$tmpdir/stderr"

        expect_clean_failure "ctl surfaces an RPC error" "$binary" ctl exec NoSuchMethod '{}'
        expect_match "ctl RPC error message" 'Method not found' "$tmpdir/stderr"

        expect_clean_failure "ctl reports an unreachable URL" \
            env I2PCONTROL_URL="https://127.0.0.1:1/" "$binary" ctl info

        unset I2PCONTROL_URL I2PCONTROL_PASSWORD
        kill "$ctl_pid" 2>/dev/null || true
        wait "$ctl_pid" 2>/dev/null || true
    fi
else
    echo "skip: openssl not available, ctl TLS mock not started" >&2
fi

###############################################################################

if (( fails > 0 )); then
    printf '\nFAIL: %d test group(s) failed\n' "$fails" >&2
    exit 1
fi
printf 'PASS: CLI regression tests\n'
