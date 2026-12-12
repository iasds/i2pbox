# i2pbox

**All [i2pd-tools](https://github.com/PurpleI2P/i2pd-tools) in a single binary.**

The original i2pd-tools builds **15 separate binaries**. i2pbox merges them into one:

```
Before: 15 binaries, 15 compilations
After:  1 binary, 1 make, 16 subcommands
```

## I2P ecosystem positioning

i2pbox is an I2P **data-format toolkit**: it creates and inspects the
standard I2P data structures (keys, destinations, addresses, records) that
every router implementation speaks. Only `autoconf_i2pd` is i2pd-specific
(it generates an `i2pd.conf`); the other 14 commands interoperate with any
I2P implementation — i2pd (C++), i2p-java (Java), go-i2p (Go) and emissary
(Rust). CI cross-validates keygen/i2pbase64/keyinfo/routerinfo outputs
against those implementations (`make interop` locally, `interop` job in CI).
See [docs/INTEROP.md](docs/INTEROP.md) for the compatibility matrix and the
per-implementation private-key file formats.

## Quick Start

```bash
git clone --recurse-submodules https://github.com/iasds/i2pbox.git
cd i2pbox

# Debian/Ubuntu
sudo apt install build-essential libssl-dev libboost-program-options-dev zlib1g-dev

# macOS
brew install openssl@3 boost zlib

make -j$(nproc)
sudo make install

i2pbox help
```

## Commands

| Command | Description |
|---|---|
| `keygen` | Generate random I2P keys |
| `keyinfo` | Display info about a private key |
| `vain` | Generate vanity .b32.i2p address |
| `famtool` | Router family: generate, sign, or verify |
| `routerinfo` | Display router info (hosts, ports, firewall rules) |
| `regaddr` | Register an I2P address |
| `regaddr_3ld` | Register a 3LD address (3-step process) |
| `regaddralias` | Register an address alias |
| `i2pbase64` | Encode/decode I2P Base64 |
| `offlinekeys` | Generate offline signing keys |
| `b33offlinekeys` | Generate per-day keys for an encrypted LeaseSet |
| `b33address` | Convert Base64 destination to b33 address |
| `x25519` | Generate X25519 key pair for encrypted LeaseSet |
| `verifyhost` | Verify host record signature |
| `autoconf_i2pd` | Interactive i2pd.conf generator |
| `ctl` | Control a running i2pd over I2PControl |

## Usage

### keygen

```
i2pbox keygen <output-file> [signature-type]
```

| Arg | Default | Description |
|---|---|---|
| `output-file` | *(required)* | Path to save the key file |
| `signature-type` | `7` (EdDSA) | `0`=DSA, `1`=ECDSA-P256, `3`=ECDSA-P521, `7`=EdDSA, `11`=RedDSA |

RSA types (`4`=RSA-2048, `5`=RSA-3072, `6`=RSA-4096) are rejected with a warning and fall back to EdDSA.

```bash
i2pbox keygen router.keys           # EdDSA (default)
i2pbox keygen server.keys 11        # RedDSA (for encrypted LeaseSet)
```

### keyinfo

```
i2pbox keyinfo [-v] [-d] [-p] [-b] <keyfile>
```

| Flag | Output |
|---|---|
| *(none)* | `.b32.i2p` address |
| `-v` | Full details: destination, hash, b32, signature type, encryption type, offline status |
| `-d` | Base64 destination (public key) |
| `-p` | Base64 private key, including a b33 offline-keys batch that parses (a corrupt tail is dropped, upstream re-emits it verbatim) |
| `-b` | Blinded b33 address (for encrypted LeaseSet) + b33 offline-keys batch span, if present |

```bash
i2pbox keyinfo router.keys          # → abcdef....b32.i2p
i2pbox keyinfo -v router.keys       # verbose
i2pbox keyinfo -d router.keys | i2pbox b33address   # pipe to b33
```

### vain

```
i2pbox vain <pattern> [-r] [-t threads] [-o output] [-m]
```

| Flag | Description |
|---|---|
| `pattern` | Text prefix or regex pattern |
| `-r` | Treat pattern as regex |
| `-t N` | Threads (default: all cores) |
| `-o path` | Output file (default: `<address>.dat`) |
| `-m` | Multi-mode: keep finding after first match |

Only EdDSA (type 7) can be searched; upstream's `-s` flag never accepted
another value, and i2pbox rejects it instead of failing later.

```bash
i2pbox vain i2p -t 4               # prefix match, 4 threads
i2pbox vain '^[a-z]2p' -r -t 8     # regex match
i2pbox vain i2p -t 4 -m            # multi-mode (Ctrl+C to stop)
```

### famtool

```
i2pbox famtool -g -n <name> -c <cert> -k <key>
i2pbox famtool -s -n <name> -k <key> -i <router.keys> -f <router.info>
i2pbox famtool -V -n <name> -c <cert> -f <router.info>
```

| Flag | Description |
|---|---|
| `-g` | Generate a new family signing key and certificate |
| `-s` | Sign a router.info with the family key |
| `-V` | Verify a signed router.info |
| `-n name` | Family name |
| `-c file` | Certificate file (.crt) |
| `-k file` | Private key file (.key) |
| `-i file` | Router keys (for signing) |
| `-f file` | Router info file |
| `-P password` | Encrypt (with `-g`) or decrypt (with `-s`) the private key (AES-256-CBC). Without it the legacy unencrypted PEM format is used. `-P -` reads the password from stdin (first line) so it never appears in the process list. |
| `-e days` | Certificate validity in days (with `-g`), default 3650 = 10 years |
| `-v` | Verbose |

```bash
i2pbox famtool -g -n myfam -c myfam.crt -k myfam.key
printf 'secret\n' | i2pbox famtool -g -n myfam -c myfam.crt -k myfam.key -P -   # encrypted key, password via stdin
i2pbox famtool -s -n myfam -k myfam.key -i router.keys -f router.info
printf 'secret\n' | i2pbox famtool -s -n myfam -k myfam.key -P - -i router.keys -f router.info   # encrypted key
i2pbox famtool -V -n myfam -c myfam.crt -f router.info
```

### routerinfo

```
i2pbox routerinfo [-6] [-f] [-p] [-y] <router.info> [...]
```

| Flag | Description |
|---|---|
| *(none)* | Router hash + IPv4 addresses |
| `-6` | Include IPv6 addresses |
| `-f` | Generate iptables ACCEPT rules |
| `-p` | Include port numbers |
| `-y` | Include Yggdrasil addresses |

```bash
i2pbox routerinfo /var/lib/i2pd/router.info
i2pbox routerinfo -fp /var/lib/i2pd/netDb/r*.dat   # firewall rules
```

### regaddr

```
i2pbox regaddr <keyfile> <address>
```

Generates a signed registration string. Submit the output to an I2P registrar.

```bash
i2pbox regaddr router.keys myname.i2p
# → myname.i2p=<base64>#!sig=<signature>
```

### regaddr_3ld

```
i2pbox regaddr_3ld step1 <privkey> <address>
i2pbox regaddr_3ld step2 <step1-file> <parent-key> <parent-address>
i2pbox regaddr_3ld step3 <step2-file> <privkey>
```

Three-step process for subdomain registration (e.g. `blog.mydomain.i2p`).

```bash
i2pbox regaddr_3ld step1 router.keys blog.myname.i2p > step1.txt
i2pbox regaddr_3ld step2 step1.txt parent.keys myname.i2p > step2.txt
i2pbox regaddr_3ld step3 step2.txt router.keys > registration.txt
```

### regaddralias

```
i2pbox regaddralias <old-keyfile> <new-keyfile> <address>
```

Links a new key to an existing address (key rotation).

```bash
i2pbox keygen new-keys.dat
i2pbox regaddralias old-keys.dat new-keys.dat myname.i2p
```

### i2pbase64

```
i2pbox i2pbase64 [-d] [file]
```

| Flag | Description |
|---|---|
| *(none)* | Encode stdin/file to I2P Base64 |
| `-d` | Decode Base64 to raw bytes |

I2P uses a custom Base64 alphabet (`-` and `~` instead of `+` and `/`, with no `=` padding).

```bash
echo "hello" | i2pbox i2pbase64             # encode
echo "aGVsbG8K" | i2pbox i2pbase64 -d       # decode
i2pbox i2pbase64 binary-file.dat            # encode file
```

### offlinekeys

```
i2pbox offlinekeys <output> <master-keyfile> [sig-type] [days]
```

| Arg | Default | Description |
|---|---|---|
| `output` | *(required)* | Output file for offline keys |
| `master-keyfile` | *(required)* | Master private key |
| `sig-type` | `7` (EdDSA) | Transient signature type |
| `days` | `365` | Validity in days |

```bash
i2pbox offlinekeys offline.dat router.keys 7 90   # valid 90 days
```

### b33offlinekeys

```
i2pbox b33offlinekeys <output> <master-keyfile> [days]
```

Per-day keys that let a router publish an encrypted LeaseSet (a b33 address) without holding the destination's signing key. The output bundles an offline-signed inner key (valid exactly as long as the batch) with the per-day blinded transients; the destination must be Ed25519 or RedDSA. `keyinfo -b` on the output file reports the batch span.

The day count is capped by the 32-bit expiry format, not just by the 16-bit key-count field: `days` must be between 1 and `(UINT32_MAX - now) / 86400` (28,992 on 2026-09-21, one less each day). A larger count would wrap the per-day expiries into the past and write a file no reader loads, so it is rejected up front. `keyinfo -p` keeps the batch, so a `-p` round trip reproduces the file.

```bash
i2pbox b33offlinekeys b33batch.dat router.keys 365
# → Address abcdef....b32.i2p, 365 days
#   Give the router this file and keep the destination keys offline:
#     keys = b33batch.dat
#     i2cp.leaseSetType = 5
```

Ported from upstream `b33offlinekeys` (i2pd-tools PR #124); the batch layout matches upstream, and the i2pd-side reader and LeaseSet consumer shipped in i2pd 3.0.0 (2026-10-20) (`libi2pd/Identity.h`, `libi2pd/LeaseSet.cpp`), so a router on 3.0.0 or later can publish b33 addresses from these files.

### b33address

```
i2pbox b33address
```

Reads Base64 destination from stdin, outputs blinded b33 address + today's store hash. Used for encrypted LeaseSet (LS2).

```bash
i2pbox keyinfo -d router.keys | i2pbox b33address
# → b33 address: abcdef....b32.i2p
#   Today's store hash: XxYyZz...
```

### x25519

```
i2pbox x25519
```

Generates an X25519 key pair for encrypted LeaseSet authentication (LeaseSet Type 5).

```bash
i2pbox x25519
# → PublicKey: KB0fGMGzCMz...
#   PrivateKey: iGXVPyaik9m...

# Server i2pd.conf:
#   i2cp.leaseSetType = 5
#   i2cp.leaseSetAuthType = 1
#   i2cp.leaseSetClient.dh.210 = client:PublicKey

# Client tunnels.conf:
#   i2cp.leaseSetPrivKey = PrivateKey
```

### verifyhost

```
i2pbox verifyhost '<host-record>'
```

Verifies the cryptographic signature on a host registration record. Silent on success (exit 0); prints error on failure.

```bash
RECORD=$(i2pbox regaddr router.keys myname.i2p)
i2pbox verifyhost "$RECORD"
```

### autoconf_i2pd

```
i2pbox autoconf_i2pd [-o output.conf]
```

Interactive wizard that generates an `i2pd.conf`. Supports English and Russian. Prompts for network type, IP version, bandwidth, ports, floodfill mode, transit settings, and more.

```bash
i2pbox autoconf_i2pd
# scripted use: feed answers on stdin, write straight to a file
printf 'en\n2\n' | i2pbox autoconf_i2pd -o i2pd.conf
```

With `-o` the config is written directly to the given file (refuses to overwrite) instead of prompting for a save name at the end. If stdin runs out before all questions are answered, the tool exits non-zero and saves nothing.

### ctl

```
i2pbox ctl [--url URL] [--password PASSWORD] <info | raw_info [METHOD...] | exec METHOD '<json>'>
```

Native port of upstream `scripts/i2pdctl`: JSON-RPC 2.0 over TLS to i2pd's
I2PControl endpoint. The certificate is not verified, matching upstream's
`ssl._create_unverified_context()` (I2PControl binds to localhost with a
self-signed cert). No Python runtime is needed.

| Setting | Default | Override |
|---|---|---|
| URL | `https://127.0.0.1:7650/` | `I2PCONTROL_URL` or `--url` |
| Password | `itoopie` | `I2PCONTROL_PASSWORD` or `--password` |
| Password from stdin | — | `--password -` (first line, keeps it out of the process list) |

| Action | Output |
|---|---|
| `info` | Router status, interfaces, client/server tunnels |
| `raw_info [METHOD...]` | Raw JSON for `RouterInfo` / `ClientServicesInfo` |
| `exec METHOD '<json>'` | Call any I2PControl method; `-j` prints the raw reply |

```bash
i2pbox ctl info
i2pbox ctl raw_info RouterInfo
i2pbox ctl exec RouterInfo '{}'
printf 'secret\n' | i2pbox ctl --password - info
```

Exit codes: 0 ok, 1 usage, 2 network/TLS, 3 RPC or authentication error.
Upstream crashes on `exec -j` (it reads `.text` from a dict); i2pbox prints
the reply and exits 3 on a JSON-RPC error.

## Testing

```bash
make test              # regression suite (tests/test_cli.sh): 16 subcommands, cross-tool chains, golden vectors
make bench             # perf baseline: 100x keygen/keyinfo/i2pbase64 + vain smoke (~2s)
make fuzz-smoke        # local corpus smoke (no clang required)
make fuzz-build && ./tests/fuzz/run_fuzz_smoke.sh 15   # libFuzzer smoke (clang)
make build-tsan        # full binary with ThreadSanitizer (i2pbox.tsan) for race auditing
make interop           # cross-validate against go-i2p / emissary / i2p-java (needs Go/Rust/JDK)

# verify the vain threaded search under TSan (setarch -R works around
# TSan's high-entropy-ASLR incompatibility):
./tests/test_cli.sh ./i2pbox.tsan
```

CI runs `test` (normal + ASan/UBSan with leak detection), `fuzz-smoke`, `cppcheck` (static analysis of repo sources), and `interop` on every push — see [.github/workflows/ci.yml](.github/workflows/ci.yml).

### Shell completion

```bash
source contrib/completion/bash/i2pbox   # bash
# zsh: copy contrib/completion/zsh/_i2pbox to $fpath, or install it:
# sudo make install   # puts both completions under $PREFIX/share
```

## See also

- [SECURITY.md](SECURITY.md) — vulnerability reporting
- [CHANGELOG.md](CHANGELOG.md) — release notes
- [CONTRIBUTING.md](CONTRIBUTING.md) — dev loop, style, sanitizer flags, test expectations
- [docs/INTEROP.md](docs/INTEROP.md) — per-implementation compatibility matrix

## Build

Dependencies: g++/clang (C++20), OpenSSL, Boost (program_options), zlib.

```bash
git clone --recurse-submodules https://github.com/iasds/i2pbox.git
cd i2pbox
make -j$(nproc)
sudo make install          # → /usr/local/bin/i2pbox (+ shell completions)
# packaging: make install DESTDIR=/tmp/pkg PREFIX=/usr
# minimal footprint: sudo make install-strip   (strips ~60MB → ~5MB)
```

First build compiles `libi2pd.a` from the i2pd submodule (~2 minutes).

CMake is the packaging path (same sources, same pinned libi2pd):

```bash
cmake -S . -B build -DCMAKE_BUILD_TYPE=Release
cmake --build build -j$(nproc)
ctest --test-dir build --output-on-failure   # runs the same regression suite
sudo cmake --install build                   # honors CMAKE_INSTALL_PREFIX
```

### Platform support

Linux is the only platform with the full regression suite (it needs GNU
`stat -c` and `timeout`). macOS and FreeBSD are built by CI through CMake and
smoke-tested (`--version`, `keygen`, `keyinfo`). Windows has a CMake/Makefile
branch and the `ctl` command uses Winsock, but no CI job runs it; treat it as
best-effort.

| Platform | Build | CI |
|---|---|---|
| Linux (glibc) | ✅ Makefile + CMake | regression suite + ASan/UBSan |
| macOS (Homebrew, openssl@3) | ✅ CMake | build + smoke |
| FreeBSD | ✅ CMake | build |
| Windows (MSYS2/clang64) | ⚠️ best-effort | ❌ |

## Comparison

| | i2pd-tools | i2pbox |
|---|---|---|
| **Binaries** | 15 separate | 1 |
| **Compile** | 15 link invocations | 1 |
| **Stripped size** | ~70 MB | ~5.2 MB |
| **Usage** | `./toolname args` | `i2pbox toolname args` |
| **Output** | — | same upstream logic, regression-tested (interop chains + golden vectors) |

## FAQ

### Behavioral differences?

Each subcommand is built from the same upstream i2pd-tools logic, and the file
formats are identical: `make interop` plus the command-by-command parity run
recorded in `docs/VALIDATION-2026-08.md` (section 13), the upstream re-check
against i2pd-tools `ca7ece8` (section 14) check that read-only
commands print the same output, deterministic writers produce the same bytes,
and each implementation reads the other's files. What differs is diagnostics
and hardening:

- **`-h`/`--help` on every subcommand.** Upstream has no help flag for keygen
  (it writes a file named `--help`), regaddr, regaddr_3ld, routerinfo,
  b33address, verifyhost or autoconf_i2pd.
- **Diagnostics go to stderr and exit non-zero.** Upstream mostly prints errors
  to stdout, and `keyinfo -b` on a destination type with no b33 address exits 0
  after complaining.
- **keygen's RSA fallback.** RSA signature types warn and generate EdDSA
  (upstream generates RSA, which no I2P router accepts).
- **`b33address`** prompts only on a TTY so `keyinfo -d | b33address` stays
  clean, prompts on stderr, and caps stdin at 8 KiB.
- **`autoconf_i2pd`** exits non-zero when stdin runs out instead of looping;
  upstream's build prints ~299k lines and then segfaults on its own pinned
  libi2pd.
- **`famtool`** adds `-P` (password) and `-e` (validity), see above.
- **`b33offlinekeys`**: day counts are capped at the 32-bit expiry horizon
  (upstream accepts up to 65,535 and silently writes a batch whose expiries
  wrapped into the past), errors go to stderr with distinct exit codes, output
  files are 0600, non-blindable destinations are rejected up front, and key
  material is cleansed on failure paths. The batch layout itself is
  byte-identical to upstream.
- **`keyinfo -b`** uses a bounds-checked batch reader; upstream's walks past the
  end of a truncated or inflated batch (ASan heap-buffer-overflow). For the same
  reason `keyinfo -p` keeps a batch that parses (matching upstream byte for
  byte) but drops a corrupt one, which upstream copies back verbatim.
- **Stricter parsing**: i2pbox pins a newer libi2pd, so `routerinfo` rejects
  input that is not a router.info, where upstream's older pin prints a router
  hash computed from garbage.

The regression suite (`tests/test_cli.sh`) covers all 16 subcommands with
cross-tool interoperability chains (regaddr → verifyhost, keygen → keyinfo,
offlinekeys → keyinfo, b33offlinekeys → keyinfo -b, famtool sign → verify),
golden vectors, and format assertions. CI runs it on both a normal build and an
ASan/UBSan build with leak detection.

### Alias original names?

```bash
alias keygen='i2pbox keygen'
alias keyinfo='i2pbox keyinfo'
alias vain='i2pbox vain'
# ...
```
