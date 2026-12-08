# sdcreds

Read and write the [systemd credential](https://systemd.io/CREDENTIALS/) format
(`systemd-creds encrypt` / `decrypt`) from Go, with a command line and a helper
that gives an s6-supervised service the same `$CREDENTIALS_DIRECTORY` that
`LoadCredentialEncrypted=` gives a systemd unit.

Supported keys: **null**, **host** (`/var/lib/systemd/credential.secret`) and
**host-scoped** (`--uid`/`--user`), and, to **decrypt** only, TPM2 (see below).
TPM2 modes that need a PIN, a public-key policy or pcrlock are refused with
`*UnsupportedModeError` (the flags are refused by the CLI; a public-key
credential is recognised by its key id); nothing is guessed. A sealed blob
carrying an encrypted seed (an imported object, which `systemd-creds encrypt`
does not produce) is refused with `*UnsupportedModeError` too.

## TPM2 credentials

`sdcreds decrypt` opens credentials sealed by `systemd-creds encrypt
--with-key=tpm2` and `--with-key=host+tpm2`, in pure Go (`CGO_ENABLED=0`),
with neither systemd nor the `systemd-creds` binary: package `tpm2unseal` drives
the TPM through [go-tpm2](https://github.com/go-tpm2/tpm2). Sealing a TPM2
credential stays with `systemd-creds`; `sdcreds encrypt` refuses it.

| Mode (key id)                              | Decrypts |
|--------------------------------------------|----------|
| `tpm2`, scoped, PCR policy (any bank/mask) | yes      |
| `host+tpm2`, scoped                        | yes      |
| pinned to a persistent SRK (`*-pinned`)    | yes (format checked against the credential's own Name; see the notes) |
| empty PCR mask (no PCR policy)             | yes      |
| PIN (`PolicyAuthValue`)                    | refused, later phase |
| `tpm2+public-key` (`PolicyAuthorize`)      | refused, later phase |
| pcrlock (`PolicyAuthorizeNV`)              | refused, later phase |

```sh
sdcreds decrypt db-password.cred -                          # /dev/tpmrm0
sdcreds decrypt --tpm2-device=swtpm:host=127.0.0.1,port=2321 db-password.cred -
```

`--tpm2-device` takes `auto` (the default, `/dev/tpmrm0`), a `/dev` path,
`device:PATH` or `swtpm:host=H,port=P`. Other TCTIs are refused.

* The policy digest the TPM reaches over the recorded PCRs is compared with the
  one stored in the credential **before** `Unseal`. If a PCR changed since
  sealing, the error is `ErrPCRChanged` (`PCR state changed since sealing;
  re-seal`), and the TPM is never asked for the secret.
* `Unseal` runs over a salted, parameter-encrypted HMAC session, as systemd does;
  every transient handle is flushed on every path.
* Every length read from the header is bounded (`FuzzParseTPM2`, corpus
  committed); no error carries secret bytes.
* The module's `go` directive is now 1.27.1, because go-tpm2 needs it.

```sh
go install github.com/go-authn/sdcreds/cmd/sdcreds@latest
sdcreds setup                                  # create the host secret if missing
sdcreds encrypt --name=db-password plain.txt db-password.cred
sdcreds decrypt db-password.cred -             # the name must match the file name
```

```go
host := sdcreds.HostKeyFile{} // $SYSTEMD_CREDENTIAL_SECRET or the default path
blob, err := sdcreds.Encrypt(secret, sdcreds.EncryptOptions{Key: sdcreds.IDHost, HostKey: host, Name: "db-password"})
text := sdcreds.Armor(blob, sdcreds.ArmorWidth) // what systemd-creds prints
raw, _ := sdcreds.Unarmor([]byte(text))
plain, md, err := sdcreds.Decrypt(raw, sdcreds.DecryptOptions{HostKey: host, Name: &name})
```

## Interoperability

Both directions are tested against the real `systemd-creds` **262.2**, built
from the `v262.2` tag in `docker/Dockerfile` (no distribution package).

* `testdata/systemd-v262.2` holds 44 credentials written by systemd-creds
  (null, host and host-scoped; with and without a name; no, past and future
  not-after; 0 B, 1 B and 64 KiB payloads; five tampered variants), and
  `manifest.json` records what systemd-creds itself answered for each of 272
  decryption attempts (right and wrong name, before and after not-after, with
  and without `--uid`). The library gives the same answer, with the same
  class of error, for every one.
* With a fixed IV, `Encrypt` reproduces systemd's bytes exactly.
* In the container, `systemd-creds decrypt` opens what `Encrypt` wrote, and the
  command line passes the same round trip in both directions.
* TPM2: `tpm2unseal/interop_test.go` starts a software TPM (swtpm), has the real
  `systemd-creds encrypt --with-key=tpm2` and `host+tpm2` (plain, scoped, with
  PCR 7, PCR 0+7 and no PCR) seal through a `swtpm:` TCTI string given as
  `--tpm2-device=`, and checks that the library returns the exact bytes. It also
  extends a PCR after sealing and checks the `ErrPCRChanged` refusal. CI runs it
  with `TPM2_REQUIRE_SWTPM=1`, so a missing swtpm or systemd-creds fails the
  run instead of skipping.

```sh
docker build -t sdcreds-interop docker
docker run --rm --privileged -e SDCREDS_REQUIRE_SYSTEMD=1 -e SDCREDS_S6_INTEGRATION=1 \
  -v "$PWD":/src/sdcreds -w /src/sdcreds sdcreds-interop \
  sh -c 'echo 0123456789abcdef0123456789abcdef > /etc/machine-id && go test -count=1 ./...'
docker run --rm -v "$PWD":/src/sdcreds -w /src/sdcreds sdcreds-interop go run ./internal/genvectors   # regenerate
```

Without `SDCREDS_REQUIRE_SYSTEMD=1` the tests that need the binary are skipped;
CI sets it, so an absent binary is a failure there.

### What the format is, from the source

* `block_size` is 1 for AES-GCM (`creds-util.c:1107`, checked when reading at `:1594`).
* The host secret starts with the *app-specific* machine id: HMAC-SHA256 with
  the machine id as key and the application id as message, the first 16 bytes,
  with the version-4 UUID bits set (`sd-id128.c:340-355`, `id128-util.c:211-222`).
  The generator checks this prefix against the binary's own `setup`.

### Deviations from systemd

* A host secret whose machine id does not match is **refused** (`ErrHostKeyMachine`);
  systemd removes it.
* `--with-key=auto` means `host` on `encrypt`: this tool does not seal to a TPM2.
* A credential sealed with the null key has no secrecy: `sdcreds decrypt`
  refuses it on every machine unless `--allow-null` is given (systemd instead
  consults the TPM2 and SecureBoot state; that library policy,
  `SystemNullPolicy`, is not used by the CLI).
* `SDCREDS_MACHINE_ID_FILE` (`encrypt`, `decrypt`, `setup`) points at another machine
  id file. `s6-run` ignores it and `SYSTEMD_CREDENTIAL_SECRET`: its key comes from
  the default files, or from `--secret` and `--machine-id-file`, which must name
  regular files owned by root that group and others cannot write.
* A variable IV size is accepted when reading, as in systemd; this library
  always writes 12 bytes.
* The secret is opened without following a final symlink, and must be a regular
  file with one link and mode `0400`, as systemd requires.

## s6

`sdcreds s6-run --service=web --user=svc --source=/etc/creds -- /usr/bin/web`
decrypts every file of `--source` **before** mounting anything, mounts a
per-service `tmpfs` (`nodev,noexec,nosuid,nosymfollow,noswap`, mode 0700, size and
inode count bounded; `ramfs` if the kernel lacks those options), writes the
plaintext 0400 owned by the service user, remounts it read-only, sets
`CREDENTIALS_DIRECTORY`, then starts the service in a child that drops privileges
(`no_new_privs`, an empty capability set; see `--keep-cap` below) and waits for it. `s6-run` keeps its
privileges and the mount, so a program that cannot be executed (not an
executable file, a `noexec` file system) is reported by the child's exec and the
credentials are taken away before `s6-run` fails; the same happens when the
service ends. `s6-run` is still the process that s6 supervises: it forwards
`TERM`, `INT`, `HUP`, `QUIT`, `USR1`, `USR2`, `ALRM` and `CONT` to the service,
exits with its status (128 plus the signal number if a signal killed it), hands
on the descriptors it was given (a notification pipe, for one), and the service
is killed if `s6-run` dies. The mount lives in a private namespace by default
(`--unshare=false` turns that off), so it disappears with the service. The command is looked up before
anything is mounted, and so is whether the service user may execute it. The
base directory, when `s6-run` creates it, is made 0755 whatever the umask.
Every mount is named `sdcreds`, and `s6-finish` (like `s6-run` before it mounts)
detaches only a mount of that name. A credential sealed with the null key is refused unless
`--allow-null` is given, and one that carries no name is always refused. The `--source` directory is
judged like the host key: owned by root, not writable by group or others, no symbolic link in
the path or among its files, every directory above it too; anything else is refused before a
credential is decrypted. `sdcreds s6-finish --service=web` unmounts lazily and removes the
directory; it is idempotent. At most 1024 credentials and 16 MiB per service.
Linux only; elsewhere the commands report `ErrUnsupported`.

### Keeping a capability: `--keep-cap`

A service that needs one capability (a VPN server that configures a tun device
needs `CAP_NET_ADMIN`) runs with `sdcreds s6-run --keep-cap=CAP_NET_ADMIN ...`.
The flag is repeatable and comma-separated (`--keep-cap=CAP_NET_ADMIN,CAP_NET_RAW`
or one flag each) and has **no default**: without it the service runs exactly as
before, with every capability set empty.

It is an **allowlist**, and only these seven capabilities can be kept, each one
because it is not root-equivalent and gives no way to read or write the credential
tmpfs (that needs `CAP_DAC_OVERRIDE`, `CAP_DAC_READ_SEARCH`, `CAP_FOWNER`, `CAP_CHOWN`
or `CAP_SYS_ADMIN`) or to signal the root `s6-run` (`CAP_KILL`, `CAP_SYS_PTRACE`,
`CAP_SETUID`):

| capability | what it allows |
| --- | --- |
| `CAP_NET_ADMIN` | interfaces, routes, firewall, tun devices |
| `CAP_NET_BIND_SERVICE` | ports below 1024 |
| `CAP_NET_RAW` | raw and packet sockets |
| `CAP_NET_BROADCAST` | broadcast and multicast sockets |
| `CAP_IPC_LOCK` | `mlock`, so key material stays out of swap |
| `CAP_WAKE_ALARM` | timers that wake the system |
| `CAP_BLOCK_SUSPEND` | holding the system awake |

Any other capability that exists is an error that names the allowlist, and so is
a name that is not a capability; both are reported before the key is read,
anything is decrypted or anything is mounted.

The service then has, in its bounding, permitted, inheritable, effective and
ambient sets, exactly the kept capabilities and nothing else. `no_new_privs`
stays on, so a set-user-id or file-capability program it runs gains nothing, and
the securebit `SECBIT_NOROOT` is set and locked (`SECBIT_NOROOT_LOCKED`): the
service cannot unlock it, and reaching uid 0 would give it nothing.
`SECBIT_NO_SETUID_FIXUP` is deliberately not set: with it the child would keep
its whole effective set under the service uid until its `execve` and could open
a root-only file, whereas without it the change of uid empties the effective
set and the ambient set gives back exactly the kept set at the `execve`. The
order is the one of
capabilities(7) and prctl(2): `no_new_privs`, the bounding set cut to the kept
set, the inheritable set, the securebits, then in the child `SECBIT_KEEP_CAPS`
across the change of uid, and the ambient raise. `s6-run`'s own privileges are
unchanged; the interop test reads `/proc/self/status` of the service and of
`s6-run` to check both.

### Security notes

* The key files named by `--secret` and `--machine-id-file` must be root-owned
  and not writable by group or others, and so must every directory above them up
  to `/` (a symbolic link in the path is resolved, and the directories it leads
  to are judged the same way). The key file is opened once, without following a
  final link: the descriptor that was judged is the one the key is read from, and
  the path is never opened again by name. The key is wiped from the memory of
  `s6-run` when it is done with the credentials.
* Only the child takes the identity of the service; `s6-run` and all its threads
  stay root. `s6-run` started inside a chroot starts the service in that chroot.
* The service has no capability unless `--keep-cap` names one of the seven of the
  allowlist above. A kept capability is a privilege of the service and the
  operator's decision; `CAP_NET_ADMIN`, for one, acts on the network namespace
  the service runs in, which is the HOST's unless the service is started in a
  network namespace of its own (`--unshare` only gives it a private mount
  namespace): there it can change interfaces, routes and the firewall, and write
  host-wide network settings such as `ip_unprivileged_port_start`. `CAP_NET_RAW`
  lets it read and forge packets in that namespace. Run such a service in its
  own network namespace when that matters. None
  adds any access to the credential file system (read-only, and the service user
  already owns it) or any way to signal or ptrace `s6-run`.
* A `TERM` (or any forwarded signal) is held by `s6-run` from before the first
  mount until the credentials are gone: one that comes while they are staged
  stops the run, with the status of a process killed by it, before the service
  starts and after the staging mount is detached and removed; one that comes
  while `s6-run` takes the credentials away does not end it before the unmount.
  `sdcreds s6-finish` also detaches and removes a staging mount (named `sdcreds`)
  that an earlier run left under the base directory; it never touches a staging
  directory of another service or a mount of another name. The plaintext is wiped from the memory
  of `s6-run` as soon as it is in the file system, before the service starts.
* The AES key derived from the host key (and the unscoped hash a scoped key is
  derived from) is wiped as soon as the cipher is built. `crypto/aes` keeps an
  expanded key schedule inside the cipher, and the SHA-256 and HMAC states hold
  key material while they live; Go gives no way to wipe either, so a copy of
  the key stays in memory until the garbage collector reuses it.
* With `--unshare=false` the mount lives in the namespace of the host: a `SIGKILL`
  of `s6-run` (which cannot be caught) leaves the mount in place, and it stays
  until `sdcreds s6-finish` runs (put it in the finish script of the service). The
  default, a private namespace, has no such leftover.

## `sdcreds run`: OpenBSD (and Linux)

`sdcreds run --service=web --user=svc --source=/etc/creds [--class=daemon] -- /usr/local/bin/web`
decrypts the sealed files of `--source`, makes them visible to the program as read-only files
owned by `--user` under `$CREDENTIALS_DIRECTORY`, runs it as that user and removes them when it
ends. On Linux it is `s6-run` with the same flags. `--check` runs every refusal and decrypts
nothing (use it in an rc.d `rc_pre`). A refusal happens before the host key is read.

32-bit OpenBSD (i386, armv7) is refused: the build fails, on purpose, because the mount layout
(`mfsArgsSize` 144 and the mount structures) is the LP64 one of amd64 and arm64 and has not been
checked against the 32-bit headers. CI asserts the refusal.

**Exit status of `sdcreds run`** (v0.4.0). The program's own status is passed through (a program
killed by signal `n` gives `128+n`). sdcreds' own endings have reserved statuses, outside the
0-2 and sysexits 64-78 ranges daemons commonly use, so a supervisor can tell them from the
program's:

| Status | Meaning |
|---|---|
| 125 | sdcreds **refused**: nothing was started (bad flag, unknown or root user, unencrypted swap, a run that is alive). Permanent until something changes: do not retry blindly. |
| 126 | sdcreds **failed** after it began (delivery, helper lost, the program could not be executed). May be transient. |
| 70 | the **release** failed (processes or mount may be left), whatever the program's own status was; the program's status is then printed on stderr. |

A program that itself exits 125 or 126 cannot be told apart from these; avoid them. Before v0.4.0
a refusal exited 2 and a failure 1.

**Restart.** A start waits up to 47 s for the previous run of the same service to finish
tearing down (its helper holds the lock until the user's processes are killed and the
mount is gone, which can take up to 46 s) instead of being refused. A run that is still alive after
47 s is refused (125). A second service for the same user is still refused at once.

**Passing the environment and descriptors (OpenBSD).** By default the program gets only `LANG`,
`LC_*`, `TZ`, `TERM`, a fixed `PATH`, `CREDENTIALS_DIRECTORY` and descriptors 0-2. `--pass-env
NAME` (repeatable) hands the variable `NAME` of sdcreds' own environment to the program as it
is (not passed when unset); `--pass-fd N` (repeatable) keeps descriptor `N` open in the
program at the same number. Both are refused for what sdcreds owns: `PATH`,
`CREDENTIALS_DIRECTORY`, `__SDCREDS_*`; descriptors 0-3; a descriptor that is not open, or that
is close-on-exec (those are sdcreds' own). A supervisor that starts a notify-type
service passes `--pass-env NOTIFY_SOCKET --pass-env LISTEN_FDS --pass-env LISTEN_PID --pass-fd 4`
(for example). `LISTEN_PID` is passed as it is: it names the pid the caller expected, not the
program's.

On OpenBSD the files live in a memory file system (MFS) mounted for the service, zeroed at the
end. What to know:

* **There is no mount namespace.** While the program runs the credentials are visible to every
  process that can reach the directory, and root can always read them.
* **The host key** is `/etc/sdcreds/host.key`, owned by root, mode 0600; any other mode or
  owner is refused. Create it with `sdcreds setup --path /etc/sdcreds/host.key`, then
  `chmod 600` it. The machine id is `sysctl hw.uuid`. `--secret` and `--machine-id-file`
  override both; they are kept on purpose and go through the same ownership and mode checks.
* **`--user` is never root**: uid 0, gid 0 and any supplementary group 0 are refused, in `run`
  and in the library (`s6.Run`, `delivery`); there is no flag to allow it. The program must be
  an absolute, normalised path that the user can execute.
* **Killing sdcreds kills the program** and unmounts, even with SIGKILL. A helper process
  holds the service lock and watches sdcreds; on any end it kills everything the service user
  runs (by uid, so a program that called setsid does not escape) and then unmounts. Root never
  signals a pid it read from a list. Since v0.4.0 the kill is made by a short-lived killer
  process that root starts and that drops to split credentials (real and saved uid of a reserved
  killer user, effective uid of the service user) before it signals anything: the kernel then
  lets it signal every process of the service user, while no process of that user can signal it.
  The killer sends `kill(-1, SIGKILL)` until the kernel reports nothing left, and root only reads
  the process table to see whether it must run again. The kills of one service user are
  serialised by a lock of that user (`/var/run/sdcreds-killer-<uid>.lock`); a kill of another user
  never makes a release wait or give up. Two killers of different users can signal each other
  (they share the killer's real uid): a killer that dies of it is run again, because the process
  table decides, and a user that is not empty at the budget is reported.
  **Install requirement:** create the killer user, which must own no process and must not be root
  or a service user: `useradd -s /sbin/nologin -d /var/empty -c "sdcreds killer" _sdkill`. A
  delivery is refused to start without it, or when it owns a process (a start waits up to 20 s
  for the killer of a release that is running). A program that signals everything of its user in a
  loop does not stop the release. A process that holds the user only through a set-uid file run
  by another user is counted by the start check but is not reached by the killer: the release
  then reports that a process survived and the next start is refused until it is gone (this is
  fail-closed). When a process survives the budget (20 s), the helper still unmounts
  (the secrets go), reports the failure and exits non-zero; Release never reports success while
  processes of the user remain. A zombie (p_stat or PS_ZOMBIE) is not counted, so an unreaped
  one does not make the user busy. Because the kill is by uid, a user is
  owned by one delivery at a time: the lock of the user (`.uid-<N>.lock` in `/var/run/sdcreds`, held
  by the helper too) refuses a second service for the same user, even with another `--base`, and
  `run` refuses a user that already has other processes: give the service its own user. A fork bomb
  is bounded by the class's `maxproc`, not by sdcreds. If sdcreds and the helper both die,
  `sdcreds sweep [--base DIR] [--service S]` (or the next start of the service) removes the
  leftover. When the helper is lost while the program runs, sdcreds kills the program and exits
  non-zero. When the program ends but the release fails, sdcreds exits with status 70, whatever
  the program's own status was (it is printed on stderr, with the reason), so that a survivor is never hidden.
* **Swap must be encrypted.** The credentials are in memory, so `run` refuses to start when
  `sysctl vm.swapencrypt.enable` is 0, or cannot be read; a kernel without the variable is a
  refusal too (sysctl(2) documents the variable, 1 enables and 0 disables, and does not say that
  its absence means encrypted swap). There is no flag to override it. In the library, `s6.Config`
  needs a `ReadSource` (the command gives the trust-walked reader), or `s6.Run` refuses.
* **The embedded file-system images are pinned**: the sha256 of each `delivery/images/ffs-<N>MiB.gz`
  is in `delivery/images_manifest.go`, checked before the helper decompresses an image, and a test
  holds the table to the files.
* **`--class`** is looked up in `/etc/login.conf.d/<class>` first, then `/etc/login.conf`
  (`tc=` chains, `-cur`/`-max`, `@` negation); `login.conf.db` is not consulted. The resource
  limits of the class are applied to the program, only ever lowering what it would have, and a
  class that cannot be read or parsed is a refusal. Priority and umask are not applied; the
  program gets umask 077.
* **The program's environment is an allow-list**: PATH (a fixed default), CREDENTIALS_DIRECTORY,
  LANG, TZ, TERM and LC_*. Descriptors above 2 are closed before it runs.
* **Memory.** The plaintext is in the memory of the sdcreds process (Go heap) for a short time,
  and in the buffer cache of the MFS no more than the file system holds. `mlockall` cannot be
  used from a Go process on OpenBSD (it fails with ENOMEM at the default and at the hard
  RLIMIT_MEMLOCK, measured on 8.0), so the region is not locked: protection is
  `vm.swapencrypt.enable` (on by default, and checked at start), core dumps off (RLIMIT_CORE 0 in sdcreds and the
  helper) and `kern.nosuidcoredump`. A crash dump taken by an administrator can still contain
  the plaintext. The buffer cache and the heap were not inspected for residue after the end.
* `setlogin` is not called: the program runs as the target user, which cannot call it.
* `--keep-cap` is Linux only.

`docs/openbsd/authn_bridge` is an rc.d script that runs go-authn/bridge this way
(`authn-bridge serve --config /etc/authn-bridge`, user `authn-bridge`, credential
`smtp-password`). The delivery is also a library, package `delivery`.

## Safety

Every length is checked before it is used, before anything is allocated, and
on both sides of its bound; credentials are limited to 1 MiB (as systemd) and
the host secret to 16 MiB. The parsers (`FuzzParse`, `FuzzDecrypt`,
`FuzzRoundTrip`, `FuzzUnarmor`) are fuzzed in CI with the corpus in
`testdata/fuzz`, `govulncheck` runs in CI, and the tests were swept with
`mutsweep`: a deleted guard fails an assertion, it does not just crash.

## Performance

`go run ./internal/perf -ours ./sdcreds -theirs systemd-creds` runs both command
lines on the same payloads, interleaved round by round, and refuses to measure
when the 1-minute load is above 8. **No table yet:** the build machine's load
was 24 to 60 when this was written, so the measurement is deferred rather than
published unreliable (an open item, not a result). Run it in the interop image
with `--cpus=1` against `systemd-creds` once the machine is quiet, and paste the
table here.

## Test notes

* The interop vectors use 0 B, 1 B and 64 KiB payloads (a 1 MiB payload made
  1.4 MiB blobs, too large to commit). The 1 MiB boundary is covered by the
  library tests (`TestEncryptedMaxBoundary` and the bound tests in `lib_test.go`)
  only, not by interop vectors.
* `mutsweep` catches every guard of `s6`, `cmd/sdcreds` and `internal/perf` by an
  assertion. `s6/ops_linux.go` and `s6/start_linux.go` are excluded from a macOS
  sweep (build tags) and are covered by the root integration tests in the interop
  image (bad executable, `noexec`, signals, exit status, parent death).

## Licence

See `LICENSE`.
