# Changelog

## v0.6.0 (unreleased)

### Added

* `tpm2unseal.Unsealer.UnsealContext(ctx, p)`: `Unseal` bounded by a context.
  When ctx is done no further command is sent but the flushes of the handles
  and sessions held; if the unseal has not ended 250 ms later (a TPM that never
  answers) the transport is closed under it and `ctx.Err()` is returned at
  once, a secret that arrives late being wiped. The blocked call is released
  when the device lets the pending I/O go (swtpm does; a character device
  depends on its driver; `/dev/tpmrm0` flushes a closed descriptor's handles
  itself). `Unseal` is now `UnsealContext(context.Background(), p)`.

## v0.5.0 (unreleased)

### Added

* TPM2 decryption: `sdcreds decrypt` and `sdcreds.Decrypt` (with
  `DecryptOptions.TPM2`) open credentials sealed by `systemd-creds encrypt
  --with-key=tpm2` and `--with-key=host+tpm2`, scoped and pinned-SRK variants
  included, in pure Go. New package `tpm2unseal` (`Unsealer`, `Open`) drives the
  TPM through go-tpm2: primary recreated from the legacy template (or the
  persistent SRK a pinned credential names), policy session over the recorded
  PCR mask and bank, policy digest compared with the stored one before `Unseal`,
  salted parameter-encrypted session, every transient handle flushed.
* `--tpm2-device` on `decrypt`: `auto`, a `/dev` path, `device:PATH` or
  `swtpm:host=H,port=P`.
* Errors: `ErrPCRChanged` (PCR state changed since sealing; re-seal),
  `ErrTPM2Unavailable`, `ErrTPM2Key`.
* Interop test against the real `systemd-creds` with swtpm (CI sets
  `TPM2_REQUIRE_SWTPM=1`, so a missing swtpm fails there), PCR-mismatch
  refusal included; `FuzzParseTPM2` with a committed corpus.

### Refused (typed `*UnsupportedModeError`, a later phase)

* PIN credentials (`PolicyAuthValue`).
* `tpm2+public-key` (`PolicyAuthorize`).
* pcrlock (`PolicyAuthorizeNV`).
* A sealed blob carrying an encrypted seed (an imported object; `systemd-creds
  encrypt` does not produce one).
* Sealing to a TPM2: `sdcreds encrypt` refuses it; seal with `systemd-creds`.

### Changed

* The `go` directive is 1.27.1 (go-tpm2 requires it).
