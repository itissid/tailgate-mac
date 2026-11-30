# No-fee local Tailgate review packages

`Scripts/package-local-review.sh` packages the **real `TailgateReview` executable**, not the synthetic Keychain probe. Its stable local identity is **`dev.tailgate.local-review`**, its bundle is `TailgateLocalReview.app`, and its display name is **Tailgate Local Review**. Command Line Tools are sufficient; this path needs neither paid Apple membership nor full Xcode, provisioning, notarization or a timestamp service.

This is **not a Developer ID release mode**. There is no team setting, provisioning profile, entitlement blob, private Keychain access group or installation step in the packager. It generates a minimal local Info.plist rather than copying the production release plist. The executable includes offline review **and an opt-in local live pilot**, which requires the separate independently pinned installation below. Packaging does not provision that authority. The stable record/output field **`live_enabled: false` means this packaging operation has not installed/provisioned live authority**, not that the bundled code has no local-pilot capability. Its format and meaning as a packaging result remain compatible.

Production `MacTrust` still requires the different `dev.tailgate.mac` identifier, team, profile, Developer ID signature and root-owned `/Applications` deployment **before credential access**. A local signature cannot satisfy that contract; the local pilot uses a separate trust authority and credential namespace. Do not enter credentials into an uninstalled/unpinned copy or mistake offline Touch ID simulation approval for authorization of a live operation. Follow the [local live pilot guide](local-live-pilot.md) only after an independently approved installation.

## Trust boundary and prerequisites

A human operator reviews and supplies all pins. Neither an archive's embedded commit comment nor a JSON record authenticates its origin. Obtain the **full commit ID and SHA-256 of the exact archive independently**, review that repository snapshot, and retain the pins separately from the artifact. Do not calculate a new pin merely to silence a mismatch. Never run this script from an unreviewed archive: invoke the separately reviewed packaging script.

Use an **ordinary non-sudo caller**. Setuid/setgid mismatches, root and sudo-origin environments are rejected before input reads. Use absolute canonical paths, private existing parents (mode 0700), and user-owned input files (mode 0600). Input files must be bounded, regular and single-link. Symlink components, writable ancestors and extended ACL entries are rejected; input reads walk directory descriptors with no-follow opens and validate the final file descriptor before reading; only root-owned sticky `/private/tmp` is an exception for parent write bits. Privileged application/system configuration paths are not accepted. The tool checks ACL metadata but never changes ACLs, trust, ownership, an installation or a Keychain search list.

Prepare these inputs **outside agent access**:

- For staging: a reviewed **uncompressed `git archive --format=tar`** with its full commit comment, without a path prefix; the independently retained SHA-256 and full commit ID. No working-tree files, `.build` products, git hooks or archive shell scripts are executed. All archive entries are checked for traversal, duplicates, links and special files. Only `Package.swift` and Swift files under `Sources/`, `Tests/TailgateCoreTests/` and `Tests/TailgateLiveTests/` are extracted into a fresh private directory. SwiftPM requires the test-target sources to validate the manifest, but this script never runs `swift test`. The current dependency/plugin-free `Package.swift` has a fixed SHA-256 allowlist in the script. A changed manifest needs a packaging-code review, not an override flag. This also prevents dependency resolution/fetching or plugin execution from being introduced through a changed manifest. The Swift package manifest is executable Swift; its exact allowlisted bytes are part of the reviewed trust boundary.
- Only for explicit signing or verification: the selected identity's exported **public DER certificate**, its independently reviewed SHA-256, and its exact lowercase 40-hex certificate SHA-1 identity selector. Never pass a private key/export, password, token, provisioning file or credential path. One complete DER certificate is required, with code-signing usage; Apple/Developer ID certificates are rejected. SHA-1 is used only for macOS identity selection and its certificate requirement syntax; artifact and public-certificate content pins use SHA-256.
- Only for signing: an existing compatible local code-signing identity held in the **fixed dedicated** `$HOME/Library/Keychains/Tailgate Signing.keychain-db`, where HOME means the caller's account-database home, not an environment override. The script has no alternate keychain flag, identity enumeration, default identity, automatic key selection or ad-hoc fallback. The keychain file must be user-owned/private with protected ancestors. Human setup/unlocking, certificate compatibility and any authorization prompt are outside this tool. Never grant an agent key access or choose **Always Allow** merely to make packaging succeed.

There is deliberately no certificate creation/import/unlock, password input, `security` invocation, trust-store adjustment, key export, ACL/partition-list adjustment or keychain discovery. The script reads only the explicitly supplied public DER; it checks the fixed keychain's **metadata**, not its file contents. On `--sign`, `/usr/bin/codesign` necessarily uses the selected private key through macOS. As documented by `codesign --keychain`, macOS still consults the normal Keychain search path when constructing the embedded public certificate chain, even though identity selection is restricted to the dedicated file. It may also consult normal trust infrastructure; this tool is not a sandbox or an assertion that the OS reads no other keychains/trust stores. `--verify` never selects or accesses the signing keychain and never signs. Missing/locked/unusable identity or a denied authorization is failure, not permission to try another identity.

## 1. Stage: build only, no certificate or signing

Prepare a private directory and the archive in the trusted operator context. Example archive preparation uses the reviewed repository and an explicit commit, not the mutable checkout:

```sh
git -C /path/to/reviewed-repository archive --format=tar \
  --output=/private/path/review/source.tar REVIEWED_FULL_COMMIT
chmod 600 /private/path/review/source.tar
# Independently review/retain the archive pin and full commit before proceeding.
```

The following is an actual build, **not a dry run**. Replace uppercase placeholders with independently reviewed pins:

```sh
/bin/sh Scripts/package-local-review.sh --stage \
  --archive /private/path/review/source.tar \
  --archive-sha256 REVIEWED_ARCHIVE_SHA256 \
  --commit REVIEWED_FULL_COMMIT \
  --output /private/path/review/stage-one
```

`--stage` rejects *all* signer/certificate/artifact options. It does not open a certificate/keychain, invoke codesign, install or launch an app. Compilation may emit a normal linker ad-hoc Mach-O seal; this is **not certificate-backed signing**. Source, scratch, caches, temporary home and output assembly are private and fresh. The build uses the standard CLT command:

```text
/usr/bin/swift build --disable-automatic-resolution --scratch-path <private> -c release --product TailgateReview
```

A separate matching `--show-bin-path` query finds that same scratch build, never the checkout's `.build`. Absolute tool paths and a minimal environment select `/Library/Developer/CommandLineTools`; inherited compiler, loader, proxy and SDK overrides are not passed through. The allowlisted manifest has no external dependencies. There is no dependency install, fetch, timestamp, notarization or service call in this workflow. This is not OS-level network containment for arbitrary malicious source: only review and the archive/manifest pins authorize the compiler inputs.

On success stdout is bounded JSON with `status: staged-local-review`, `artifact_sha256`, `installed: false`, `live_enabled: false`. **Retain `artifact_sha256` independently**. The new private directory contains exactly the app and `local-review.json` (archive/commit/manifest pins, toolchain version, executable and immutable-payload hashes). It is not installed, launched or approved for live use.

## 2. Sign: separate explicit human key use

Review the staged artifact and retain its pin before authorizing the signing action:

```sh
/bin/sh Scripts/package-local-review.sh --sign \
  --artifact /private/path/review/stage-one \
  --artifact-sha256 RETAINED_STAGE_TREE_SHA256 \
  --identity EXACT_LOWERCASE_CERTIFICATE_SHA1 \
  --certificate /private/path/review/public.der \
  --certificate-sha256 REVIEWED_PUBLIC_CERTIFICATE_SHA256 \
  --output /private/path/review/signed-one
```

Staging and signed outputs must be different, **new** destinations. There is no automatic transition from staging to signing. Before any key use, the script checks the exact staged tree pin, closed bundle layout, local plist, record, full unsigned executable hash, immutable Mach-O payload hash, public certificate content pin and identity selector. It refuses a preexisting certificate-backed stage signature. Only then does an explicit codesign operation use the fixed dedicated keychain, exact identity, hardened runtime, SHA-256 digests and `--timestamp=none`. `--force` replaces only the reviewed unsigned/linker-ad-hoc input; it is not fallback authorization.

The independently constructed designated requirement is:

```text
identifier "dev.tailgate.local-review" and certificate leaf = H"EXACT_LOWERCASE_CERTIFICATE_SHA1"
```

After signing, strict all-architecture signature validation tests this requirement, and the displayed DR must match it. The extracted leaf certificate must match the exact public DER bytes. Hardened/non-ad-hoc flags, absent team, local identifier, no entitlements, and the closed bundle layout are checked. The plist must be byte-identical; the executable's non-signature payload must be unchanged. The Mach-O comparison supports thin native arm64/x86_64 executables, normalizing only signature storage/load-command bookkeeping, `__LINKEDIT` file/VM sizes and up to 15 zero alignment bytes. Unsupported formats or unexpected layout changes fail closed. It is not a disassembler or a general-purpose Mach-O verifier; the native strict signature check is also required.

The original staged tree is read and checked **again** after signing. Publication reserves a new directory, writes only allowed files, and rechecks its complete content tree pin. Success is `signed-local-review` with a **new signed-artifact pin**, never a statement that Gatekeeper, live credentials or Keychain continuity passed. Failure returns `rejected` without raw diagnostics, paths or certificate subjects. A partially written output is incomplete evidence, not a release; do not run it or reuse the destination.

## 3. Verify without signing

Use the retained **signed**, not stage, tree pin and the same independently reviewed public signer inputs:

```sh
/bin/sh Scripts/package-local-review.sh --verify \
  --artifact /private/path/review/signed-one \
  --artifact-sha256 RETAINED_SIGNED_TREE_SHA256 \
  --identity EXACT_LOWERCASE_CERTIFICATE_SHA1 \
  --certificate /private/path/review/public.der \
  --certificate-sha256 REVIEWED_PUBLIC_CERTIFICATE_SHA256
```

Verification accepts no output or source options, performs no build or signing, and never opens/selects the dedicated keychain. It validates a private copy and rechecks the original. It requires the signed manifest's signer/DR to match the explicit public inputs and verifies the full binary and package pin. No mode installs or launches anything. A new process that needs a key operation always requires a fresh explicit `--sign` invocation.

## 4. Install or update the independently approved local pilot

Only the human operator runs this command, using the **signed tree pin retained independently** and the independently approved SHA-256 of the exact public DER certificate. Run the separately reviewed installer together with its adjacent reviewed `package-local-review.sh`; neither script is loaded from the artifact. There is no signing, keychain access, credential use, app launch or live API call in installation:

```sh
/usr/bin/python3 -I -B Scripts/install-local-pilot.py \
  --artifact /private/path/review/signed-one \
  --artifact-sha256 RETAINED_SIGNED_TREE_SHA256 \
  --certificate /private/path/review/public.der \
  --certificate-sha256 REVIEWED_PUBLIC_CERTIFICATE_SHA256 \
  --quiescent
```

`--quiescent` acknowledges that the app, local CLI clients and background launchers/jobs are stopped and will remain stopped throughout deployment. The installer additionally refuses running `TailgateReview` processes, before deployment and again around retirement/publication. It never kills processes. Process enumeration is not a launch-prevention mechanism: no other process may launch the app during this operation. Use the ordinary logged-in console account, never sudo. Account-database home is used; `$HOME` cannot redirect installation. There are no destination, alternate identity, adoption, launch or rollback options.

The fixed destinations are:

- `~/Applications/Tailgate Local Review.app` (`dev.tailgate.local-review`).
- `~/Library/Application Support/TailgateLocal/install-pin.json`, in an account-owned **0700** directory, with an account-owned single-link **0600** pin file. The exact schema is `{"version":1,"certificate_sha256":"<64 hex>","cdhash":"<40 hex>"}`.

The certificate SHA-256 must match the operator's public DER **before** a leaf requirement can be constructed. The signed package tree must match the explicit artifact SHA-256. Strict all-architecture codesign verification checks both app and executable against the exact approved leaf (one certificate, no extra chain), fixed identifier/designated requirement, matching CDHashes, hardened non-ad-hoc code, no team, no entitlement blob (even an empty entitlement plist is rejected), and the closed bundle layout with no provisioning profile. Only the CDHash is obtained from the verified code; the trusted certificate is never selected from the binary. An externally approved new artifact pin is required for every update.

For an update, both the old app and old independent pin must exist. The existing app must verify against that pin, the **same previously approved signer**, and the fixed identifier. A changed signer, mismatched CDHash, unpinned app, orphan pin, unsafe permissions, linked paths, writable ancestors, granting ACLs or unexpected bundle files cause refusal; there is no automatic adoption or signer rotation. Normal macOS deny-only home ACLs are permitted. Files are bounded, single-link and checked with no-follow reads. Missing destination directories are created without changing existing permissions. A private `.install-lock` prevents cooperating installers from overlapping; an existing lock is never removed by another invocation.

Publication uses exclusive no-replace renames and **retains** a private `~/Applications/.tailgate-pilot-recovery-…` directory. On an update it contains `previous.app` and `previous-pin.json` after those entries have been retired, plus the selected package record and deployment evidence. On failure, the previous app/pin are either still at their original paths or retained there; selected/new files are not deleted or overwritten to hide an incomplete installation. JSON `recovery_directory` identifies that evidence. Do not blindly rerun a failed install or remove a stale lock: inspect the original destinations and recovery directory in the trusted operator context first. App and pin publication is not one atomic filesystem transaction, and power-loss durability is not guaranteed; a gap or mismatched pair must fail closed. The installer does not automatically restore an older app.

No OAuth configuration, journal, Keychain or other existing state is reset, migrated or deleted. Recovery material is solely for **installer-failure recovery**, not a feature for rolling back live policy writes, clearing an unresolved intent or bypassing journal protections. Even successful `installed-local-pilot` output establishes deployment only, not credential usability, Touch ID, network permissions or a live-write acceptance result. Keep recovery material private; retain/delete it only through a separately reviewed operator action.

This is a same-account pilot, not administrator isolation. A malicious or concurrent same-UID process can replace the app/pin, interfere with path validation, bypass the cooperative lock or race launches. The operator must keep agents and other mutators away from deployment and pin custody. Protected paths, ACL checks and content pins do not make an agent running as that account untrusted-safe.

## Reproduction, checks and limits

This makes the **procedure and provenance reproducible**, not a bit-for-bit reproducible compiler/signature claim. Retain the exact archive/pins, script revision, manifest pin, CLT/SDK/macOS versions and architecture. Fresh Swift builds can embed different private paths or compiler metadata, and signatures can differ. Do not expect a rebuild to inherit a previous artifact pin: review, stage and verify each new artifact. A same-signer DR does not prove Keychain continuity or grant a production unlock.

The tree pin is SHA-256 of canonical compact JSON (sorted keys plus newline) mapping each relative filename to its SHA-256. It includes the app binary, plist, record and, for signed packages, CodeResources. Filesystem metadata is validated separately, not included in this content pin. A self-contained manifest is not an external trust root. Same-user processes can replace private files; mode/ACL checks do not isolate an agent running as the operator. Keep source review, public-pin custody and signing in the trusted operator context, away from agents and concurrent mutators.

Offline boundary tests:

```sh
/usr/bin/python3 -B -m unittest discover -s Tests/Privacy -p test_local_review_package.py -v
/usr/bin/python3 -B -m unittest discover -s Tests/Privacy -p test_local_pilot_install.py -v
/bin/sh -n Scripts/package-local-review.sh
```

Tests use synthetic archives and structural Mach-O fixtures with **mocked** compiler, x509 and signing responses. They test mode separation, privileged-caller refusal, no-tool early rejection, source/manifest/certificate/artifact pins, protected paths, no keychain discovery, signer/DR/entitlement mismatch, tampering, post-sign immutable-payload checks and publication refusal. They never access a real keychain, key, trust configuration or credential; they never build or launch the app. These tests cannot establish actual CLT build compatibility, certificate usability, real signature/DR encoding, Gatekeeper acceptance, offline UI rendering/Touch ID behavior or MacTrust runtime denial. Those require separate human-controlled acceptance. Packaging alone must not be reported as any of those passes. The app is visually unverified by these checks.

Installer tests use only synthetic bundles and a synthetic account home, with mocked x509/codesign/process output. They cover external pins, signer/id/entitlement/profile rejection, no-follow paths, private pin schema, quiescence, prior-install verification, unrelated-state preservation and failures at every publication rename and final verification. The Darwin exclusive-rename primitive is exercised only on ordinary temporary fixture files. They do not install or launch real code, use keys, access credentials, or establish actual code-signature/OS compatibility. A real signed deployment and live acceptance remain separately operator-controlled and unverified by these tests.

No **packaging** mode offers Developer ID, pilot installation/provisioning, app launch, trust-store changes or notarization. The separate installer above provisions only the explicitly approved local pilot. Use the separate reviewed production process for production releases; do not convert a local review artifact into one by copying it into `/Applications`.
