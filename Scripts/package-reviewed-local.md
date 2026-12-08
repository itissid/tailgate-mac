# Reviewed local packaging boundary

`package-reviewed-local.py` builds and verifies artifacts. It does **not** deploy,
launch the app/helper, open saved setup, migrate Keychain items, resolve prior write
history, enroll authority, prompt Touch ID, or grant policy-write admission.

## Provenance, not authorization

The new receipt is canonical JSON, format **2**, with a closed schema:

- `staged-reviewed-local` / `signed-reviewed-local`;
- `capability_profile: reviewed-live-capable-unadmitted`;
- independently reviewed archive SHA256 and exact 40-character Git commit;
- frozen `Package.swift` hash and recorded native Swift/SDK versions;
- unsigned executable hashes, normalized Mach-O payload hashes;
- signed executable hashes, helper subtree hash, whole artifact hash;
- public certificate SHA256, certificate identity SHA1, exact UI/helper CDHashes
  and designated requirements;
- signed receipt binds the independently retained stage artifact/receipt hashes.

The profile is the reviewer's intended source/build classification. Hashes, a Git
archive comment, a signature, or this profile string cannot prove source behavior.
Review the actual source/archive and retain **both** artifact and external receipt
SHA256 independently. `--verify` requires those pins plus certificate/identity and
checks real native signatures of both bundles **and** both main executables.
There is no mode override, helper reuse, arbitrary signing Keychain, install or
force flag. New output only; no overwrite or repair. Production signing uses the
existing dedicated `Tailgate Signing` Keychain without unlocking or modifying it.

The old read-only packager and one-off correction installer still require their
original format/mode/fields; they reject this receipt. Do not relabel this build
`signed-readonly-helper`, use the old one-off correction installer, or treat its
READY manifest as write admission.

## Intended deployment: one final handoff, not one per milestone

Keep the installed **b52025e** app, immutable helper and saved credentials unchanged
while integrating and testing the complete successor. Do not deploy a separate
preview helper merely to deploy a write helper again later.

The **final combined successor release** needs one explicit operator decision:
review the target/source/certificate/pins, accept a fresh private setup into a
new fixed namespace with **no Keychain migration or old-record fallback**, and
coordinate closure/quiescence before a separately reviewed installer can hand off
ownership. Planned release handoffs: **one**; performed by these tools: **zero**.
Private fresh credential entry and any one-time authority enrollment are operator
steps in that release, not repeated packaging handoffs. Per-change Touch ID remains
separate and is never replaced by this release consent. Unknown prior write state
must still block write admission; a new namespace is not evidence of clean history.

This package currently shares the existing fixed bundle identifiers and layout.
It therefore does **not** authorize even a differently named side-by-side install:
helper storage, manifest and process exclusivity must be reviewed too. An actually
independent target requires reviewed distinct identities/storage/manifest paths,
not an arbitrary CLI path/identifier override. The alternative is an explicitly
approved quiescent successor with verified predecessor pins and retained recovery
state. Neither deployment mechanism is implemented or silently selected here.
The parent deployment review owns this choice and the remaining legacy/write gates.

## Commands

Run as the logged-in ordinary user, never sudo. Output parents must be private,
owned, non-symlinked directories. All input pins come from independent review.

```sh
/usr/bin/python3 -I -B Scripts/package-reviewed-local.py --stage \
  --archive "$ARCHIVE" --archive-sha256 "$ARCHIVE_SHA256" \
  --commit "$REVIEWED_COMMIT" --output "$NEW_STAGE"
/usr/bin/python3 -I -B Scripts/package-reviewed-local.py --sign \
  --artifact "$NEW_STAGE" --artifact-sha256 "$STAGE_SHA256" \
  --receipt-sha256 "$STAGE_RECEIPT_SHA256" --output "$NEW_SIGNED" \
  --certificate "$PUBLIC_DER" --certificate-sha256 "$CERT_SHA256" --identity "$CERT_SHA1"
/usr/bin/python3 -I -B Scripts/package-reviewed-local.py --verify \
  --artifact "$NEW_SIGNED" --artifact-sha256 "$SIGNED_SHA256" \
  --receipt-sha256 "$SIGNED_RECEIPT_SHA256" \
  --certificate "$PUBLIC_DER" --certificate-sha256 "$CERT_SHA256" --identity "$CERT_SHA1"
```

Failures may retain incomplete private output. Never install it, automatically
retry deployment, remove deployment locks or roll back on the strength of a package
receipt. Verification is composable through `read_artifact` and native
`base.verify_package`; structural `read_artifact` alone is not signature verification.

## Disposable native test

`package-reviewed-local-native-test.py` archives committed HEAD, builds both actual
executables, creates a disposable one-day PEM identity, signs helper then UI using
an existing independently pinned `rcodesign`, and invokes the unchanged production
native verifiers. It neither installs nor launches. It also rejects wrong artifact,
receipt, certificate, identity, UI CDHash and helper CDHash pins. It never downloads
a signer or imports a key into any Keychain. The private test root is retained,
including its disposable key, for inspection.

The test adapter substitutes only the signing boundary and fixed Keychain resolver;
production `/usr/bin/codesign` signing command construction is checked by the
structural suite. It does not prove operator signing-Keychain access, a final
uncommitted source build, live API operation, XPC lifecycle, Touch ID, legacy
handoff, UI appearance or installation.
