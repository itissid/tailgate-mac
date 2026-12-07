# Local Review: helper-owned setup and a read-only policy check

This guide is for the split **read-only** local build of `~/Applications/Tailgate Local Review.app` (`dev.tailgate.local-review`), not the one-executable pilot or the Developer ID distribution. No VM, node key, new OAuth client, or change to Keychain permissions is needed to move to fresh entry if you still have the original client credentials.

## Save once in the signed app

1. Open the installed app and choose **Open live review → Open trusted live session → Private setup**. Use only the release confirmed by your operator; copying an unsigned development build into Applications does not provision the helper.
2. Enter the **Tailnet ID**, **Proposal label**, **Source tag**, and the IDs and secrets of the separate reader and writer clients. The label is not a machine identity. The [API contract](api-contract.md) lists the intended OAuth scopes. Do not widen the scopes, paste credentials into chat or a terminal, or send screenshots of the form.
3. Save privately. The helper creates its own Keychain record rather than importing the one saved by the previous app. A confirmed save clears the private fields. A failed save masks them but keeps the draft in the open form until you close it. **Show** reveals only current input, never a saved value. Saving makes no Tailscale request and does not enroll a biometric key.
4. Reopen the trusted live session and choose **Check policy read**. The helper uses the **reader**, obtains a scoped token and requests the current policy from Tailscale. The UI reports the outcome, not the policy text, token or credentials. This check does not validate a candidate, check all devices, or establish writer access. If it fails, report only the status line.

## Why the writer is disabled

The writer pair is part of the saved configuration but this release does not use it to obtain a token. The local helper offers no operation to apply a change, approve with Touch ID, recover an old transaction, enroll a device, or disclose lookup data. Local agent submission cannot authorize a write. The Developer ID app has a separate trust boundary and its own workflow.

A new helper-owned record is not proof that an earlier policy write was absent, successful or rejected. Leave old credentials, receipts and journals alone. If an earlier write had an unknown outcome, inspect the authoritative policy and audit history separately; never resubmit it on the strength of a successful read. The later **write** milestone requires separate admission, human approval of exact bytes, and read-back. Nothing here grants that authority.

## Trust assumptions

The signed UI authenticates the helper and the helper authenticates the UI. During a UI-only update the helper’s executable, installed path and signer must stay the same. The login file Keychain releases a saved record only to an authorized caller; the helper does not return credentials to the UI. See the [stable-helper decision](adr/0001-local-review-authority.md). A compromised signer or a party controlling the account and install manifest is outside this single-user pilot’s threat model.
