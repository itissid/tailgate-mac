# Local pilot: read, validate, approve, write, read back

This is the opt-in path for `~/Applications/Tailgate Local Review.app` (`dev.tailgate.local-review`). The production Developer ID app still has its own verifier and credential namespace. A development build or unpinned copy cannot activate either authority. A successful build or signature does not mean a real policy write has been tested.

## What you do once

Use a dedicated test tailnet with an existing, narrowly scoped source tag. In the [Tailscale OAuth clients console](https://login.tailscale.com/admin/settings/oauth), create separate reader and writer clients for that tailnet. Give the policy reader `policy_file:read`, `devices:core:read`, and `devices:posture_attributes:read`; give the writer `policy_file`, `devices:core:read`, and `devices:posture_attributes` as required by the [API contract](api-contract.md). Do not enable auth-key creation or unrelated permissions. Independently verify that the inventory reader sees the entire tailnet. Optional single-device lookup uses a third client with only `devices:core:read`; it is not needed for the policy pilot.

Launch the installed app, choose **Open live review** → **Open trusted live session**. In **Private setup**, enter the test tailnet identifier, proposal label (the `vm` field in proposal JSON), existing source tag and two sets of client credentials. Save only in the app, never in chat, proposals, terminal, screenshots or a public repository. Setup creates protected records in the existing user login Keychain and enrolls a biometric approval key. It does not apply policy, enroll a device, mint a key, or write credentials into the release-signing keychain. A locked login keychain or declined setup is a stop condition. Do not grant broad access to generic tools.

No VM, node key or enrollment is required. The grant matches every device that carries the destination tag; saving or applying the policy does not assign tags.

While entering the reader and writer credentials, use **Show** to check one field and **Hide** to mask it again. This reveals only what you typed or pasted, never a saved Keychain value. A failed save masks the fields but keeps your entries in the open live review so you can correct them. A successful save or closing the live review clears those private fields.

## One meaningful live test

1. Choose **Use a real-tag pilot example**. This fills a draft with the saved source and proposal label, a unique new `tag:workload-pilot-…`, TCP 443 and negative assertions for 22 and 80. It issues no API call. Edit the draft if necessary.
2. Choose **Prepare and validate policy review**. The app reads policy and inventory, checks that the destination is fresh, compiles only the [supported closed policy subset](policy-subset.md), then asks Tailscale to validate the exact proposed bytes. A successful review is evidence of actual reader access, not a policy change. An incompatible existing policy is rejected; **do not replace it with an example**.
3. Check the target, source, destination, ports, tests and diff. **Approve this exact write with Touch ID** only if you intend the change. The app verifies the approval, rechecks policy/inventory, reserves the intent and writes with the original `If-Match` header. The in-app pilot then requests a **separate policy GET with the reader credentials**. The positive read-back is “Current policy matches the candidate.” This confirms the policy bytes, not device reachability or enrollment.
4. If the write status is unknown, do not resend or issue an automatic cleanup: use **Recover last outcome (read only)** and inspect the independent admin audit trail. The new tag and rule are real and remain until an operator separately authorizes a change. No VM is tagged or enrolled by this test.

Agents can supply a `.tailgate` proposal using `Scripts/tailgate-local-submit --wait < proposal.tailgate`, or request a single device using `Scripts/tailgate-local-lookup --name demo-runner --fields name,tags` after separate lookup setup. Use the **local** adapters for this installation. The original adapters target the Developer ID app under `/Applications`.

## Trust assumptions

This is a single-user pilot, not an administrator-protected deployment. The independent installer manifest pins the exact code-directory hash and public certificate in addition to a fixed path, hardened code and bundle identity. A same-UID party controlling the install pin, app files, signing key or release process is outside this promise. In particular, the signer-based Keychain ACL is not an exact-build ACL. Unattended use of the release key was **not** a pilot acceptance test. The journal cannot detect a full rollback of the account/keychain to a previously consistent snapshot. Revoke the pilot OAuth clients separately if trust in the workstation or release process is lost; do not delete journal records to clear an unresolved write.
