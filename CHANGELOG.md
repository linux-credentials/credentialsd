# [unreleased]

## Breaking Changes

### UI Controller API

- Renamed the `username` field of `Credential` to `display_name`, matching WebAuthn's `user.displayName`.
- `CreateSession` takes the list of available transports (`as`) instead of placeholder devices (`a(ss)`).
- daemon/ui: Add `TransportUnavailable` restart reason, sent when a transport stops after repeated failures; the UI then stops offering it.

### Gateway API

- Replaced the WebAuthn DOMException-style error names (`SecurityError`, `TypeError`, etc.) returned by `CreateCredential` and `GetCredential` with more descriptive credentialsd errors, such as `InvalidOrigin`, `UntrustedCaller`, `InvalidOptions` and `InvalidUserId`. See `doc/api.md` for the full list and their WebAuthn equivalents. The web extension's native messaging shim must be updated together with the daemon. (#212)
- Privileged clients get `UserCancelled` when the user cancels the ceremony and `Internal` when it fails because of an internal error. Unprivileged callers still get `NotAllowed` for both. (#212)

## Improvements

- ui: Display restart reason in case of premature failure
- daemon: Stop retrying a transport after 5 consecutive failures before user interaction; other transports keep running.
- daemon: Show the UI through the backend that xdg-desktop-portal selects, passed in the new `ui_backend` option
- daemon: Accept `http://localhost` (any port) as the origin or top origin for privileged clients. Other plain-HTTP hosts are still rejected (#277)
- daemon: Treat Debian's Firefox ESR (app ID `firefox-esr`) as a privileged client, like the other Firefox builds
- daemon: Treat some WebKitGTK browsers (GNOME Web/Epiphany, Eolie, and Wig) as privileged clients
- build: Build the Rust code with Cargo's release profile again when Meson's `profile` is `release`. Since 0.4.0 it was built in debug mode.
- build: Don't require libadwaita by default
- daemon: Only read `CREDSD_TRUSTED_CALLERS` and `CREDSD_TRUSTED_APP_IDS` when built with `-Denable_trusted_client_overrides=true`, instead of in every debug build. Since 0.4.0's release builds were debug builds, they read these variables too.
- daemon: Build the list of devices offered to the user from libwebauthn's `available_transports()`, the same source discovery uses (#32)
- daemon: Allow clients to cancel requests through xdg-desktop-portal.
- daemon: Cancel a request when the client that started it disconnects, e.g. because it crashed (#274)
- daemon: Always mark request as cross-origin if top origin is set
- daemon: End a ceremony when the request's `timeout` passes, kept within WebAuthn's recommended range of 5 to 10 minutes. Until now a ceremony could stay open indefinitely. Privileged clients get the new `Timeout` error; other callers get `NotAllowed`.
- ui: Pass the caller's activation token to the compositor when showing the dialog, so it can take focus when the requesting window is in the background (#152)
- ui: Disable core dumps for the UI process, which handles typed PINs. Build with `-Denable_core_dumps=true` to allow them for debugging (#209)
- ui: Don't crash when a request ends while the UI is still sending it events, e.g. because the caller disconnected right after starting it
- ui: Tell the user when they enter a PIN that was already tried for the current PIN prompt, instead of sending it again. Tried PINs are kept as fixed-size SHA-256 hashes in locked memory excluded from core dumps, and wiped as soon as the prompt ends (#209)
- daemon: Reject registration requests whose `user.id` is empty or longer than 64 bytes. (#212)
- daemon: Report an RP ID that does not match the origin as `InvalidOrigin` (previously `TypeError`). (#212)
- daemon: Return `InvalidOrigin` instead of crashing when an unprivileged client sends an `app:` origin. (#212)

# 0.4.0 [2026-11-05]

## Breaking changes

### Backend API

- Adds new Background Event variants, `HybridRestarting`, `NfcRestarting`, and
  `UsbRestarting`, which signal to the UI that a particular transport experienced a
  non-ceremony-terminating transport error, and that the UI should refresh the UI
  if that transport's UI was active.

### Packaging

- Changed the `default` profile to `release`, to be more clear. This may break packaging flows.

## Improvements

- build: Make daemon, credentialsd-ui, demo client and web extension optional
- build: Rename `default` profile to `release`.
- daemon: Don't log error if we get PresenceRequired over hybrid (Thank you, @michaelbeaumont!)
- daemon: Cancel ceremony if UI disappears (Thank you, @michaelbeaumont!)
- daemon: Fix UI service failing to launch when started manually instead of via D-Bus activation.
- daemon: Allow Firefox to contact daemon on more distros with different app IDs (Thank you, @michaelbeaumont!)
- daemon: Fix all subsequent requests being rejected after the UI failed to launch.
- daemon: Don't busy loop polling for NFC devices when NFC is enabled.
- daemon: Use systemd unit name to determine whether a caller is trusted. (Thank you, @NyCodeGHG!)
- daemon: Update to libwebauthn 0.11.0, with various PXP and attestation format improvements.
- daemon: Change to standardized PXP BLE length-prefixed framing.
- daemon: Send PXP shutdown on close to prevent Android clients from hanging.
- daemon: Fix hybrid cancellation handling
- ui: Add Bulgarian translation (Thank you, @salif!)
- webext: Try to read app ID from associated desktop entry (Thank you, @michaelbeaumont!)
- ui: Basic recovery from failed attempts to use devices (e.g. flaky bluetooth)

# 0.3.1 [2026-09-05]

## Improvements

- daemon: Fix failure to activate UI service automatically.
- daemon: Decrease USB logging level.
- ui: Remove process ID from credential prompt.

# 0.3.0 [2026-08-27]

This release is a big milestone toward our goal of providing a Credential
portal. To that end, we have changed the structure of credentialsd to fit the
patterns from credentialsd portal. We also now have a dependency on
xdg-desktop-portal to use credentialsd.
[linux-credentials/xdg-desktop-portal][xdp-fork] contains the patches needed to
run xdg-desktop-portal while we work on upstreaming the changes.

[xdp-fork]: https://github.com/linux-credentials/xdg-desktop-portal

## Breaking Changes

- daemon: Removed FlowControl service in favor of portal handler.
- daemon: Added a dependency on a patched xdg-desktop-portal to run credentialsd.
- daemon: Send CTAP2 hybrid QR code data to UI over a file descriptor.
- daemon: Require `origin` parameter to be set on `CreateCredential` and `GetCredential`.
- daemon: Flatten request inputs to remove `request_json` field, making construction more straightforward.
- ui: Reordered parameters in `RequestingApplication`, and made app name optional.
- ui: Send client PIN to daemon over a file descriptor.
- ui: Move discovery from UI service to daemon.
- ui: Lookup app display name from UI instead of daemon.

## Improvements

- ci: Move build directory to take better advantage of caching. (Thank you, @norepro!)
- daemon: Added a handler service to handle Credential portal requests on behalf of xdg-desktop-portal.
- daemon: Accept top_origin as an optional parameter to CreateCredential and GetCredential.
- daemon: Expand list of trusted callers to paths where distros commonly place xdg-desktop-portal.
- daemon: Remove busy loop on USB polling taking up a bunch of CPU.
- daemon: Validate related origins requests.
- daemon: Add support for CTAP2 hybrid over BLE behind a feature flag.
- daemon: Deduplicate USB state events emitted over D-Bus.
- daemon: Don't use hybrid when not available
- daemon: Cancel other transports, if one succeeded/failed
- daemon: Return InvalidStateError to caller when credential is excluded.
- ui: Add Georgian translations. (Thank you, @EkaterinePapava!)
- ui: Add a portal backend API to credentialsd-ui.
- ui: Allow setting client PIN during the flow when required.
- ui: Send initial list of devices on UI initialization.
- ui: Reorganize credential selection screen to promote hybrid QR code.
- ui: Convert UI templates to Blueprint.
- webext: Ignore conditional mediation requests.
- webext: Fix request routing issues when multiple tabs are active.
- webext: Only start extension during WebAuthn calls for performance.
- webext: Propagate gateway errors to JavaScript correctly.
- webext: Load Firefox extension on all sites

# [0.2.0] - 2025-02-18

## Breaking Changes

### Gateway API

- Added window handle parameter.

### UI Controller API

- Renamed `InitiateEventStream()` to `Subscribe()`.
- Serialized `BackgroundEvent`, `HybridState`, `UsbState` as tag-value structs.
- Added window handle parameter.

## Improvements

- Added NFC support.
- Added PRF support.
- Added translation support, with English and German translations.
- Added client information the initial UI prompt.
- Fixed user handle deserialization.
- Added a GUI for demo client.
- Notify user when a UV method is not set when required.

# [0.1.0] - 2025-08-14

## Breaking Changes

None.

## Improvements

- Initial release! 🎉 Includes support for USB and hybrid QR code credentials.
