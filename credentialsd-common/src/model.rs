use std::fmt::Display;

use serde::{Deserialize, Serialize, de::Visitor};

use zvariant::{self, DeserializeDict, NoneValue, Optional, OwnedFd, SerializeDict, Type, Value};

pub const BACKGROUND_EVENT_ERROR_INTERNAL: u32 = 0x80000001;
pub const BACKGROUND_EVENT_ERROR_TIMED_OUT: u32 = 0x80000002;
pub const BACKGROUND_EVENT_ERROR_CANCELLED: u32 = 0x80000003;
pub const BACKGROUND_EVENT_ERROR_AUTHENTICATOR: u32 = 0x80000004;
pub const BACKGROUND_EVENT_ERROR_CREDENTIAL_EXCLUDED: u32 = 0x80000006;

/// Credential service events intended to inform the UI.
#[derive(Debug, PartialEq)]
pub enum BackgroundEvent {
    CeremonyCompleted,
    NeedsPin {
        attempts_left: Option<u32>,
    },
    PinNotSet {
        error: PinNotSetError,
    },
    NeedsUserVerification {
        attempts_left: Option<u32>,
    },
    NeedsUserPresence,
    SelectingCredential {
        creds: Vec<Credential>,
    },

    HybridIdle,
    HybridStarted(OwnedFd),
    HybridConnecting,
    HybridConnected,
    /// The hybrid ceremony was interrupted by a non-terminating error and a new
    /// QR code is about to be issued. The UI should navigate back to the start
    /// page so the new QR becomes visible. With `TransportUnavailable`, hybrid
    /// stopped instead and the UI should stop offering it.
    HybridRestarting {
        reason: TransportRestartReason,
    },

    NfcIdle,
    NfcWaiting,
    NfcConnected,
    /// The NFC ceremony was interrupted by a non-terminating error and the
    /// transport is polling for a new device tap. The UI should navigate back
    /// to the start page. With `TransportUnavailable`, NFC stopped instead and
    /// the UI should stop offering it.
    NfcRestarting {
        reason: TransportRestartReason,
    },

    UsbIdle,
    UsbWaiting,
    UsbSelectingDevice,
    UsbConnected,
    /// The USB ceremony was interrupted by a non-terminating error and the
    /// transport is polling for a device. The UI should navigate back to the
    /// start page. With `TransportUnavailable`, USB stopped instead and the UI
    /// should stop offering it.
    UsbRestarting {
        reason: TransportRestartReason,
    },

    AppIdle,
    AppWaiting,
    AppRestarting {
        reason: TransportRestartReason,
    },

    ErrorInternal,
    ErrorTimedOut,
    ErrorCancelled,
    ErrorAuthenticator,
    ErrorCredentialExcluded,
}

/// Emitted when a client enters a PIN for the selected authenticator.
#[derive(Debug, SerializeDict, DeserializeDict, PartialEq, Type)]
#[zvariant(signature = "dict")]
pub struct ClientPinEnteredOptions {}

/// Emitted when a client enters a new PIN for a device.
#[derive(Debug, SerializeDict, DeserializeDict, PartialEq, Type)]
#[zvariant(signature = "dict")]
pub struct SetDevicePinOptions {}

#[derive(Clone, Debug, Default, SerializeDict, DeserializeDict, PartialEq, Type, Value)]
#[zvariant(signature = "dict")]
pub struct Credential {
    pub id: String,
    pub name: String,
    pub display_name: Option<String>,
}

/// Emitted when an an authenticator presents multiple matching credentials, and
/// the user selects one of them.
#[derive(Clone, Debug, PartialEq, SerializeDict, DeserializeDict, Type)]
pub struct CredentialSelectedOptions {}

#[derive(Clone, Debug, PartialEq, SerializeDict, DeserializeDict, Type)]
#[zvariant(signature = "dict")]
pub struct Device {
    pub id: String,
    pub transport: Transport,
}

/// Emitted when the user has selected a particular device for the ceremony, for
/// example, a credential manager.
#[derive(Debug, PartialEq, SerializeDict, DeserializeDict, Type)]
#[zvariant(signature = "dict")]
pub struct DeviceSelectedOptions {}

/// Emitted when the backend is ready to start credential discovery.
#[derive(Debug, PartialEq, SerializeDict, DeserializeDict, Type)]
#[zvariant(signature = "dict")]
pub struct DiscoveryRequestedOptions {}

impl From<DiscoveryRequestedOptions> for UserInteractedEvent {
    fn from(_: DiscoveryRequestedOptions) -> Self {
        UserInteractedEvent::DiscoveryRequested
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Type)]
#[zvariant(signature = "s")]
#[serde(rename_all = "PascalCase")]
pub enum PinNotSetError {
    /// PIN too short
    PinTooShort,
    /// PIN too long
    PinTooLong,
    /// PIN violates PinPolicy
    PinPolicyViolation,
    /// PIN change is required by the device
    PinChangeRequired,
    /// When no specific error is given (happens either in the initial PinNotSet-iteration,
    /// or if dbus receives an unknown string)
    #[serde(other)]
    PinNotSet,
}

#[derive(Debug, SerializeDict, DeserializeDict, Type)]
#[zvariant(signature = "dict")]
pub struct NotifyAppRestartingOptions {}

#[derive(Debug, PartialEq, SerializeDict, DeserializeDict, Type)]
#[zvariant(signature = "dict")]
pub struct NotifyNeedsPinOptions {}

#[derive(Debug, PartialEq, SerializeDict, DeserializeDict, Type)]
#[zvariant(signature = "dict")]
pub struct NotifyPinNotSetOptions {}

#[derive(Debug, SerializeDict, DeserializeDict, Type)]
#[zvariant(signature = "dict")]
pub struct NotifyNeedsUserVerificationOptions {}

#[derive(Debug, SerializeDict, DeserializeDict, Type)]
#[zvariant(signature = "dict")]
pub struct NotifyNeedsUserPresenceOptions {}

#[derive(Debug, SerializeDict, DeserializeDict, Type)]
#[zvariant(signature = "dict")]
pub struct NotifySelectingCredentialOptions {}

#[derive(Debug, SerializeDict, DeserializeDict, Type)]
#[zvariant(signature = "dict")]
pub struct NotifyHybridStartedOptions {}

#[derive(Debug, SerializeDict, DeserializeDict, Type)]
#[zvariant(signature = "dict")]
pub struct NotifyHybridConnectingOptions {}

/// Emitted
#[derive(Debug, SerializeDict, DeserializeDict, Type)]
#[zvariant(signature = "dict")]
pub struct NotifyHybridConnectedOptions {}

#[derive(Debug, SerializeDict, DeserializeDict, Type)]
#[zvariant(signature = "dict")]
pub struct NotifyNfcConnectedOptions {}

#[derive(Debug, SerializeDict, DeserializeDict, Type)]
#[zvariant(signature = "dict")]
pub struct NotifyUsbConnectedOptions {}

#[derive(Debug, SerializeDict, DeserializeDict, Type)]
#[zvariant(signature = "dict")]
pub struct NotifyHybridRestartingOptions {}

#[derive(Debug, SerializeDict, DeserializeDict, Type)]
#[zvariant(signature = "dict")]
pub struct NotifyUsbRestartingOptions {}

#[derive(Debug, SerializeDict, DeserializeDict, Type)]
#[zvariant(signature = "dict")]
pub struct NotifyNfcRestartingOptions {}

#[derive(Clone, Debug, Serialize, Deserialize, Type)]
pub enum Operation {
    PublicKeyCreate,
    PublicKeyGet,
}

#[derive(Clone, Debug, PartialEq, SerializeDict, DeserializeDict, Type)]
#[zvariant(signature = "dict")]
pub struct PortalBackendOptions {
    /// A token that can be used to activate the UI window.
    pub activation_token: Optional<String>,

    /// Top-level origin of the request if different from the origin.
    pub top_origin: Optional<String>,

    /// RP ID of the request. Required for WebAuthn/PublicKey requests.
    pub rp_id: Optional<String>,

    pub devices: Option<Vec<Device>>,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize, Type)]
#[zvariant(signature = "s")]
pub enum Transport {
    Ble,
    HybridLinked,
    HybridQr,
    Internal,
    Nfc,
    Usb,
}

impl TryInto<Transport> for String {
    type Error = String;

    fn try_into(self) -> Result<Transport, String> {
        let value: &str = self.as_ref();
        value.try_into()
    }
}

impl TryInto<Transport> for &str {
    type Error = String;

    fn try_into(self) -> Result<Transport, String> {
        match self {
            "Ble" => Ok(Transport::Ble),
            "HybridLinked" => Ok(Transport::HybridLinked),
            "HybridQr" => Ok(Transport::HybridQr),
            "Internal" => Ok(Transport::Internal),
            "Nfc" => Ok(Transport::Nfc),
            "Usb" => Ok(Transport::Usb),
            _ => Err(format!("Unrecognized transport: {}", self.to_owned())),
        }
    }
}

impl From<Transport> for String {
    fn from(val: Transport) -> Self {
        val.as_str().to_string()
    }
}

impl Transport {
    pub fn as_str(&self) -> &'static str {
        match self {
            Transport::Ble => "Ble",
            Transport::HybridLinked => "HybridLinked",
            Transport::HybridQr => "HybridQr",
            Transport::Internal => "Internal",
            Transport::Nfc => "Nfc",
            Transport::Usb => "Usb",
        }
    }
}

/// Machine-readable reason for a transport restart. Shared across all transports.
/// Human-readable strings are built by the UI (gettext).
///
/// Sent over D-Bus as the PascalCase variant name (signature `s`), so variant
/// names must remain stable across releases. Unknown strings deserialize to
/// `Interrupted`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Type)]
#[zvariant(signature = "s")]
#[serde(rename_all = "PascalCase")]
pub enum TransportRestartReason {
    /// No matching credentials were found on the device. The user should try
    /// a different authenticator.
    NoCredentials,
    /// Too many incorrect PIN attempts on this device — it is now locked. The
    /// user should remove and reinsert the device, or use a different authenticator.
    PinAttemptsExhausted,
    /// The transport failed repeatedly before the user interacted with it and
    /// stopped for the rest of this request; it will not restart. The UI should
    /// stop offering it. The other transports keep running.
    TransportUnavailable,
    /// The ceremony was interrupted before completing — transport error,
    /// user cancelled on their phone/device, or an unrecoverable authenticator
    /// error. The user should follow the new prompts to retry.
    /// Also used when dbus receives an unknown string. Must stay the last
    /// variant (`#[serde(other)]` requirement).
    #[serde(other)]
    Interrupted,
}

pub enum UserInteractedEvent {
    /// Start discovery
    DiscoveryRequested,

    DeviceSelected(String),

    /// Send client PIN. Length of the PIN MUST not be greater than 63 bytes.
    /// File descriptor must be memory-mapped to be read.
    ClientPinEntered(OwnedFd),

    /// Set new client PIN. Length of the PIN MUST not be greater than 63 bytes.
    /// File descriptor must be memory-mapped to be read.
    SetDevicePin(OwnedFd),

    /// Select a credential by credential ID
    CredentialSelected(String),

    RequestCancelled,
}

impl std::fmt::Debug for UserInteractedEvent {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::DiscoveryRequested => write!(f, stringify!(DiscoveryRequested)),
            Self::DeviceSelected(id) => {
                f.debug_tuple(stringify!(DeviceSelected)).field(id).finish()
            }
            Self::ClientPinEntered(_) => f
                .debug_tuple(stringify!(ClientPinEntered))
                .field(&"******".to_string())
                .finish(),
            Self::SetDevicePin(_) => f
                .debug_tuple(stringify!(SetDevicePin))
                .field(&"******".to_string())
                .finish(),
            Self::CredentialSelected(arg0) => f
                .debug_tuple(stringify!(CredentialSelected))
                .field(arg0)
                .finish(),
            Self::RequestCancelled => write!(f, stringify!(RequestCancelled)),
        }
    }
}

#[derive(Clone, Debug, PartialEq, Type)]
#[zvariant(signature = "s")]
pub enum WindowHandle {
    Wayland(String),
    X11(String),
}

impl NoneValue for WindowHandle {
    type NoneType = String;

    fn null_value() -> Self::NoneType {
        String::new()
    }
}

impl Serialize for WindowHandle {
    fn serialize<S>(&self, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: serde::Serializer,
    {
        serializer.serialize_str(&self.to_string())
    }
}

impl<'de> Deserialize<'de> for WindowHandle {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: serde::Deserializer<'de>,
    {
        deserializer.deserialize_str(WindowHandleVisitor {})
    }
}

struct WindowHandleVisitor;

impl<'de> Visitor<'de> for WindowHandleVisitor {
    type Value = WindowHandle;

    fn expecting(&self, f: &mut std::fmt::Formatter) -> std::fmt::Result {
        write!(
            f,
            "a window handle formatted as `<window system>:<handle value>`"
        )
    }

    fn visit_borrowed_str<E>(self, v: &'de str) -> Result<Self::Value, E>
    where
        E: serde::de::Error,
    {
        v.try_into().map_err(E::custom)
    }
}

impl TryFrom<String> for WindowHandle {
    type Error = String;

    fn try_from(value: String) -> Result<Self, Self::Error> {
        WindowHandle::try_from(value.as_ref())
    }
}

impl TryFrom<&str> for WindowHandle {
    type Error = String;

    fn try_from(value: &str) -> Result<Self, Self::Error> {
        match value.split_once(':') {
            Some(("x11", handle)) => Ok(Self::X11(handle.to_string())),
            Some(("wayland", xid)) => Ok(Self::Wayland(xid.to_string())),
            Some((window_system, _)) => Err(format!("Unknown windowing system: {window_system}")),
            None => Err("Invalid window handle string format".to_string()),
        }
    }
}

impl Display for WindowHandle {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Wayland(handle) => write!(f, "wayland:{handle}"),
            Self::X11(xid) => write!(f, "x11:{xid}"),
        }
    }
}

#[cfg(test)]
mod tests {
    use zvariant::Value;

    use super::Credential;

    #[test]
    fn credential_dict_uses_webauthn_field_names() {
        let cred = Credential {
            id: String::from("abc"),
            name: String::from("alice@example.com"),
            display_name: Some(String::from("Alice")),
        };
        let Value::Dict(dict) = Value::from(cred) else {
            panic!("Credential should serialize as a dict");
        };
        let get = |key: &str| dict.get::<&str, String>(&key).unwrap();
        assert_eq!(get("name").as_deref(), Some("alice@example.com"));
        assert_eq!(get("display_name").as_deref(), Some("Alice"));
        assert_eq!(get("username"), None);
    }
}
