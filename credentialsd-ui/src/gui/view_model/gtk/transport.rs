use credentialsd_common::model::Transport;
use gtk::glib;

#[derive(Debug, Copy, Clone, PartialEq, Eq, Default, glib::Enum)]
#[enum_type(name = "Transport")]
pub enum TransportType {
    #[default]
    Unknown,
    Ble,
    HybridLinked,
    HybridQr,
    Internal,
    Nfc,
    Usb,
}

impl From<&Transport> for TransportType {
    fn from(value: &Transport) -> Self {
        match value {
            Transport::Ble => TransportType::Ble,
            Transport::HybridLinked => TransportType::HybridLinked,
            Transport::HybridQr => TransportType::HybridQr,
            Transport::Internal => TransportType::Internal,
            Transport::Nfc => TransportType::Nfc,
            Transport::Usb => TransportType::Usb,
        }
    }
}
