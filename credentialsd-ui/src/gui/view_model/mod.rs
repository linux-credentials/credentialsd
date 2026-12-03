pub mod gtk;

use std::{fmt::Debug, sync::Arc};

use async_std::prelude::*;
use async_std::{
    channel::{Receiver, Sender},
    sync::Mutex as AsyncMutex,
};
use credentialsd_common::memfd::read_secret;
use credentialsd_common::model::{BackgroundEvent, Credential, TransportRestartReason};
use gettextrs::gettext;
use serde::{Deserialize, Serialize};
use tracing::{error, info};

use credentialsd_common::model::{Device, Operation, Transport};

use crate::{RequestingApplication, ViewRequest, client::FlowControlClient};

use super::ViewUpdate;

#[derive(Debug)]
pub(crate) struct ViewModel {
    flow_controller: Arc<AsyncMutex<FlowControlClient>>,
    tx_update: Sender<ViewUpdate>,
    rx_event: Receiver<ViewEvent>,
    title: String,
    subtitle: String,
    operation: Operation,
    rp_id: String,
    app_name: String,
    app_path_or_id: String,

    // Transports offered to the user, e.g. USB and hybrid
    transports: Vec<Transport>,
    devices: Vec<Device>,
    selected_device: Option<Device>,

    hybrid_qr_code_data: Option<Vec<u8>>,
}

impl ViewModel {
    pub(crate) fn new(
        request: ViewRequest,
        flow_controller: Arc<AsyncMutex<FlowControlClient>>,
        rx_event: Receiver<ViewEvent>,
        tx_update: Sender<ViewUpdate>,
    ) -> Self {
        let RequestingApplication {
            name: app_name,
            path_or_app_id: path,
        } = request.requesting_app;

        let app_name: Option<String> = app_name.into();
        let transports = request.initial_transports;
        let devices = request.devices;
        Self {
            flow_controller,
            rx_event,
            tx_update,
            operation: request.operation,
            rp_id: request.rp_id,
            app_name: app_name.unwrap_or_else(|| gettext("unknown application")),
            app_path_or_id: path,
            title: String::default(),
            subtitle: String::default(),
            transports,
            devices,
            selected_device: None,
            hybrid_qr_code_data: None,
        }
    }

    async fn update_title(&mut self) {
        let mut title = match self.operation {
            Operation::PublicKeyCreate => {
                // TRANSLATORS: %s1 is the "relying party" (think: domain name) where the request is coming from
                gettext("Create a passkey for %s1")
            }
            Operation::PublicKeyGet => {
                // TRANSLATORS: %s1 is the "relying party" (think: domain name) where the request is coming from
                gettext("Use a passkey for %s1")
            }
        }
        .to_string();
        title = title.replace("%s1", &self.rp_id);

        let mut subtitle = match self.operation {
            Operation::PublicKeyCreate => {
                // TRANSLATORS: %s1 is the "relying party" (e.g.: domain name) where the request is coming from
                // TRANSLATORS: %s2 is the application name (e.g.: firefox) where the request is coming from, <b></b> must be left untouched to make the name bold
                // TRANSLATORS: %s3 is the app ID (think: org.mozilla.firefox) of the requesting application
                gettext("<b>\"%s2\"</b> (%s3) is asking to create a credential to register at \"%s1\". Only proceed if you trust this process.")
            }
            Operation::PublicKeyGet => {
                // TRANSLATORS: %s1 is the "relying party" (think: domain name) where the request is coming from
                // TRANSLATORS: %s2 is the application name (e.g.: firefox) where the request is coming from, <b></b> must be left untouched to make the name bold
                // TRANSLATORS: %s3 is the app ID (think: org.mozilla.firefox) of the requesting application
                gettext("<b>\"%s2\"</b> (%s3) is asking to use a credential to sign in to \"%s1\". Only proceed if you trust this process.")
            }
        }
        .to_string();
        subtitle = subtitle.replace("%s1", &self.rp_id);
        subtitle = subtitle.replace("%s2", &self.app_name);
        subtitle = subtitle.replace("%s3", &self.app_path_or_id);
        self.title = title;
        self.subtitle = subtitle;
        let qr_prompt =
            // TRANSLATORS: %s1 is the relying party (think: domain name) where the request is coming from
            gettext("Scan the QR code using the camera on the device that has the passkey for %s1")
                .replace("%s1", &self.rp_id);
        // TRANSLATORS: %s1 is the relying party (think: domain name) where the request is coming from
        let usb_prompt = gettext("Insert and activate your security key to use it for %s1")
            .replace("%s1", &self.rp_id);
        self.tx_update
            .send(ViewUpdate::SetTitle {
                title: self.title.to_string(),
                subtitle: self.subtitle.to_string(),
                qr_prompt,
                usb_prompt,
            })
            .await
            .unwrap();
    }

    async fn send_devices(&self) {
        self.tx_update
            .send(ViewUpdate::SetDevices(self.devices.to_owned()))
            .await
            .unwrap();
    }

    async fn send_transports(&self) {
        self.tx_update
            .send(ViewUpdate::SetTransports(self.transports.to_owned()))
            .await
            .unwrap();
    }

    /// Stops offering transports that gave up for this request.
    async fn drop_transports(&mut self, gone: &[Transport]) {
        self.transports
            .retain(|transport| !gone.contains(transport));
        self.send_transports().await;
        if self.transports.is_empty() {
            self.tx_update
                .send(ViewUpdate::Failed(gettext(
                    "None of the available methods are working right now. Please try again later.",
                )))
                .await
                .unwrap();
        }
    }

    pub(crate) async fn start_discovery(&self) {
        let cred_service = self.flow_controller.lock().await;
        (*cred_service).discover_authenticators().await.unwrap();
    }

    pub(crate) async fn start_event_loop(&mut self) {
        let view_events = self.rx_event.clone().map(Event::View);
        let bg_events = {
            let mut cred_service = self.flow_controller.lock().await;
            cred_service.subscribe().await.unwrap()
        };
        let mut all_events = view_events.merge(bg_events.map(Event::Background));
        while let Some(event) = all_events.next().await {
            tracing::trace!("View event received: {event:?}");
            match event {
                Event::View(ViewEvent::Initiated) => {
                    self.update_title().await;
                    self.send_transports().await;
                    self.send_devices().await;
                    self.start_discovery().await;
                }
                Event::View(ViewEvent::DeviceSelected(id)) => {
                    let cred_service = self.flow_controller.lock().await;
                    if cred_service.select_device(id).await.is_err() {
                        error!("Failed to send pin to device");
                    }
                }
                Event::View(ViewEvent::PinEntered(pin)) => {
                    let mut cred_service = self.flow_controller.lock().await;
                    if cred_service.enter_client_pin(pin).await.is_err() {
                        error!("Failed to send pin to device");
                    }
                }
                Event::View(ViewEvent::SetNewDevicePin(pin)) => {
                    let mut cred_service = self.flow_controller.lock().await;
                    // To protect against writing too large of a message from bad user input,
                    // this function checks for a max. length and may return the error itself,
                    // without going through the device first
                    match cred_service.set_device_pin(pin).await {
                        Ok(_) => {}
                        Err(Some(error)) => {
                            self.tx_update
                                .send(ViewUpdate::PinNotSet { error })
                                .await
                                .unwrap();
                        }
                        Err(None) => {
                            error!("Failed to send new pin to device");
                        }
                    }
                }
                Event::View(ViewEvent::CredentialSelected(cred_id)) => {
                    println!(
                        "Credential selected: {:?}. Current Device: {:?}",
                        cred_id, self.selected_device
                    );

                    if self
                        .flow_controller
                        .lock()
                        .await
                        .select_credential(cred_id)
                        .await
                        .is_err()
                    {
                        tracing::error!("Failed to select credential from device.");
                        self.tx_update
                            .send(ViewUpdate::Failed(gettext(
                                "Failed to select credential from device.",
                            )))
                            .await
                            .unwrap();
                    }
                }
                Event::View(ViewEvent::UserCancelled) => {
                    self.tx_update.send(ViewUpdate::Cancelled).await.unwrap();
                    break;
                }

                Event::Background(BackgroundEvent::UsbConnected) => {
                    info!("Found USB device");
                    self.tx_update
                        .send(ViewUpdate::WaitingForDevice(Transport::Usb))
                        .await
                        .unwrap();
                }
                Event::Background(BackgroundEvent::NeedsPin { attempts_left }) => {
                    self.tx_update
                        .send(ViewUpdate::NeedsPin { attempts_left })
                        .await
                        .unwrap();
                }
                Event::Background(BackgroundEvent::PinNotSet { error }) => {
                    self.tx_update
                        .send(ViewUpdate::PinNotSet { error })
                        .await
                        .unwrap();
                }
                Event::Background(BackgroundEvent::NeedsUserVerification { attempts_left }) => {
                    self.tx_update
                        .send(ViewUpdate::NeedsUserVerification { attempts_left })
                        .await
                        .unwrap();
                }
                Event::Background(BackgroundEvent::NeedsUserPresence) => {
                    self.tx_update
                        .send(ViewUpdate::NeedsUserPresence)
                        .await
                        .unwrap();
                }
                Event::Background(BackgroundEvent::CeremonyCompleted) => {
                    self.tx_update.send(ViewUpdate::Completed).await.unwrap();
                }
                Event::Background(BackgroundEvent::UsbSelectingDevice) => {
                    self.tx_update
                        .send(ViewUpdate::SelectingDevice)
                        .await
                        .unwrap();
                }
                Event::Background(BackgroundEvent::UsbIdle)
                | Event::Background(BackgroundEvent::UsbWaiting) => {}
                Event::Background(BackgroundEvent::SelectingCredential { creds }) => {
                    self.tx_update
                        .send(ViewUpdate::SetCredentials(creds))
                        .await
                        .unwrap();
                }

                Event::Background(BackgroundEvent::ErrorTimedOut) => {
                    let error_msg = gettext("The credential request timed out. Please try again.");
                    self.tx_update
                        .send(ViewUpdate::Failed(error_msg))
                        .await
                        .unwrap()
                }
                Event::Background(
                    BackgroundEvent::ErrorAuthenticator | BackgroundEvent::ErrorInternal,
                ) => {
                    let error_msg = gettext(
                        "Something went wrong while retrieving a credential. Please try again later or use a different authenticator.",
                    );
                    self.tx_update
                        .send(ViewUpdate::Failed(error_msg))
                        .await
                        .unwrap()
                }
                Event::Background(BackgroundEvent::ErrorCredentialExcluded) => {
                    let error_msg =
                        gettext("This credential is already registered on this authenticator.");
                    self.tx_update
                        .send(ViewUpdate::Failed(error_msg))
                        .await
                        .unwrap()
                }
                Event::Background(BackgroundEvent::NfcConnected) => {
                    info!("Found NFC device");
                    self.tx_update
                        .send(ViewUpdate::WaitingForDevice(Transport::Nfc))
                        .await
                        .unwrap();
                }

                Event::Background(BackgroundEvent::AppIdle | BackgroundEvent::AppWaiting) => {}
                Event::Background(BackgroundEvent::NfcIdle | BackgroundEvent::NfcWaiting) => {}
                Event::Background(BackgroundEvent::HybridIdle) => {
                    self.hybrid_qr_code_data = None;
                }
                Event::Background(BackgroundEvent::HybridStarted(qr_code_fd)) => {
                    let qr_code_bytes = read_secret(qr_code_fd.into()).unwrap();
                    let qr_code = String::from_utf8(qr_code_bytes).unwrap();
                    self.hybrid_qr_code_data = Some(qr_code.clone().into_bytes());
                    self.tx_update
                        .send(ViewUpdate::HybridNeedsQrCode(qr_code))
                        .await
                        .unwrap();
                }
                Event::Background(BackgroundEvent::HybridConnecting) => {
                    self.hybrid_qr_code_data = None;
                    self.tx_update
                        .send(ViewUpdate::WaitingForDevice(Transport::HybridQr))
                        .await
                        .unwrap();
                    self.tx_update
                        .send(ViewUpdate::HybridConnecting)
                        .await
                        .unwrap();
                }
                Event::Background(BackgroundEvent::HybridConnected) => {
                    self.hybrid_qr_code_data = None;
                    self.tx_update
                        .send(ViewUpdate::HybridConnected)
                        .await
                        .unwrap();
                }
                // A transport gave up for this request: stop offering it. No
                // TransportRestarting here, as that would pull the user off the page
                // of a transport that still works.
                Event::Background(BackgroundEvent::HybridRestarting {
                    reason: TransportRestartReason::TransportUnavailable,
                }) => {
                    self.drop_transports(&[Transport::HybridQr, Transport::HybridLinked])
                        .await;
                }
                Event::Background(BackgroundEvent::UsbRestarting {
                    reason: TransportRestartReason::TransportUnavailable,
                }) => {
                    self.drop_transports(&[Transport::Usb]).await;
                }
                Event::Background(BackgroundEvent::NfcRestarting {
                    reason: TransportRestartReason::TransportUnavailable,
                }) => {
                    self.drop_transports(&[Transport::Nfc]).await;
                }
                Event::Background(
                    BackgroundEvent::AppRestarting { reason }
                    | BackgroundEvent::HybridRestarting { reason }
                    | BackgroundEvent::UsbRestarting { reason }
                    | BackgroundEvent::NfcRestarting { reason },
                ) => {
                    self.hybrid_qr_code_data = None;
                    let message = localized_transport_restart_reason(&reason);
                    self.tx_update
                        .send(ViewUpdate::TransportRestarting { message })
                        .await
                        .unwrap();
                }
                Event::Background(BackgroundEvent::ErrorCancelled) => {
                    self.hybrid_qr_code_data = None;
                    break;
                }
            };
        }
    }
}

#[derive(Serialize, Deserialize)]
pub enum ViewEvent {
    Initiated,
    DeviceSelected(String),
    CredentialSelected(String),
    PinEntered(String),
    SetNewDevicePin(String),
    UserCancelled,
}

impl Debug for ViewEvent {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Initiated => write!(f, "Initiated"),
            Self::DeviceSelected(id) => {
                f.debug_tuple(stringify!(DeviceSelected)).field(id).finish()
            }
            Self::CredentialSelected(arg0) => {
                f.debug_tuple("CredentialSelected").field(arg0).finish()
            }
            Self::PinEntered(_) => f.debug_tuple("PinEntered").field(&"******").finish(),
            Self::SetNewDevicePin(_) => f.debug_tuple("SetNewDevicePin").field(&"******").finish(),
            Self::UserCancelled => write!(f, "UserCancelled"),
        }
    }
}

fn localized_transport_restart_reason(reason: &TransportRestartReason) -> String {
    match reason {
        TransportRestartReason::Interrupted => gettext(
            "The previous attempt was interrupted. Please follow the new prompts to try again.",
        ),
        TransportRestartReason::NoCredentials => {
            gettext("No matching credentials on this authenticator. Please try a different one.")
        }
        TransportRestartReason::PinAttemptsExhausted => gettext(
            "No more PIN attempts allowed. Remove and reinsert your device, or use a different authenticator.",
        ),
        TransportRestartReason::TransportUnavailable => {
            gettext("This method isn't working right now. Please choose another one.")
        }
    }
}

#[derive(Debug)]
pub enum Event {
    Background(BackgroundEvent),
    View(ViewEvent),
}
