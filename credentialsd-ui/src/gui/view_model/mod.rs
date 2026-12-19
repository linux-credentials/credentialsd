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
use tracing::{error, info, warn};

use credentialsd_common::model::{Device, Operation, Transport};

use crate::{
    RequestingApplication, ViewRequest,
    client::{CTAP_CLIENT_SECRET_MAX_LEN, FlowControlClient},
    pin_history::{PinCheck, PinHistory, PinSalt},
};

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
    // Transports that gave up for this request, kept out of later updates
    stopped_transports: Vec<Transport>,
    selected_device: Option<Device>,

    hybrid_qr_code_data: Option<Vec<u8>>,

    /// Hashes of PINs already sent during the current PIN prompt, if the
    /// locked memory for them could be set up.
    pin_history: Option<PinHistory>,
    /// Salt for the current PIN prompt. Set while a device is asking for a
    /// PIN, and dropped together with the history as soon as it stops.
    pin_salt: Option<PinSalt>,
    /// PIN retries left, as last reported by the device.
    pin_attempts_left: Option<u32>,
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
            pid: _,
        } = request.requesting_app;

        let app_name: Option<String> = app_name.into();
        let transports = request.initial_transports;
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
            stopped_transports: Vec::new(),
            selected_device: None,
            hybrid_qr_code_data: None,
            pin_history: PinHistory::new()
                .inspect_err(|err| warn!(%err, "Not warning about repeated PIN entries"))
                .ok(),
            pin_salt: None,
            pin_attempts_left: None,
        }
    }

    /// Returns true if `pin` was already tried on the connected device and the
    /// user should be told instead of sending it again.
    fn pin_already_tried(&mut self, pin: &str) -> bool {
        // Over-long PINs are rejected without being sent, so never record them.
        if pin.len() > CTAP_CLIENT_SECRET_MAX_LEN {
            return false;
        }
        let (Some(history), Some(salt)) = (self.pin_history.as_mut(), self.pin_salt.as_ref())
        else {
            return false;
        };
        history.check(salt, pin.as_bytes()) == PinCheck::AlreadyTried
    }

    /// Starts a PIN history when a device asks for a PIN, and wipes it as
    /// soon as the prompt is over: the PIN was accepted, the device changed,
    /// or the request failed. Called for every event before it is handled.
    fn track_pin_prompt(&mut self, event: &Event) {
        match pin_prompt_change(event) {
            Some(PinPrompt::Open) => {
                if self.pin_salt.is_none() {
                    self.pin_salt = PinSalt::generate()
                        .inspect_err(|err| warn!(%err, "Not warning about repeated PIN entries"))
                        .ok();
                }
            }
            Some(PinPrompt::Closed) => {
                if self.pin_salt.take().is_some()
                    && let Some(history) = self.pin_history.as_mut()
                {
                    history.clear();
                }
            }
            None => {}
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

    async fn send_transports(&self) {
        self.tx_update
            .send(ViewUpdate::SetTransports(self.transports.to_owned()))
            .await
            .unwrap();
    }

    /// Offers the transports the daemon now reports, e.g. hybrid once Bluetooth
    /// was turned on, except those that gave up earlier in this request.
    async fn set_transports(&mut self, transports: Vec<Transport>) {
        self.transports = transports
            .into_iter()
            .filter(|transport| !self.stopped_transports.contains(transport))
            .collect();
        self.send_transports().await;
    }

    /// Stops offering transports that gave up for this request.
    async fn drop_transports(&mut self, gone: &[Transport]) {
        self.stopped_transports.extend_from_slice(gone);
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
            self.track_pin_prompt(&event);
            match event {
                Event::View(ViewEvent::Initiated) => {
                    self.update_title().await;
                    self.send_transports().await;
                    self.start_discovery().await;
                }
                Event::View(ViewEvent::PinEntered(pin)) => {
                    if self.pin_already_tried(&pin) {
                        self.tx_update
                            .send(ViewUpdate::PinAlreadyTried {
                                attempts_left: self.pin_attempts_left,
                            })
                            .await
                            .unwrap();
                        continue;
                    }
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
                        .send(ViewUpdate::WaitingForDevice(Device {
                            id: "TODO: bogus".to_string(),
                            transport: Transport::Usb,
                        }))
                        .await
                        .unwrap();
                }
                Event::Background(BackgroundEvent::NeedsPin { attempts_left }) => {
                    self.pin_attempts_left = attempts_left;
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
                        .send(ViewUpdate::WaitingForDevice(Device {
                            id: "TODO: bogus".to_string(),
                            transport: Transport::Nfc,
                        }))
                        .await
                        .unwrap();
                }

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
                        .send(ViewUpdate::WaitingForDevice(Device {
                            id: "TODO: bogus".to_string(),
                            transport: Transport::HybridQr,
                        }))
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
                Event::Background(BackgroundEvent::TransportsChanged(transports)) => {
                    info!("Available transports changed: {transports:?}");
                    self.set_transports(transports).await;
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
                    BackgroundEvent::HybridRestarting { reason }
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
    CredentialSelected(String),
    PinEntered(String),
    SetNewDevicePin(String),
    UserCancelled,
}

impl Debug for ViewEvent {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Initiated => write!(f, "Initiated"),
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

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum PinPrompt {
    Open,
    Closed,
}

/// How `event` affects the PIN prompt, if at all.
///
/// Events that cannot come from the device being asked for its PIN are
/// ignored, so that e.g. hybrid restarting in the background does not wipe
/// the history while the user is typing.
///
/// Any USB or NFC event ends the prompt. That assumes only one of the two is
/// discovering at a time, which holds while NFC discovery is disabled in the
/// daemon; if both run at once, events from the other transport should be
/// ignored like hybrid ones.
fn pin_prompt_change(event: &Event) -> Option<PinPrompt> {
    let Event::Background(event) = event else {
        return None;
    };
    match event {
        BackgroundEvent::NeedsPin { .. } => Some(PinPrompt::Open),
        BackgroundEvent::HybridIdle
        | BackgroundEvent::HybridStarted(_)
        | BackgroundEvent::HybridConnecting
        | BackgroundEvent::HybridConnected
        | BackgroundEvent::HybridRestarting { .. }
        // E.g. hybrid becoming available because Bluetooth was turned on.
        | BackgroundEvent::TransportsChanged(_) => None,
        BackgroundEvent::CeremonyCompleted
        | BackgroundEvent::PinNotSet { .. }
        | BackgroundEvent::NeedsUserVerification { .. }
        | BackgroundEvent::NeedsUserPresence
        | BackgroundEvent::SelectingCredential { .. }
        | BackgroundEvent::NfcIdle
        | BackgroundEvent::NfcWaiting
        | BackgroundEvent::NfcConnected
        | BackgroundEvent::NfcRestarting { .. }
        | BackgroundEvent::UsbIdle
        | BackgroundEvent::UsbWaiting
        | BackgroundEvent::UsbSelectingDevice
        | BackgroundEvent::UsbConnected
        | BackgroundEvent::UsbRestarting { .. }
        | BackgroundEvent::ErrorTimedOut
        | BackgroundEvent::ErrorCancelled
        | BackgroundEvent::ErrorCredentialExcluded
        | BackgroundEvent::ErrorAuthenticator
        | BackgroundEvent::ErrorInternal => Some(PinPrompt::Closed),
    }
}

#[cfg(test)]
mod tests {
    use async_std::channel::{Receiver, Sender, unbounded};
    use credentialsd_common::model::UserInteractedEvent;

    use super::*;

    struct Harness {
        view_tx: Sender<ViewEvent>,
        bg_tx: Sender<BackgroundEvent>,
        updates: Receiver<ViewUpdate>,
        sent: Receiver<UserInteractedEvent>,
    }

    fn view_model() -> (ViewModel, Harness) {
        view_model_with(Vec::new())
    }

    /// Creates a view model that initially offers `transports`.
    fn view_model_with(transports: Vec<Transport>) -> (ViewModel, Harness) {
        let (view_tx, view_rx) = unbounded();
        let (bg_tx, bg_rx) = unbounded();
        let (update_tx, updates) = unbounded();
        let (client_tx, sent) = unbounded();
        let client = FlowControlClient {
            tx: client_tx,
            rx: AsyncMutex::new(Some(bg_rx)),
        };
        let request = ViewRequest {
            operation: Operation::PublicKeyCreate,
            rp_id: "example.com".to_string(),
            requesting_app: RequestingApplication::default(),
            initial_transports: transports,
            window_handle: None,
            activation_token: None,
        };
        let vm = ViewModel::new(
            request,
            Arc::new(AsyncMutex::new(client)),
            view_rx,
            update_tx,
        );
        let harness = Harness {
            view_tx,
            bg_tx,
            updates,
            sent,
        };
        (vm, harness)
    }

    fn start() -> Harness {
        start_with(Vec::new())
    }

    fn start_with(transports: Vec<Transport>) -> Harness {
        let (mut vm, harness) = view_model_with(transports);
        async_std::task::spawn(async move { vm.start_event_loop().await });
        harness
    }

    impl Harness {
        /// Sends a background event and returns the first view update it
        /// causes.
        async fn background(&self, event: BackgroundEvent) -> ViewUpdate {
            self.bg_tx.send(event).await.unwrap();
            self.updates.recv().await.unwrap()
        }

        async fn connect_usb(&self) {
            let update = self.background(BackgroundEvent::UsbConnected).await;
            assert!(matches!(update, ViewUpdate::WaitingForDevice(_)));
        }

        async fn needs_pin(&self) {
            let update = self
                .background(BackgroundEvent::NeedsPin {
                    attempts_left: Some(8),
                })
                .await;
            assert!(matches!(update, ViewUpdate::NeedsPin { .. }));
        }

        /// Waits for the next view update, which must be the list of
        /// transports to offer.
        async fn next_transports(&self) -> Vec<Transport> {
            match self.updates.recv().await.unwrap() {
                ViewUpdate::SetTransports(transports) => transports,
                other => panic!("expected SetTransports, got {other:?}"),
            }
        }

        /// Enters `pin` and returns true if it was sent to the backend.
        async fn enter_pin(&self, pin: &str) -> bool {
            self.view_tx
                .send(ViewEvent::PinEntered(pin.to_string()))
                .await
                .unwrap();
            let sent = async { Ok(self.sent.recv().await.unwrap()) };
            let warned = async { Err(self.updates.recv().await.unwrap()) };
            match sent.race(warned).await {
                Ok(UserInteractedEvent::ClientPinEntered(_)) => true,
                Ok(other) => panic!("unexpected backend event {other:?}"),
                Err(ViewUpdate::PinAlreadyTried { .. }) => false,
                Err(other) => panic!("unexpected view update {other:?}"),
            }
        }
    }

    #[test]
    fn transport_list_follows_daemon_updates() {
        async_std::task::block_on(async {
            let h = start_with(vec![Transport::Usb]);

            h.bg_tx
                .send(BackgroundEvent::TransportsChanged(vec![
                    Transport::Usb,
                    Transport::HybridQr,
                ]))
                .await
                .unwrap();

            assert_eq!(
                h.next_transports().await,
                [Transport::Usb, Transport::HybridQr]
            );
        });
    }

    #[test]
    fn stopped_transport_stays_hidden_after_daemon_update() {
        async_std::task::block_on(async {
            let h = start_with(vec![Transport::Usb, Transport::Nfc]);

            h.bg_tx
                .send(BackgroundEvent::UsbRestarting {
                    reason: TransportRestartReason::TransportUnavailable,
                })
                .await
                .unwrap();
            assert_eq!(h.next_transports().await, [Transport::Nfc]);

            h.bg_tx
                .send(BackgroundEvent::TransportsChanged(vec![
                    Transport::Usb,
                    Transport::Nfc,
                    Transport::HybridQr,
                ]))
                .await
                .unwrap();
            assert_eq!(
                h.next_transports().await,
                [Transport::Nfc, Transport::HybridQr]
            );
        });
    }

    #[test]
    fn repeated_pin_is_never_sent() {
        async_std::task::block_on(async {
            let h = start();
            h.connect_usb().await;
            h.needs_pin().await;
            assert!(h.enter_pin("1234").await);
            assert!(!h.enter_pin("1234").await);
            assert!(!h.enter_pin("1234").await);
            assert!(h.enter_pin("5678").await);
        });
    }

    #[test]
    fn wrong_pin_prompt_keeps_history() {
        async_std::task::block_on(async {
            let h = start();
            h.connect_usb().await;
            h.needs_pin().await;
            assert!(h.enter_pin("1234").await);
            // The device rejected the PIN and asks again.
            h.needs_pin().await;
            assert!(!h.enter_pin("1234").await);
        });
    }

    #[test]
    fn hybrid_restart_during_pin_prompt_keeps_history() {
        async_std::task::block_on(async {
            let h = start();
            h.connect_usb().await;
            h.needs_pin().await;
            assert!(h.enter_pin("1234").await);
            let update = h
                .background(BackgroundEvent::HybridRestarting {
                    reason: TransportRestartReason::Interrupted,
                })
                .await;
            assert!(matches!(update, ViewUpdate::TransportRestarting { .. }));
            assert!(!h.enter_pin("1234").await);
        });
    }

    #[test]
    fn transports_change_during_pin_prompt_keeps_history() {
        async_std::task::block_on(async {
            let h = start();
            h.connect_usb().await;
            h.needs_pin().await;
            assert!(h.enter_pin("1234").await);
            let update = h
                .background(BackgroundEvent::TransportsChanged(vec![
                    Transport::Usb,
                    Transport::HybridQr,
                ]))
                .await;
            assert!(matches!(update, ViewUpdate::SetTransports(_)));
            assert!(!h.enter_pin("1234").await);
        });
    }

    #[test]
    fn error_during_pin_prompt_wipes_history_and_salt() {
        for error in [
            BackgroundEvent::ErrorAuthenticator,
            BackgroundEvent::ErrorInternal,
        ] {
            let (mut vm, _h) = view_model();
            vm.track_pin_prompt(&Event::Background(BackgroundEvent::NeedsPin {
                attempts_left: None,
            }));
            assert!(!vm.pin_already_tried("1234"));

            vm.track_pin_prompt(&Event::Background(error));
            assert!(vm.pin_salt.is_none());
            assert!(vm.pin_history.as_ref().unwrap().is_empty());
        }
    }

    #[test]
    fn transport_restart_forgets_tried_pins() {
        async_std::task::block_on(async {
            let h = start();
            h.connect_usb().await;
            h.needs_pin().await;
            assert!(h.enter_pin("1234").await);
            let update = h
                .background(BackgroundEvent::UsbRestarting {
                    reason: TransportRestartReason::Interrupted,
                })
                .await;
            assert!(matches!(update, ViewUpdate::TransportRestarting { .. }));
            h.needs_pin().await;
            assert!(h.enter_pin("1234").await);
        });
    }

    #[test]
    fn accepted_pin_forgets_tried_pins() {
        async_std::task::block_on(async {
            let h = start();
            h.connect_usb().await;
            h.needs_pin().await;
            assert!(h.enter_pin("1234").await);
            let update = h.background(BackgroundEvent::NeedsUserPresence).await;
            assert!(matches!(update, ViewUpdate::NeedsUserPresence));
            h.needs_pin().await;
            assert!(h.enter_pin("1234").await);
        });
    }

    #[test]
    fn new_connection_forgets_tried_pins() {
        async_std::task::block_on(async {
            let h = start();
            h.connect_usb().await;
            h.needs_pin().await;
            assert!(h.enter_pin("1234").await);
            h.connect_usb().await;
            h.needs_pin().await;
            assert!(h.enter_pin("1234").await);
        });
    }

    #[test]
    fn end_of_pin_prompt_wipes_history_and_salt() {
        let (mut vm, _h) = view_model();
        vm.track_pin_prompt(&Event::Background(BackgroundEvent::NeedsPin {
            attempts_left: None,
        }));
        assert!(vm.pin_salt.is_some());
        assert!(!vm.pin_already_tried("1234"));
        assert!(!vm.pin_history.as_ref().unwrap().is_empty());

        vm.track_pin_prompt(&Event::Background(BackgroundEvent::NeedsUserPresence));
        assert!(vm.pin_salt.is_none());
        assert!(vm.pin_history.as_ref().unwrap().is_empty());
    }

    #[test]
    fn pin_entered_without_prompt_is_not_recorded() {
        let (mut vm, _h) = view_model();
        assert!(!vm.pin_already_tried("1234"));
        assert!(vm.pin_history.as_ref().unwrap().is_empty());
    }

    #[test]
    fn over_long_pin_is_not_recorded() {
        async_std::task::block_on(async {
            let h = start();
            h.connect_usb().await;
            h.needs_pin().await;
            let long = "1".repeat(CTAP_CLIENT_SECRET_MAX_LEN + 1);
            h.view_tx
                .send(ViewEvent::PinEntered(long.clone()))
                .await
                .unwrap();
            h.view_tx.send(ViewEvent::PinEntered(long)).await.unwrap();
            // Neither entry is sent, and the second one is not reported as
            // already tried; the next valid PIN goes straight through.
            assert!(h.enter_pin("1234").await);
            assert!(h.updates.try_recv().is_err());
        });
    }
}
