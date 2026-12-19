use std::sync::{
    Arc,
    atomic::{AtomicBool, Ordering},
};

use async_std::{
    channel::{self, Receiver, Sender},
    sync::Mutex as AsyncMutex,
    task::JoinHandle,
};
use futures_lite::{FutureExt, StreamExt};
use gio_unix::DesktopAppInfo;
use gio_unix::prelude::AppInfoExt;
use tracing::Instrument;
use zbus::{
    Connection, ObjectServer,
    fdo::{self, DBusProxy},
    interface,
    message::Header,
    names::{BusName, OwnedUniqueName},
    object_server::{InterfaceRef, SignalEmitter},
    zvariant::{ObjectPath, Optional, OwnedFd, OwnedObjectPath},
};

use credentialsd_common::model::{
    BACKGROUND_EVENT_ERROR_AUTHENTICATOR, BACKGROUND_EVENT_ERROR_CANCELLED,
    BACKGROUND_EVENT_ERROR_CREDENTIAL_EXCLUDED, BACKGROUND_EVENT_ERROR_INTERNAL,
    BACKGROUND_EVENT_ERROR_TIMED_OUT, BackgroundEvent, ClientPinEnteredOptions, Credential,
    CredentialSelectedOptions, DiscoveryRequestedOptions, NotifyHybridConnectedOptions,
    NotifyHybridConnectingOptions, NotifyHybridRestartingOptions, NotifyHybridStartedOptions,
    NotifyNeedsPinOptions, NotifyNeedsUserPresenceOptions, NotifyNeedsUserVerificationOptions,
    NotifyNfcConnectedOptions, NotifyNfcRestartingOptions, NotifyPinNotSetOptions,
    NotifySelectingCredentialOptions, NotifyUsbConnectedOptions, NotifyUsbRestartingOptions,
    Operation, PinNotSetError, PortalBackendOptions, SetDevicePinOptions, Transport,
    TransportRestartReason, UserInteractedEvent, WindowHandle,
};

use crate::{RequestingApplication, ViewRequest, client::FlowControlClient};

pub struct CredentialPortalBackend {
    pub request_tx: Sender<(
        ViewRequest,
        Arc<AsyncMutex<FlowControlClient>>,
        Receiver<()>,
    )>,
}

#[derive(Debug, Clone)]
pub(crate) struct UiContext {
    parent_window: Option<WindowHandle>,
    r#type: Operation,
    transports: Vec<Transport>,
    app_id: String,
    app_display_name: String,
    app_pid: u32,
    options: PortalBackendOptions,
}

/// These methods are called by the credential service to control the UI.
#[interface(name = "org.freedesktop.impl.portal.experimental.Credential")]
impl CredentialPortalBackend {
    // D-Bus has long argument signatures.
    #[expect(clippy::too_many_arguments)]
    async fn create_session(
        &self,
        #[zbus(connection)] connection: &Connection,
        #[zbus(header)] header: Header<'_>,
        #[zbus(object_server)] object_server: &ObjectServer,
        #[zbus(signal_emitter)] signal_emitter: SignalEmitter<'_>,
        session_handle: OwnedObjectPath,
        parent_window: Optional<WindowHandle>,
        _origin: String,
        r#type: Operation,
        transports: Vec<Transport>,
        app_id: String,
        app_pid: u32,
        options: PortalBackendOptions,
    ) -> fdo::Result<()> {
        let Some(sender) = header.sender().map(|h| h.to_owned()) else {
            return Err(fdo::Error::BadAddress("Sender not found".to_string()));
        };

        // Set up cancellation background task.
        let CancelHandle {
            cancel_task,
            client_cancelled_tx,
            gui_stopped_tx,
            cancel_gui_rx,
        } = setup_cancellation(
            connection,
            object_server.to_owned(),
            sender.to_owned().into(),
            session_handle.clone(),
        )
        .await?;

        let app_display_name = DesktopAppInfo::new(&format!("{app_id}.desktop"))
            .ok_or_else(|| {
                fdo::Error::Failed(format!(
                    "Failed to retrieve app name for {app_id}: Could not find desktop file"
                ))
            })?
            .display_name()
            .to_string();

        let ui_context = UiContext {
            parent_window: parent_window.into(),
            r#type,
            transports,
            app_id,
            app_display_name,
            app_pid,
            options,
        };
        let ui_events_forwarder_task = Arc::new(AsyncMutex::new(None));
        let ceremony = CeremonyObject {
            ui_context,
            request_tx: self.request_tx.clone(),
            return_address: sender.to_owned().into(),
            ui_events_forwarder_task: ui_events_forwarder_task.clone(),
            bg_events_tx: None,
            session_handle: session_handle.clone(),
        };

        let mut session = CeremonySession::new(
            ui_events_forwarder_task,
            Arc::new(AsyncMutex::new(Some(cancel_task))),
            client_cancelled_tx,
            ceremony,
            session_handle.clone(),
        );
        session
            .start(
                object_server.to_owned(),
                gui_stopped_tx,
                cancel_gui_rx,
                signal_emitter.to_owned(),
            )
            .await?;
        let session_created = object_server.at(session_handle.clone(), session).await?;
        if !session_created {
            tracing::warn!(%session_handle, "Client requested session that already exists");
            return Err(fdo::Error::Failed("Could not create session".to_string()));
        }

        tracing::debug!(%session_handle, "Received UI launch request");
        Ok(())
    }

    /// Called when the authenticator needs a client PIN.
    async fn notify_needs_pin(
        &self,
        #[zbus(object_server)] object_server: &ObjectServer,
        session_handle: ObjectPath<'_>,
        attempts_left: u32,
        _options: NotifyNeedsPinOptions,
    ) -> fdo::Result<()> {
        let attempts_left = if attempts_left == u32::MAX {
            None
        } else {
            Some(attempts_left)
        };
        self.notify_state_changed(
            object_server,
            session_handle,
            BackgroundEvent::NeedsPin { attempts_left },
        )
        .await
    }

    /// Called when the authenticator needs a client PIN, but the device
    /// has no PIN set yet. This flow allows to set a new PIN on the fly.
    async fn notify_pin_not_set(
        &self,
        #[zbus(object_server)] object_server: &ObjectServer,
        session_handle: ObjectPath<'_>,
        error: PinNotSetError,
        _options: NotifyPinNotSetOptions,
    ) -> fdo::Result<()> {
        self.notify_state_changed(
            object_server,
            session_handle,
            BackgroundEvent::PinNotSet { error },
        )
        .await
    }

    /// Called when the authenticator needs a user verification gesture.
    async fn notify_needs_user_verification(
        &self,
        #[zbus(object_server)] object_server: &ObjectServer,
        session_handle: ObjectPath<'_>,
        attempts_left: u32,
        _options: NotifyNeedsUserVerificationOptions,
    ) -> fdo::Result<()> {
        let attempts_left = if attempts_left == u32::MAX {
            None
        } else {
            Some(attempts_left)
        };
        self.notify_state_changed(
            object_server,
            session_handle,
            BackgroundEvent::NeedsUserVerification { attempts_left },
        )
        .await
    }

    /// Called when the authenticator needs a user presence gesture.
    async fn notify_needs_user_presence(
        &self,
        #[zbus(object_server)] object_server: &ObjectServer,
        session_handle: ObjectPath<'_>,
        _options: NotifyNeedsUserPresenceOptions,
    ) -> fdo::Result<()> {
        self.notify_state_changed(
            object_server,
            session_handle,
            BackgroundEvent::NeedsUserPresence,
        )
        .await
    }

    /// Called when the authenticator detects multiple credentials matching
    /// credentials for a request.
    async fn notify_selecting_credential(
        &self,
        #[zbus(object_server)] object_server: &ObjectServer,
        session_handle: ObjectPath<'_>,
        credentials: Vec<Credential>,
        _options: NotifySelectingCredentialOptions,
    ) -> fdo::Result<()> {
        self.notify_state_changed(
            object_server,
            session_handle,
            BackgroundEvent::SelectingCredential { creds: credentials },
        )
        .await
    }

    /// Called when the platform begins scanning for CTAP2 hybrid advertisements.
    async fn notify_hybrid_started(
        &self,
        #[zbus(object_server)] object_server: &ObjectServer,
        session_handle: ObjectPath<'_>,
        invocation_data: OwnedFd,
        _options: NotifyHybridStartedOptions,
    ) -> fdo::Result<()> {
        self.notify_state_changed(
            object_server,
            session_handle,
            BackgroundEvent::HybridStarted(invocation_data),
        )
        .await
    }

    /// Called when the platform has received a CTAP2 hybrid advertisement and is
    /// establishing a channel.
    async fn notify_hybrid_connecting(
        &self,
        #[zbus(object_server)] object_server: &ObjectServer,
        session_handle: ObjectPath<'_>,
        _options: NotifyHybridConnectingOptions,
    ) -> fdo::Result<()> {
        self.notify_state_changed(
            object_server,
            session_handle,
            BackgroundEvent::HybridConnecting,
        )
        .await
    }

    /// Called when a CTAP2 hybrid channel has been established.
    async fn notify_hybrid_connected(
        &self,
        #[zbus(object_server)] object_server: &ObjectServer,
        session_handle: ObjectPath<'_>,
        _options: NotifyHybridConnectedOptions,
    ) -> fdo::Result<()> {
        self.notify_state_changed(
            object_server,
            session_handle,
            BackgroundEvent::HybridConnected,
        )
        .await
    }

    /// Called when a NFC authenticator has connected.
    async fn notify_nfc_connected(
        &self,
        #[zbus(object_server)] object_server: &ObjectServer,
        session_handle: ObjectPath<'_>,
        _options: NotifyNfcConnectedOptions,
    ) -> fdo::Result<()> {
        self.notify_state_changed(object_server, session_handle, BackgroundEvent::NfcConnected)
            .await
    }

    /// Called when a USB authenticator has been selected by the user.
    async fn notify_usb_connected(
        &self,
        #[zbus(object_server)] object_server: &ObjectServer,
        session_handle: ObjectPath<'_>,
        _options: NotifyUsbConnectedOptions,
    ) -> fdo::Result<()> {
        self.notify_state_changed(object_server, session_handle, BackgroundEvent::UsbConnected)
            .await
    }

    async fn notify_hybrid_restarting(
        &self,
        #[zbus(object_server)] object_server: &ObjectServer,
        session_handle: ObjectPath<'_>,
        reason: TransportRestartReason,
        _options: NotifyHybridRestartingOptions,
    ) -> fdo::Result<()> {
        self.notify_state_changed(
            object_server,
            session_handle,
            BackgroundEvent::HybridRestarting { reason },
        )
        .await
    }

    async fn notify_usb_restarting(
        &self,
        #[zbus(object_server)] object_server: &ObjectServer,
        session_handle: ObjectPath<'_>,
        reason: TransportRestartReason,
        _options: NotifyUsbRestartingOptions,
    ) -> fdo::Result<()> {
        self.notify_state_changed(
            object_server,
            session_handle,
            BackgroundEvent::UsbRestarting { reason },
        )
        .await
    }

    async fn notify_nfc_restarting(
        &self,
        #[zbus(object_server)] object_server: &ObjectServer,
        session_handle: ObjectPath<'_>,
        reason: TransportRestartReason,
        _options: NotifyNfcRestartingOptions,
    ) -> fdo::Result<()> {
        self.notify_state_changed(
            object_server,
            session_handle,
            BackgroundEvent::NfcRestarting { reason },
        )
        .await
    }

    /// Called when the authentication ceremony completes successfully.
    async fn notify_ceremony_completed(
        &self,
        #[zbus(object_server)] object_server: &ObjectServer,
        session_handle: ObjectPath<'_>,
    ) -> fdo::Result<()> {
        self.notify_state_changed(
            object_server,
            session_handle,
            BackgroundEvent::CeremonyCompleted,
        )
        .await
    }

    /// Called when an error occurs during the authentication ceremony completes successfully.
    async fn notify_error_occurred(
        &self,
        #[zbus(object_server)] object_server: &ObjectServer,
        session_handle: ObjectPath<'_>,
        error: u32,
    ) -> fdo::Result<()> {
        let error_event = match error {
            BACKGROUND_EVENT_ERROR_INTERNAL => Ok(BackgroundEvent::ErrorInternal),
            BACKGROUND_EVENT_ERROR_TIMED_OUT => Ok(BackgroundEvent::ErrorTimedOut),
            BACKGROUND_EVENT_ERROR_CANCELLED => Ok(BackgroundEvent::ErrorCancelled),
            BACKGROUND_EVENT_ERROR_AUTHENTICATOR => Ok(BackgroundEvent::ErrorAuthenticator),
            BACKGROUND_EVENT_ERROR_CREDENTIAL_EXCLUDED => {
                Ok(BackgroundEvent::ErrorCredentialExcluded)
            }
            _ => Err(fdo::Error::Failed("Unknown error code".to_string())),
        }?;
        self.notify_state_changed(object_server, session_handle, error_event)
            .await
    }

    #[zbus(signal)]
    async fn discovery_requested(
        emitter: SignalEmitter<'_>,
        session_handle: ObjectPath<'_>,
        options: DiscoveryRequestedOptions,
    ) -> zbus::Result<()>;

    #[zbus(signal)]
    async fn client_pin_entered(
        emitter: SignalEmitter<'_>,
        session_handle: ObjectPath<'_>,
        pin_fd: OwnedFd,
        options: ClientPinEnteredOptions,
    ) -> zbus::Result<()>;

    #[zbus(signal)]
    async fn set_device_pin(
        emitter: SignalEmitter<'_>,
        session_handle: ObjectPath<'_>,
        pin_fd: OwnedFd,
        options: SetDevicePinOptions,
    ) -> zbus::Result<()>;

    #[zbus(signal)]
    async fn credential_selected(
        emitter: SignalEmitter<'_>,
        session_handle: ObjectPath<'_>,
        id: String,
        options: CredentialSelectedOptions,
    ) -> zbus::Result<()>;
}

impl CredentialPortalBackend {
    async fn notify_state_changed(
        &self,
        object_server: &ObjectServer,
        session_handle: ObjectPath<'_>,
        event: BackgroundEvent,
    ) -> fdo::Result<()> {
        let span = tracing::info_span!("NotifyStateChanged", %session_handle);
        match object_server
            .interface::<_, CeremonySession>(&session_handle)
            .instrument(span)
            .await
        {
            Ok(session_iface) => {
                let session = session_iface.get_mut().await;
                if let Err(err) = session.ceremony.on_state_changed(event).await {
                    tracing::debug!(
                        %err, "Error occurred while forwarding state update to ceremony session. Closing session."
                    );
                    CeremonySession::shutdown(object_server, session_handle).await?;
                    return Err(fdo::Error::Failed(
                        "Error sending state notification. Closing session.".to_string(),
                    ));
                };
                Ok(())
            }
            Err(zbus::Error::InterfaceNotFound) => {
                tracing::info!(%session_handle, "No session exists at the requested path");
                Err(fdo::Error::Failed(format!(
                    "No session exists at {session_handle}"
                )))
            }
            Err(err) => {
                tracing::error!(%session_handle, %err, "Unknown error occurred while looking up session");
                Err(fdo::Error::Failed(format!(
                    "Unknown error occurred while looking up session for {session_handle}"
                )))
            }
        }
    }
}

struct CancelHandle {
    cancel_task: JoinHandle<()>,
    client_cancelled_tx: Sender<Result<(), fdo::Error>>,
    gui_stopped_tx: Sender<Result<(), fdo::Error>>,
    cancel_gui_rx: Receiver<()>,
}

async fn setup_cancellation(
    connection: &Connection,
    object_server: ObjectServer,
    sender: OwnedUniqueName,
    session_handle: OwnedObjectPath,
) -> fdo::Result<CancelHandle> {
    let (client_cancelled_tx, client_cancelled_rx) = channel::bounded(1);
    let (gui_stopped_tx, gui_stopped_rx) = channel::bounded(1);
    let (cancel_gui_tx, cancel_gui_rx) = channel::bounded(1);
    let client_disconnected_rx = notify_on_disconnected(connection, sender.clone().into()).await?;
    let cancel_task = async_std::task::spawn(async move {
        enum Ended {
            ClientDisconnected,
            ClientCancelled,
            GuiStopped,
        }
        let disconnect_fut = async {
            (
                Ended::ClientDisconnected,
                client_disconnected_rx.recv().await,
            )
        };
        let cancel_fut = async { (Ended::ClientCancelled, client_cancelled_rx.recv().await) };
        let gui_stopped_fut = async { (Ended::GuiStopped, gui_stopped_rx.recv().await) };

        let (ended, result) = disconnect_fut.race(cancel_fut).race(gui_stopped_fut).await;
        match (ended, result) {
            (Ended::ClientDisconnected, Ok(Ok(()))) => {
                tracing::debug!(%sender, "Client disconnected, dropping request")
            }
            (Ended::ClientDisconnected, Ok(Err(err))) => {
                tracing::error!(%sender, %err, "Failed to watch for client disconnection")
            }
            (Ended::ClientDisconnected, Err(_)) => {
                tracing::error!(%sender, "Client disconnection task dropped prematurely")
            }
            // The channel also closes when the session is removed, e.g.
            // after the user closed the window.
            (Ended::ClientCancelled, _) => {
                tracing::debug!(%sender, "Client cancelled or session closed, dropping request")
            }
            // Also when the UI event forwarder failed or was cancelled, while
            // the GUI may still be running; it's cancelled below either way.
            (Ended::GuiStopped, _) => {
                tracing::debug!(%sender, "UI events ended, cleaning up request")
            }
        }

        // The send only fails when the GUI has already closed, e.g. because
        // the user closed the window, so there is nothing left to cancel.
        if cancel_gui_tx.send(()).await.is_err() {
            tracing::debug!("GUI already closed, not sending cancellation request");
        };

        match CeremonySession::shutdown(&object_server, session_handle.as_ref()).await {
            Ok(_) => {}
            Err(zbus::Error::InterfaceNotFound) => {
                tracing::debug!(%session_handle, "Session handle not found");
            }
            Err(err) => {
                tracing::error!(%session_handle, %err, "Error occurred while shutting down session");
            }
        };
    });
    Ok(CancelHandle {
        cancel_task,
        client_cancelled_tx,
        gui_stopped_tx,
        cancel_gui_rx,
    })
}

async fn notify_on_disconnected(
    conn: &Connection,
    bus_name: BusName<'static>,
) -> Result<Receiver<fdo::Result<()>>, fdo::Error> {
    let (tx, rx) = channel::bounded(1);
    let dbus = DBusProxy::new(conn).await?;

    if !dbus.name_has_owner((&bus_name).into()).await? {
        _ = tx.send(Ok(())).await;
        tracing::trace!(%bus_name, "Name not connected.");
        return Ok(rx);
    }
    async_std::task::spawn(async move {
        async fn watch(dbus: DBusProxy<'_>, bus_name: BusName<'_>) -> fdo::Result<()> {
            let mut stream = dbus.receive_name_owner_changed().await?;
            while let Some(signal) = stream.next().await {
                let args = signal.args()?;
                if args.name == bus_name && args.new_owner.is_none() {
                    tracing::trace!(%bus_name, "Name owner disconnected.");
                    return Ok(());
                }
            }
            Err(fdo::Error::Disconnected(format!(
                "Disconnected from bus while waiting for name owner change on {bus_name}"
            )))
        }
        let res = watch(dbus, bus_name).await;
        _ = tx.send(res).await;
    });
    Ok(rx)
}

pub struct CeremonyObject {
    ui_context: UiContext,
    pub request_tx: Sender<(
        ViewRequest,
        Arc<AsyncMutex<FlowControlClient>>,
        Receiver<()>,
    )>,
    pub return_address: OwnedUniqueName,
    ui_events_forwarder_task: Arc<AsyncMutex<Option<JoinHandle<()>>>>,
    bg_events_tx: Option<Sender<BackgroundEvent>>,
    session_handle: OwnedObjectPath,
}

impl CeremonyObject {
    /// Start the UI ceremony with an initial set of available credential interfaces.
    async fn start(
        &mut self,
        object_server: ObjectServer,
        stopped_tx: Sender<fdo::Result<()>>,
        cancel_rx: Receiver<()>,
        emitter: SignalEmitter<'static>,
    ) -> fdo::Result<()> {
        let mut ui_events_task = self.ui_events_forwarder_task.lock().await;
        if ui_events_task.is_some() {
            tracing::warn!("Start() method called more than once. Ignoring.");
            return Ok(());
        }

        let (ui_events_tx, ui_events_rx) = channel::bounded(32);
        let (bg_events_tx, bg_events_rx) = channel::bounded(32);
        let flow_control_client = FlowControlClient {
            tx: ui_events_tx,
            rx: AsyncMutex::new(Some(bg_events_rx)),
        };
        self.bg_events_tx = Some(bg_events_tx);

        let emitter = emitter
            .set_destination(BusName::Unique(self.return_address.as_ref()))
            .to_owned();
        let session_handle = self.session_handle.clone();
        *ui_events_task = Some(async_std::task::spawn(async move {
            while let Ok(ui_event) = ui_events_rx.recv().await {
                if let Err(err) = Self::on_user_interacted(
                    &object_server,
                    &emitter,
                    session_handle.as_ref(),
                    ui_event,
                )
                .await
                {
                    tracing::trace!(%session_handle, %err, "Failed to send UI event signal.");
                    break;
                }
            }
            tracing::trace!("ui_events_task ending");
            // The send only fails when the request was already cleaned up,
            // e.g. because the client disconnected first.
            if stopped_tx.send(Ok(())).await.is_err() {
                tracing::debug!("Request already cleaned up");
            };
        }));

        // TODO:
        // - calculate the registrable domain of the origin's hostname using Public Suffix List.
        // - if rp_id does not match origin, then send both origin's domain and the
        // domain and RP ID, and follow the guidance in WebAuthn level 3 for
        // displaying dialogs for cross-origin ceremonies.
        // https://www.w3.org/TR/webauthn-3/#sctn-cross-origin-use
        let rp_id = match self.ui_context.r#type {
            Operation::PublicKeyCreate | Operation::PublicKeyGet => self
                .ui_context
                .options
                .rp_id
                .as_ref()
                .ok_or_else(|| {
                    {
                        fdo::Error::InvalidArgs(
                            "rp_id is required for public key credential requests".to_string(),
                        )
                    }
                })?
                .to_string(),
        };

        let req = (
            ViewRequest {
                operation: self.ui_context.r#type.clone(),
                rp_id,
                requesting_app: RequestingApplication {
                    path_or_app_id: self.ui_context.app_id.clone(),
                    name: self.ui_context.app_display_name.clone(),
                    pid: self.ui_context.app_pid,
                },
                initial_transports: self.ui_context.transports.clone(),
                window_handle: self.ui_context.parent_window.clone(),
                activation_token: activation_token(&self.ui_context.options),
            },
            Arc::new(AsyncMutex::new(flow_control_client)),
            cancel_rx,
        );
        if self.request_tx.send(req).await.is_err() {
            tracing::error!("Received message to start flow, but GUI thread is not listening.");
            return Err(fdo::Error::Failed("Failed to start GUI".to_string()));
        }
        Ok(())
    }

    async fn on_state_changed(&self, event: BackgroundEvent) -> fdo::Result<()> {
        tracing::trace!(?event, "Received background event");
        if let Some(tx) = &self.bg_events_tx {
            if tx.send(event).await.is_ok() {
                return Ok(());
            }
            tracing::error!("Failed to send event to GUI thread");
        } else {
            tracing::error!("Flow was not properly initialized before receiving events.");
        }
        Err(fdo::Error::Failed("Failed to handle event".to_string()))
    }

    async fn on_user_interacted(
        object_server: &ObjectServer,
        emitter: &SignalEmitter<'_>,
        session_handle: ObjectPath<'_>,
        ui_event: UserInteractedEvent,
    ) -> zbus::Result<()> {
        tracing::trace!(?ui_event, "Sending UI event signal to portal");
        match ui_event {
            UserInteractedEvent::DiscoveryRequested => {
                emitter
                    .discovery_requested(session_handle, DiscoveryRequestedOptions {})
                    .await?;
            }
            UserInteractedEvent::ClientPinEntered(pin_fd) => {
                emitter
                    .client_pin_entered(session_handle, pin_fd, ClientPinEnteredOptions {})
                    .await?;
            }
            UserInteractedEvent::SetDevicePin(pin_fd) => {
                emitter
                    .set_device_pin(session_handle, pin_fd, SetDevicePinOptions {})
                    .await?;
            }
            UserInteractedEvent::CredentialSelected(id) => {
                emitter
                    .credential_selected(session_handle, id, CredentialSelectedOptions {})
                    .await?;
            }
            UserInteractedEvent::RequestCancelled => {
                CeremonySession::shutdown(object_server, session_handle).await?;
            }
        }
        Ok(())
    }
}

struct CeremonySession {
    ui_events_forwarder_task: Arc<AsyncMutex<Option<JoinHandle<()>>>>,
    cancel_task: Arc<AsyncMutex<Option<JoinHandle<()>>>>,
    client_cancelled_tx: Sender<fdo::Result<()>>,
    ceremony: CeremonyObject,
    object_path: OwnedObjectPath,
    emit_closed_signal: AtomicBool,
}

#[interface(name = "org.freedesktop.impl.portal.Session")]
impl CeremonySession {
    async fn close(
        &mut self,
        #[zbus(object_server)] object_server: &ObjectServer,
    ) -> fdo::Result<()> {
        let session_handle = &self.object_path;
        tracing::debug!(%session_handle, "Client requested cancellation");
        if let Some(task) = self.ui_events_forwarder_task.lock().await.take() {
            task.cancel().await;
        }
        if let Some(task) = self.cancel_task.lock().await.take() {
            task.cancel().await;
        }
        if self.client_cancelled_tx.send(Ok(())).await.is_err() {
            tracing::warn!(%session_handle, "Session already cancelled");
        }
        // Don't emit the signal when the caller initiates close
        self.emit_closed_signal.store(false, Ordering::Relaxed);
        tracing::debug!(%session_handle, "Removing session");
        if let Err(err) = Self::shutdown(object_server, session_handle.as_ref()).await {
            tracing::warn!(%session_handle, %err, "Failed to tear down session");
        };
        Ok(())
    }

    #[zbus(signal)]
    async fn closed(emitter: &SignalEmitter<'_>) -> zbus::Result<()>;
}

impl CeremonySession {
    fn new(
        ui_events_forwarder_task: Arc<AsyncMutex<Option<JoinHandle<()>>>>,
        cancel_task: Arc<AsyncMutex<Option<JoinHandle<()>>>>,
        client_cancelled_tx: Sender<fdo::Result<()>>,
        ceremony: CeremonyObject,
        object_path: OwnedObjectPath,
    ) -> Self {
        Self {
            ui_events_forwarder_task,
            cancel_task,
            client_cancelled_tx,
            ceremony,
            object_path,
            emit_closed_signal: AtomicBool::new(true),
        }
    }

    async fn start(
        &mut self,
        object_server: ObjectServer,
        stopped_tx: Sender<fdo::Result<()>>,
        cancel_rx: Receiver<()>,
        emitter: SignalEmitter<'static>,
    ) -> fdo::Result<()> {
        self.ceremony
            .start(object_server, stopped_tx, cancel_rx, emitter)
            .await
    }

    async fn shutdown(
        object_server: &ObjectServer,
        session_handle: ObjectPath<'_>,
    ) -> zbus::Result<()> {
        let iface: InterfaceRef<CeremonySession> =
            match object_server.interface(&session_handle).await {
                Ok(iface) => iface,
                Err(zbus::Error::InterfaceNotFound) => {
                    // E.g. the GUI already shut it down when the user closed
                    // the window, before the request was cleaned up.
                    tracing::debug!(%session_handle, "Session already shut down");
                    return Ok(());
                }
                Err(err) => {
                    return Err(err);
                }
            };
        // Emit the signal once.
        let session = iface.get().await;
        if session.emit_closed_signal.swap(false, Ordering::Relaxed)
            && let Err(err) = iface.closed().await
        {
            tracing::error!(%session_handle, %err, "Failed to emit Session::Closed signal");
        }

        match object_server.remove::<Self, _>(&session_handle).await {
            Ok(_) => Ok(()),
            Err(zbus::Error::InterfaceNotFound) => {
                tracing::debug!(%session_handle, "Session already shut down");
                Ok(())
            }
            Err(err) => Err(err),
        }
    }
}

/// Returns the activation token from the request options, ignoring an empty
/// string, which some callers send when they have no token.
fn activation_token(options: &PortalBackendOptions) -> Option<String> {
    options
        .activation_token
        .as_ref()
        .filter(|token| !token.is_empty())
        .cloned()
}

#[cfg(test)]
mod activation_token_tests {
    use super::*;

    fn options(token: Option<&str>) -> PortalBackendOptions {
        PortalBackendOptions {
            activation_token: token.map(str::to_string).into(),
            top_origin: None.into(),
            rp_id: None.into(),
        }
    }

    #[test]
    fn token_is_passed_through() {
        assert_eq!(
            activation_token(&options(Some("abc123"))).as_deref(),
            Some("abc123")
        );
    }

    #[test]
    fn missing_or_empty_token_is_none() {
        assert_eq!(activation_token(&options(None)), None);
        assert_eq!(activation_token(&options(Some(""))), None);
    }
}
