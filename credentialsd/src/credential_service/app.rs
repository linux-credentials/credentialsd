use std::sync::Arc;

use async_stream::stream;
use futures::Stream;
use libwebauthn::{
    Transport,
    ops::webauthn::{MakeCredentialResponse, MakeCredentialsResponseUnsignedExtensions},
    proto::ctap2::Ctap2AttestationStatement,
};
use tokio::sync::{Mutex as AsyncMutex, mpsc};
use tokio_util::sync::CancellationToken;
use zbus::{
    Connection, DBusError, proxy,
    zvariant::{DeserializeDict, SerializeDict, Type},
};

use credentialsd_common::model::{BackgroundEvent, TransportRestartReason};

use crate::{
    credential_service::CredentialServiceError,
    model::{CredentialRequest, CredentialResponse, MakeCredentialResponseInternal},
};

pub(crate) trait AppHandler {
    fn start(
        &self,
        request: CredentialRequest,
        cancellation: CancellationToken,
    ) -> impl Stream<Item = AppEvent> + Send + Sized + Unpin + 'static;
}

#[derive(Debug)]
pub(crate) struct InMemoryAppHandler {
    connection: Connection,
}
impl InMemoryAppHandler {
    pub fn new(connection: Connection) -> Self {
        Self { connection }
    }

    fn listen_for_app_request(
        &self,
        request: CredentialRequest,
        tx: mpsc::Sender<AppEvent>,
        cancellation_token: CancellationToken,
    ) {
        let connection = self.connection.clone();
        let cancellation_token = cancellation_token.clone();
        tokio::spawn(async move {
            let mut state = AppStateInternal::Idle;
            let cancellation_token = cancellation_token.clone();
            loop {
                let fut = tick(&connection, &state, &request, &cancellation_token);
                let Some(new_state) = cancellation_token.run_until_cancelled(fut).await else {
                    break;
                };
                if tx
                    .send(AppEvent {
                        state: new_state.clone(),
                    })
                    .await
                    .is_err()
                {
                    tracing::debug!("Read side of app handler stream closed");
                    break;
                }
                state = new_state;
                /*
                let fut = async move {
                    let new_state = match *state {
                        AppState::Idle => {
                            AppState::Waiting { selector_tx };
                        }
                        AppState::Waiting { selector_tx } => todo!(),
                        AppState::Completed => todo!(),
                        AppState::Failed(credential_service_error) => todo!(),
                        AppState::Restarting(transport_restart_reason) => todo!(),
                    };
                    *state = new_state;
                };
                cancellation_token.run_until_cancelled(fut);
                */
            }
        });
    }
}

async fn tick(
    connection: &Connection,
    state: &AppStateInternal,
    request: &CredentialRequest,
    cancellation_token: &CancellationToken,
) -> AppStateInternal {
    match state {
        AppStateInternal::Idle => {
            let (selector_tx, selector_rx) = mpsc::channel(8);
            AppStateInternal::Waiting {
                selector_rx: Arc::new(AsyncMutex::new(selector_rx)),
                selector_tx,
            }
        }
        AppStateInternal::Waiting {
            selector_rx,
            selector_tx: _,
        } => {
            let Some(result) = cancellation_token
                .run_until_cancelled(async { selector_rx.lock().await.recv().await })
                .await
            else {
                // cancelled while waiting
                return AppStateInternal::Failed(CredentialServiceError::Internal(
                    "Cancelled".to_string(),
                ));
            };
            let Some(id) = result else {
                // sender closed channel
                return AppStateInternal::Failed(CredentialServiceError::Internal(
                    "Sender closed".to_string(),
                ));
            };
            tracing::debug!(%id, "Received request to open credential manager app");
            match call_proxy(&connection, &id, &request).await {
                Ok(response) => {
                    return AppStateInternal::Completed(response);
                }
                Err(err) => {
                    let svc_err = match err {
                        CredentialManagerError::ZBus(err) => {
                            tracing::error!(%err, "Failed to get response from credential manager app");
                            CredentialServiceError::UnrecoverableTransportError
                        }
                        CredentialManagerError::CredentialExcluded => {
                            CredentialServiceError::CredentialExcluded
                        }
                        CredentialManagerError::NoCredentials => {
                            CredentialServiceError::NoCredentials
                        }
                        CredentialManagerError::Failed => {
                            CredentialServiceError::NonTerminatingCancellation
                        }
                    };
                    return AppStateInternal::Failed(svc_err);
                }
            }
        }
        AppStateInternal::Completed(_) => state.clone(),
        AppStateInternal::Failed(_) => state.clone(),
        AppStateInternal::Restarting(_) => state.clone(),
    }
}

async fn call_proxy(
    connection: &Connection,
    id: &str,
    request: &CredentialRequest,
) -> Result<CredentialResponse, CredentialManagerError> {
    let proxy = CredentialManager1Proxy::new(connection, id)
        .await
        .map_err(|err| {
            tracing::error!(%id, %err, "Failed to create proxy to app for request");
            CredentialManagerError::Failed
        })?;
    match request {
        CredentialRequest::CreatePublicKeyCredentialRequest((create_request, request_json)) => {
            // The backend is required to show user consent, so we assume it here.
            let user_consented = true;
            let response = proxy
                .create_public_key_credential(
                    request_json.to_string(),
                    create_request.client_data_hash(),
                    create_request.origin.clone(),
                    CreatePublicKeyCredentialOptions { user_consented },
                )
                .await?;
            // TODO: return transports from authenticator. Should we do this
            // per-request, or at hte authenticator level, e.g. in the .desktop
            // file like Windows?
            let transports = vec!["internal".to_string(), "hybrid".to_string()];
            let authenticator_attachment = "platform".to_string();
            // TODO: fake it till you make it
            // TODO: libwebauthn needs an Internal variant, or we need to use our own here.
            let make_credential_response = MakeCredentialResponseInternal::new_from_webauthn(
                response.attestation_object,
                response.extensions,
                transports,
                authenticator_attachment,
            );
            return Ok(CredentialResponse::CreatePublicKeyCredentialResponse(
                Box::new(make_credential_response),
            ));
        }
        CredentialRequest::GetPublicKeyCredentialRequest(get_assertion_request) => todo!(),
    }
}

impl AppHandler for InMemoryAppHandler {
    fn start(
        &self,
        request: CredentialRequest,
        cancellation: CancellationToken,
    ) -> impl Stream<Item = AppEvent> + Send + Sized + Unpin + 'static {
        let (tx, mut rx) = mpsc::channel(16);
        self.listen_for_app_request(request, tx, cancellation);
        Box::pin(stream! {
            while let Some(event) = rx.recv().await {
                yield event
            }
        })
    }
}

#[derive(Debug, SerializeDict, Type)]
struct CreatePublicKeyCredentialOptions {
    user_consented: bool,
}

#[derive(Debug, DeserializeDict, Type)]
#[zvariant(signature = "dict")]
struct CreateCredentialResponse {
    attestation_object: Vec<u8>,
    extensions: Option<String>,
}

#[derive(Debug, DBusError)]
#[zbus(prefix = "xyz.iinuwa.credentialsd.CredentialManager")]
enum CredentialManagerError {
    #[zbus(error)]
    ZBus(zbus::Error),
    CredentialExcluded,
    NoCredentials,
    Failed,
}

#[proxy(
    interface = "xyz.iinuwa.credentialsd.CredentialManager1",
    default_path = "/xyz/iinuwa/credentialsd"
)]
trait CredentialManager1 {
    async fn create_public_key_credential(
        &self,
        request_json: String,
        client_data_hash: Vec<u8>,
        origin: String,
        options: CreatePublicKeyCredentialOptions,
    ) -> Result<CreateCredentialResponse, CredentialManagerError>;
}

// this exists to prevent making AppStateInternal type public to the whole crate.
/// A message between a third-party credential manager app handler and credential service
pub struct AppEvent {
    pub(super) state: AppStateInternal,
}

/// Used to share internal state between handler and credential service
#[derive(Clone, Debug, Default)]
pub(super) enum AppStateInternal {
    /// Not polling for FIDO USB device.
    #[default]
    Idle,

    // TODO: I don't like this very much. Since we send the device list on
    // initiation of the request, but don't send this until after
    // start_discovery is called, the UI could send the selection before we're able to receive it.
    // Maybe the flow controller just needs to buffer until it's available, but I don't like that complexity.
    // We should just init earlier.
    // In practice, I think this should work since this will happen in
    // milliseconds, which is way shorter than it takes for the user to click
    // the button to select. But we should change this.
    /// Awaiting a credential manager app to be selected by the user.
    /// `selector_tx` receives the app ID, which will be used to look up D-Bus
    /// service for the credential manager.
    Waiting {
        selector_rx: Arc<AsyncMutex<mpsc::Receiver<String>>>,
        selector_tx: mpsc::Sender<String>,
    },

    /// Ceremony tapped, received credential
    Completed(CredentialResponse),

    /// There was an error while interacting with the credentialManager.
    Failed(CredentialServiceError),

    /// The ceremony was interrupted by a non-terminating error and the transport
    /// is restarting. The UI should navigate back to the start page.
    Restarting(TransportRestartReason),
}

/// Used to share public state between  credential service and UI.
#[derive(Clone, Debug, Default)]
pub enum AppState {
    /// Not polling for FIDO USB device.
    #[default]
    Idle,

    /// Awaiting FIDO USB device to be plugged in.
    Waiting { selector_tx: mpsc::Sender<String> },

    /// Ceremony completed, received credential
    Completed,

    /// Interaction with the credential manager app failed.
    Failed(CredentialServiceError),

    /// The ceremony was interrupted by a non-terminating error and the transport
    /// is restarting. The UI should navigate back to the start page.
    Restarting(TransportRestartReason),
}

impl From<AppStateInternal> for AppState {
    fn from(value: AppStateInternal) -> Self {
        match value {
            AppStateInternal::Idle => AppState::Idle,
            AppStateInternal::Waiting {
                selector_rx: _,
                selector_tx,
            } => AppState::Waiting { selector_tx },
            AppStateInternal::Completed(_) => AppState::Completed,
            AppStateInternal::Failed(err) => AppState::Failed(err),
            AppStateInternal::Restarting(reason) => AppState::Restarting(reason),
        }
    }
}

impl From<&AppState> for BackgroundEvent {
    fn from(value: &AppState) -> Self {
        match value {
            AppState::Idle => BackgroundEvent::AppIdle,
            AppState::Waiting { .. } => BackgroundEvent::AppWaiting,
            AppState::Completed => BackgroundEvent::CeremonyCompleted,
            AppState::Failed(CredentialServiceError::AuthenticatorError) => {
                BackgroundEvent::ErrorAuthenticator
            }
            AppState::Failed(CredentialServiceError::CredentialExcluded) => {
                BackgroundEvent::ErrorCredentialExcluded
            }
            AppState::Failed(CredentialServiceError::NonTerminatingCancellation) => {
                BackgroundEvent::ErrorCancelled
            }
            AppState::Failed(CredentialServiceError::Internal(_))
            | AppState::Failed(CredentialServiceError::NoCredentials)
            | AppState::Failed(CredentialServiceError::PinAttemptsExhausted) => {
                BackgroundEvent::ErrorInternal
            }
            // Credential manager stopped for this request; the UI stops offering it.
            AppState::Failed(CredentialServiceError::UnrecoverableTransportError) => {
                BackgroundEvent::UsbRestarting {
                    reason: TransportRestartReason::TransportUnavailable,
                }
            }
            AppState::Restarting(reason) => BackgroundEvent::AppRestarting { reason: *reason },
        }
    }
}
