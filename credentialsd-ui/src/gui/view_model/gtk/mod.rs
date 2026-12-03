mod application;
pub mod credential;
pub mod device;
pub mod transport;
mod window;

use async_std::channel::{Receiver, Sender};
use credentialsd_common::model::{PinNotSetError, WindowHandle};
use gettextrs::{LocaleCategory, gettext, ngettext};
use glib::clone;
use gtk::gdk::Texture;
use gtk::gdk_pixbuf::Pixbuf;
use gtk::gio::{self, Cancellable, MemoryInputStream};
use gtk::glib::{self, Bytes};
use gtk::prelude::*;
use gtk::subclass::prelude::*;
use qrcode::QrCode;
use tracing::{debug, warn};

use crate::config::{GETTEXT_PACKAGE, LOCALEDIR, RESOURCES_FILE};
use application::CredentialsUi;

use super::{Credential, Device};
use super::{Transport, TransportRestartReason};
use super::{ViewEvent, ViewUpdate};

use self::credential::CredentialObject;
use self::device::DeviceObject;
use self::transport::TransportType;

mod imp {
    use std::cell::RefCell;

    use super::*;

    #[derive(Debug, Default, glib::Properties)]
    #[properties(wrapper_type = super::ViewModel)]
    pub struct ViewModel {
        #[property(get, set)]
        pub title: RefCell<String>,

        #[property(get, set)]
        pub subtitle: RefCell<String>,

        #[property(get, set)]
        pub scan_qr_prompt: RefCell<String>,

        #[property(get, set)]
        pub activate_usb_prompt: RefCell<String>,

        #[property(get, set)]
        pub hybrid_transport_available: RefCell<bool>,

        /// USB or NFC; both live in the "Use your security key" section.
        #[property(get, set)]
        pub security_key_transport_available: RefCell<bool>,

        #[property(get, set)]
        pub credentials: RefCell<gtk::ListBox>,

        #[property(get, set, nullable)]
        pub devices: RefCell<Option<gio::ListModel>>,

        #[property(get, set, default)]
        pub selected_device_transport: RefCell<TransportType>,

        #[property(get, set)]
        pub usb_nfc_pin_entry_visible: RefCell<bool>,

        #[property(get, set)]
        pub prompt: RefCell<String>,

        #[property(get, set, builder(ModelState::Pending))]
        pub state: RefCell<ModelState>,

        #[property(get, set)]
        pub completed: RefCell<bool>,

        #[property(get, set)]
        pub failed: RefCell<bool>,

        // pub(super) vm: RefCell<Option<crate::gui::view_model::ViewModel>>,
        pub(super) rx: RefCell<Option<Receiver<ViewUpdate>>>,
        pub(super) tx: RefCell<Option<Sender<ViewEvent>>>,
        // hybrid_qr_state: HybridState,
        // hybrid_qr_code_data: Option<Vec<u8>>,
        #[property(get, set)]
        pub qr_code_paintable: RefCell<Option<Texture>>,

        #[property(get, set)]
        pub qr_code_visible: RefCell<bool>,

        #[property(get, set)]
        pub qr_spinner_visible: RefCell<bool>,

        #[property(get, set)]
        pub transport_restarting: RefCell<bool>,

        #[property(get, set)]
        pub restart_message: RefCell<String>,

        #[property(get, set)]
        pub restart_message_visible: RefCell<bool>,

        #[property(get, set)]
        pub start_setting_new_pin_visible: RefCell<bool>,

        #[property(get, set)]
        pub pin_fields_match: RefCell<bool>,
    }

    // The central trait for subclassing a GObject
    #[glib::object_subclass]
    impl ObjectSubclass for ViewModel {
        const NAME: &'static str = "CredentialManagerViewModel";
        type Type = super::ViewModel;
    }

    // Trait shared by all GObjects
    #[glib::derived_properties]
    impl ObjectImpl for ViewModel {}
}

glib::wrapper! {
    pub struct ViewModel(ObjectSubclass<imp::ViewModel>);
}

impl ViewModel {
    pub(crate) fn new(tx: Sender<ViewEvent>, rx: Receiver<ViewUpdate>) -> Self {
        let view_model: Self = glib::Object::builder().build();
        view_model.setup_channel(tx, rx);

        {
            let tx = view_model.imp().tx.borrow();
            let tx = tx.as_ref().expect("tx to exist");
            if tx.send_blocking(ViewEvent::Initiated).is_err() {
                warn!("Request ended before the UI started");
            }
        }

        view_model
    }

    fn setup_channel(&self, tx: Sender<ViewEvent>, rx: Receiver<ViewUpdate>) {
        self.imp().tx.replace(Some(tx));
        self.imp().rx.replace(Some(rx));
        glib::spawn_future_local(clone!(
            #[weak(rename_to = view_model)]
            self,
            async move {
                loop {
                    let rx = {
                        let rx_ptr = view_model.imp().rx.borrow();
                        rx_ptr.as_ref().expect("rx to exist").clone()
                    };
                    match rx.recv().await {
                        Ok(update) => {
                            // TODO: hack so I don't have to unset this in every event manually.
                            view_model.set_usb_nfc_pin_entry_visible(false);
                            view_model.set_start_setting_new_pin_visible(false);
                            view_model.set_transport_restarting(false);
                            view_model.set_failed(false);
                            match update {
                                ViewUpdate::SetTitle {
                                    title,
                                    subtitle,
                                    qr_prompt,
                                    usb_prompt,
                                } => {
                                    view_model.set_title(title);
                                    view_model.set_subtitle(subtitle);
                                    view_model.set_scan_qr_prompt(qr_prompt);
                                    view_model.set_activate_usb_prompt(usb_prompt);
                                }
                                ViewUpdate::SetTransports(transports) => {
                                    view_model.update_transports(&transports)
                                }
                                ViewUpdate::SetDevices(devices) => {
                                    view_model.update_devices(&devices)
                                }
                                ViewUpdate::SetCredentials(credentials) => {
                                    view_model.update_credentials(&credentials)
                                }
                                ViewUpdate::SelectingDevice => view_model.selecting_device(),
                                ViewUpdate::WaitingForDevice(transport) => {
                                    view_model.waiting_for_device(&transport)
                                }
                                ViewUpdate::NeedsPin { attempts_left } => {
                                    let prompt = if let Some(left) = attempts_left {
                                        let localized = ngettext(
                                            "Enter your PIN. One attempt remaining.",
                                            "Enter your PIN. %d attempts remaining.",
                                            left,
                                        );
                                        localized.replace("%d", &format!("{}", left))
                                    } else {
                                        gettext("Enter your PIN.")
                                    };
                                    view_model.set_prompt(prompt);
                                    view_model.set_usb_nfc_pin_entry_visible(true);
                                }
                                ViewUpdate::NeedsUserVerification { attempts_left } => {
                                    let prompt = match attempts_left {
                                        Some(left) => {
                                            let localized = ngettext(
                                                "Touch your device again. One attempt remaining.",
                                                "Touch your device again. %d attempts remaining.",
                                                left,
                                            );
                                            localized.replace("%d", &format!("{}", left))
                                        }
                                        None => gettext("Touch your device."),
                                    };
                                    view_model.set_prompt(prompt);
                                }
                                ViewUpdate::NeedsUserPresence => {
                                    view_model.set_prompt(gettext("Touch your device"));
                                }
                                ViewUpdate::PinNotSet { error } => {
                                    view_model.set_failed(true);
                                    view_model.set_start_setting_new_pin_visible(true);
                                    let text = match error {
                                        PinNotSetError::PinNotSet => gettext(
                                            "This server requires your device to have additional protection like a PIN, which is not set. Please set a PIN for this device and try again.",
                                        ),
                                        PinNotSetError::PinTooShort
                                        | PinNotSetError::PinPolicyViolation => gettext(
                                            "The entered PIN violates the PIN-policy of this device (likely too short). Please try again.",
                                        ),
                                        PinNotSetError::PinTooLong => gettext(
                                            "The entered PIN violates the PIN-policy of this device (PIN too long). Please try again.",
                                        ),
                                        PinNotSetError::PinChangeRequired => gettext(
                                            "A PIN change is required by your device to continue.",
                                        ),
                                    };
                                    // These are already gettext messages
                                    view_model.set_prompt(text);
                                }
                                ViewUpdate::HybridNeedsQrCode(qr_code) => {
                                    view_model.set_prompt(gettext("Scan the QR code with your device to begin authentication."));
                                    let texture = view_model.draw_qr_code(&qr_code);
                                    view_model.set_qr_code_paintable(&texture);
                                    view_model.set_qr_code_visible(true);
                                }
                                ViewUpdate::HybridConnecting => {
                                    view_model.set_qr_code_visible(false);
                                    _ = view_model.qr_code_paintable();
                                    view_model.waiting_for_device(&Transport::HybridQr);
                                    view_model.set_prompt(gettext(
                                        "Connecting to your device. Make sure both devices are near each other and have Bluetooth enabled.",
                                    ));
                                    view_model.set_qr_spinner_visible(true);
                                }
                                ViewUpdate::HybridConnected => {
                                    view_model.set_qr_code_visible(false);
                                    _ = view_model.qr_code_paintable();
                                    view_model.set_prompt(gettext(
                                        "Device connected. Follow the instructions on your device",
                                    ));
                                    view_model.set_qr_spinner_visible(false);
                                }
                                ViewUpdate::TransportRestarting { message } => {
                                    // Signal the window to navigate back to start_page.
                                    // The transport will emit a fresh Init/Connected state
                                    // next, which will update the prompt and show the new
                                    // QR code or device-waiting UI from start_page.
                                    view_model.set_qr_spinner_visible(false);
                                    view_model.set_restart_message(message);
                                    view_model.set_restart_message_visible(true);
                                    view_model.set_transport_restarting(true);
                                }
                                ViewUpdate::Completed => {
                                    view_model.set_qr_spinner_visible(false);
                                    view_model.set_completed(true);
                                }
                                ViewUpdate::Failed(error) => {
                                    view_model.set_qr_spinner_visible(false);
                                    view_model.set_failed(true);
                                    // These are already gettext messages
                                    view_model.set_prompt(error);
                                }
                                ViewUpdate::Cancelled => {
                                    view_model.set_state(ModelState::Cancelled)
                                }
                            }
                        }
                        Err(e) => {
                            debug!("ViewModel event listener interrupted: {}", e);
                            view_model.set_state(ModelState::Cancelled);
                            break;
                        }
                    }
                }
            }
        ));
    }

    fn update_transports(&self, transports: &[Transport]) {
        let hybrid_available = transports.contains(&Transport::HybridQr)
            || transports.contains(&Transport::HybridLinked);
        let security_key_available =
            transports.contains(&Transport::Usb) || transports.contains(&Transport::Nfc);
        // A section that was shown is going away: its transport gave up mid-request.
        if (self.hybrid_transport_available() && !hybrid_available)
            || (self.security_key_transport_available() && !security_key_available)
        {
            self.set_restart_message(super::localized_transport_restart_reason(
                &TransportRestartReason::TransportUnavailable,
            ));
            self.set_restart_message_visible(true);
        }
        self.set_hybrid_transport_available(hybrid_available);
        self.set_security_key_transport_available(security_key_available);
    }

    fn update_devices(&self, devices: &[Device]) {
        let device_objects = gio::ListStore::new::<DeviceObject>();
        for device in devices {
            match device.transport {
                Transport::Internal => {
                    // I don't like this because we have to parse this again on
                    // the backend every time any desktop file changes.
                    let Some(info) = gio_unix::DesktopAppInfo::new(&device.id) else {
                        continue;
                    };
                    let name = info.name();
                    device_objects.append(&DeviceObject::new(
                        &device.id,
                        &device.transport,
                        name.as_str(),
                        info.icon(),
                    ));
                    /*
                    let row_box = gtk::Box::builder()
                        .orientation(gtk::Orientation::Horizontal)
                        .spacing(12)
                        .margin_top(8)
                        .margin_bottom(8)
                        .margin_start(12)
                        .margin_end(12)
                        .build();
                    let text_box = gtk::Box::builder()
                        .orientation(gtk::Orientation::Vertical)
                        .build();

                    text_box.append(
                        &gtk::Label::builder()
                            .label(name)
                            .halign(gtk::Align::Start)
                            .build(),
                    );
                    text_box.append(
                        &gtk::Label::builder()
                            .label(device.id)
                            .halign(gtk::Align::Start)
                            .build(),
                    );

                    row_box.append(&icon);
                    row_box.append(&text_box);
                    list_model.append(&row_box);
                    */
                }
                _ => continue,
            }
        }
        self.set_devices(Some(device_objects.upcast::<gio::ListModel>()))
    }

    fn update_credentials(&self, credentials: &[Credential]) {
        let vec: Vec<CredentialObject> = credentials
            .iter()
            .map(|d| {
                let credential_object: CredentialObject = d.into();
                credential_object
            })
            .collect();
        let model = gio::ListStore::new::<CredentialObject>();
        model.extend_from_slice(&vec);
        let tx = self.get_sender();
        let credential_list = gtk::ListBox::new();
        credential_list.bind_model(Some(&model), move |item| -> gtk::Widget {
            let credential = item.downcast_ref::<CredentialObject>().unwrap();
            // TODO: need a "credential type" to determine the icon, e.g. passkey vs. password?
            let icon_name = "key-symbolic";
            let b = gtk::Box::builder()
                .orientation(gtk::Orientation::Horizontal)
                .build();
            let icon = gtk::Image::builder().icon_name(icon_name).build();
            let mut display_label = credential.name().to_string();
            if let Some(display_name) = credential.display_name() {
                display_label += &format!(" ({display_name})");
            }
            let label = gtk::Label::builder().label(display_label).build();
            b.append(&icon);
            b.append(&label);

            let button = gtk::Button::builder()
                .name(credential.id())
                .child(&b)
                .build();
            let tx = tx.clone();
            button.connect_clicked(move |button| {
                let id = button.widget_name().to_string();
                let tx = tx.clone();
                glib::spawn_future_local(async move {
                    if tx.send(ViewEvent::CredentialSelected(id)).await.is_err() {
                        warn!("Request ended before the credential selection was handled");
                    }
                });
            });
            button.into()
        });
        self.set_credentials(credential_list);
    }

    fn waiting_for_device(&self, transport: &Transport) {
        match transport {
            Transport::Usb => {
                self.set_prompt(gettext("Insert your security key."));
            }
            Transport::HybridQr => {
                self.set_prompt("");
            }
            Transport::Nfc => {
                self.set_prompt("Place your security key on your NFC reader");
            }
            Transport::Internal => {}
            _ => {
                todo!();
            }
        }
        let transport_type: TransportType = transport.into();
        self.set_selected_device_transport(transport_type);
    }

    fn selecting_device(&self) {
        self.set_prompt(gettext(
            "Multiple devices found. Please select with which to proceed.",
        ));
    }

    pub async fn send_usb_nfc_device_pin(&self, pin: String) {
        self.send_event(ViewEvent::PinEntered(pin)).await;
    }

    pub async fn send_set_new_device_pin(&self, pin: String) {
        self.send_event(ViewEvent::SetNewDevicePin(pin)).await;
    }

    pub async fn send_credential_manager_selected(&self, id: String) {
        self.send_event(ViewEvent::DeviceSelected(id)).await;
    }

    fn draw_qr_code(&self, qr_data: &str) -> Texture {
        let qr_code = QrCode::new(qr_data).expect("QR code to be valid");
        let svg_xml = qr_code.render::<qrcode::render::svg::Color>().build();
        let stream = MemoryInputStream::from_bytes(&Bytes::from(svg_xml.as_bytes()));
        let pixbuf = Pixbuf::from_stream_at_scale(&stream, 450, 450, true, None::<&Cancellable>)
            .expect("SVG to render");
        Texture::for_pixbuf(&pixbuf)
    }

    fn get_sender(&self) -> Sender<ViewEvent> {
        let tx: Sender<ViewEvent>;
        {
            let tx_tmp = self.imp().tx.borrow();
            tx = tx_tmp.as_ref().expect("channel to exist").clone();
        }
        tx
    }

    async fn send_event(&self, event: ViewEvent) {
        let tx = self.get_sender();
        if tx.send(event).await.is_err() {
            // The request's event loop has ended, e.g. because the caller
            // went away; the UI closes with it.
            warn!("Request ended before the UI event was handled");
        }
    }
}

pub fn start_gtk_app(
    parent_window: Option<WindowHandle>,
    activation_token: Option<String>,
    tx_event: async_std::channel::Sender<ViewEvent>,
    rx_update: async_std::channel::Receiver<ViewUpdate>,
) {
    // Prepare i18n
    gettextrs::setlocale(LocaleCategory::LcAll, "");
    gettextrs::bindtextdomain(GETTEXT_PACKAGE, LOCALEDIR).expect("Unable to bind the text domain");
    gettextrs::textdomain(GETTEXT_PACKAGE).expect("Unable to switch to the text domain");
    gettextrs::bind_textdomain_codeset(GETTEXT_PACKAGE, "UTF-8")
        .expect("Unable to set codeset to UTF-8");

    if glib::application_name().is_none() {
        glib::set_application_name(&gettext("Credential Manager"));
    }
    let res = gio::Resource::load(RESOURCES_FILE).expect("Could not load gresource file");
    gio::resources_register(&res);

    let app = CredentialsUi::new(parent_window, activation_token, tx_event, rx_update);
    app.run();
}

#[derive(Clone, Copy, Debug, Default, glib::Enum)]
#[enum_type(name = "ModelState")]
pub enum ModelState {
    #[default]
    Pending,
    Completed,
    Failed,
    Cancelled,
}
