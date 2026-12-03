use std::cell::RefCell;

use gtk::{gdk, gio, glib};

use gtk::subclass::prelude::*;

use gdk::Texture;
use glib::{Properties, clone};
use gtk::{Picture, prelude::*};

use super::ViewModel;
use super::application::CredentialsUi;
use crate::config::{APP_ID, PROFILE};
use crate::gui::view_model::gtk::transport::TransportType;

mod imp {
    use crate::gui::view_model::{ViewEvent, gtk::device::DeviceObject};

    use super::*;

    #[derive(Debug, Properties, gtk::CompositeTemplate)]
    #[properties(wrapper_type = super::CredentialsUiWindow)]
    #[template(resource = "/xyz/iinuwa/credentialsd/CredentialsUi/ui/window.ui")]
    pub struct CredentialsUiWindow {
        #[template_child]
        pub headerbar: TemplateChild<gtk::HeaderBar>,
        pub settings: gio::Settings,
        #[property(get, set)]
        pub view_model: RefCell<Option<ViewModel>>,

        #[template_child]
        pub stack: TemplateChild<gtk::Stack>,

        #[template_child]
        pub usb_nfc_pin_entry: TemplateChild<gtk::PasswordEntry>,

        #[template_child]
        pub new_pin_primary_entry: TemplateChild<gtk::PasswordEntry>,

        #[template_child]
        pub new_pin_confirm_entry: TemplateChild<gtk::PasswordEntry>,

        #[template_child]
        pub new_pin_btn_continue: TemplateChild<gtk::Button>,

        #[template_child]
        pub qr_code_pic: TemplateChild<Picture>,
    }

    #[gtk::template_callbacks]
    impl CredentialsUiWindow {
        #[template_callback]
        fn handle_usb_nfc_pin_entered(&self, entry: &gtk::PasswordEntry) {
            let view_model = &self.view_model.borrow();
            let view_model = view_model.as_ref().unwrap();
            let pin = entry.text().to_string();
            glib::spawn_future_local(clone!(
                #[weak]
                view_model,
                async move {
                    view_model.send_usb_nfc_device_pin(pin).await;
                }
            ));
        }

        #[template_callback]
        fn handle_start_setting_new_pin(&self) {
            self.stack.set_visible_child_name("set_new_pin");
            self.new_pin_primary_entry.set_text("");
            self.new_pin_confirm_entry.set_text("");
            self.new_pin_btn_continue.set_sensitive(false);
        }

        #[template_callback]
        fn handle_setting_pin_change(&self) {
            let pin1 = self.new_pin_primary_entry.text();
            let pin2 = self.new_pin_confirm_entry.text();
            let is_valid = !pin1.is_empty() && pin1 == pin2;
            // Unlock Button if both entries match (and are non-empty)
            self.new_pin_btn_continue.set_sensitive(is_valid);
        }

        #[template_callback]
        fn handle_close_window(&self) {
            self.close_request();
        }

        #[template_callback]
        fn handle_commit_new_pin(&self) {
            let view_model = &self.view_model.borrow();
            let view_model = view_model.as_ref().unwrap();
            let pin = self.new_pin_primary_entry.text().to_string();
            glib::spawn_future_local(clone!(
                #[weak]
                view_model,
                async move {
                    view_model.send_set_new_device_pin(pin).await;
                }
            ));
        }

        #[template_callback]
        fn handle_usb_nfc_pin_shown(&self, entry: &gtk::PasswordEntry) {
            entry.grab_focus();
        }

        #[template_callback]
        fn handle_credential_manager_activated(&self, position: u32, list_view: &gtk::ListView) {
            let view_model = &self.view_model.borrow();
            let Some(view_model) = view_model.as_ref() else {
                tracing::error!("No view model");
                return;
            };
            let Some(device) = list_view
                .model()
                .and_then(|model| model.item(position))
                .and_downcast::<DeviceObject>()
            else {
                return;
            };
            glib::spawn_future_local(clone!(
                #[weak]
                view_model,
                async move {
                    view_model
                        .send_credential_manager_selected(device.id().to_string())
                        .await;
                }
            ));
        }
    }

    impl Default for CredentialsUiWindow {
        fn default() -> Self {
            Self {
                headerbar: TemplateChild::default(),
                settings: gio::Settings::new(APP_ID),
                view_model: RefCell::default(),
                stack: TemplateChild::default(),
                usb_nfc_pin_entry: TemplateChild::default(),
                qr_code_pic: TemplateChild::default(),
                new_pin_primary_entry: TemplateChild::default(),
                new_pin_confirm_entry: TemplateChild::default(),
                new_pin_btn_continue: TemplateChild::default(),
            }
        }
    }

    #[glib::object_subclass]
    impl ObjectSubclass for CredentialsUiWindow {
        const NAME: &'static str = "CredentialsUiWindow";
        type Type = super::CredentialsUiWindow;
        type ParentType = gtk::ApplicationWindow;

        fn class_init(klass: &mut Self::Class) {
            klass.bind_template();
            klass.bind_template_callbacks();
        }

        // You must call `Widget`'s `init_template()` within `instance_init()`.
        fn instance_init(obj: &glib::subclass::InitializingObject<Self>) {
            obj.init_template();
        }
    }

    #[glib::derived_properties]
    impl ObjectImpl for CredentialsUiWindow {
        fn constructed(&self) {
            self.parent_constructed();
            let obj = self.obj();

            // Devel Profile
            if PROFILE == "Devel" {
                obj.add_css_class("devel");
            }

            // Load latest window state
            obj.set_window_size();
        }
    }

    impl WidgetImpl for CredentialsUiWindow {}
    impl WindowImpl for CredentialsUiWindow {
        // Save window state on delete event
        fn close_request(&self) -> glib::Propagation {
            if let Some(vm) = self.view_model.borrow().as_ref()
                && vm
                    .get_sender()
                    .send_blocking(ViewEvent::UserCancelled)
                    .is_err()
            {
                tracing::warn!(
                    "Failed to notify the backend service that the user cancelled the request."
                );
            };

            // Pass close request on to the parent
            self.parent_close_request()
        }
    }

    impl ApplicationWindowImpl for CredentialsUiWindow {}
}

glib::wrapper! {
    pub struct CredentialsUiWindow(ObjectSubclass<imp::CredentialsUiWindow>)
        @extends gtk::Widget, gtk::Window, gtk::ApplicationWindow,
        @implements gtk::Accessible, gio::ActionMap, gio::ActionGroup, gtk::Buildable, gtk::ConstraintTarget, gtk::Native, gtk::Root, gtk::ShortcutManager;

}

impl CredentialsUiWindow {
    pub fn new(app: &CredentialsUi, view_model: ViewModel) -> Self {
        let window: CredentialsUiWindow = glib::Object::builder()
            .property("application", app)
            .property("view-model", view_model)
            .build();
        window.setup_callbacks();
        window
    }

    fn setup_callbacks(&self) {
        let view_model = &self.view_model();
        let view_model = view_model.as_ref().expect("view model to exist");
        let stack: &gtk::Stack = &self.imp().stack.get();
        let qr_code_pic: &Picture = &self.imp().qr_code_pic.get();
        view_model.connect_selected_device_transport_notify(clone!(
            #[weak]
            stack,
            move |vm| {
                let d = vm.selected_device_transport();
                match d {
                    TransportType::Usb => stack.set_visible_child_name("usb_or_nfc"),
                    TransportType::HybridQr => stack.set_visible_child_name("hybrid_qr"),
                    TransportType::Nfc => stack.set_visible_child_name("usb_or_nfc"),
                    _ => {}
                };
            }
        ));

        view_model.connect_qr_code_paintable_notify(clone!(
            #[weak]
            qr_code_pic,
            move |vm| {
                let paintable = vm.qr_code_paintable();
                let paintable = paintable.and_downcast_ref::<Texture>();
                qr_code_pic.set_paintable(paintable);
            }
        ));

        // When any transport restarts after a non-terminating error, navigate back to
        // start_page. For hybrid this ensures the new QR code (which lives on start_page)
        // is visible; for USB/NFC it clears stale prompts and lets the user re-plug or
        // choose a different transport.
        view_model.connect_transport_restarting_notify(clone!(
            #[weak]
            stack,
            move |vm| {
                if vm.transport_restarting() {
                    stack.set_visible_child_name("start_page");
                }
            }
        ));

        // A transport gave up mid-request. If the user is on its page, go back to
        // start_page, where the remaining transports are.
        view_model.connect_hybrid_transport_available_notify(clone!(
            #[weak]
            stack,
            move |vm| {
                if !vm.hybrid_transport_available()
                    && stack.visible_child_name().as_deref() == Some("hybrid_qr")
                {
                    stack.set_visible_child_name("start_page");
                }
            }
        ));
        view_model.connect_security_key_transport_available_notify(clone!(
            #[weak]
            stack,
            move |vm| {
                if !vm.security_key_transport_available()
                    && stack.visible_child_name().as_deref() == Some("usb_or_nfc")
                {
                    stack.set_visible_child_name("start_page");
                }
            }
        ));

        view_model.connect_completed_notify(clone!(
            #[weak]
            stack,
            move |vm| {
                if vm.completed() {
                    stack.set_visible_child_name("completed");
                }
            }
        ));

        view_model.connect_failed_notify(clone!(
            #[weak]
            stack,
            move |vm| {
                if vm.failed() {
                    stack.set_visible_child_name("failed");
                }
            }
        ));

        view_model.connect_credentials_notify(clone!(
            #[weak]
            stack,
            move |_vm| {
                stack.set_visible_child_name("choose_credential");
            }
        ));

        view_model.connect_usb_nfc_pin_entry_visible_notify(clone!(
            #[weak]
            stack,
            move |vm| {
                // If the entry becomes visible, we definitely need to be on the PIN page
                if vm.usb_nfc_pin_entry_visible() {
                    stack.set_visible_child_name("usb_or_nfc");
                }
            }
        ));

        view_model.connect_pin_fields_match_notify(clone!(
            #[weak]
            stack,
            move |_vm| {
                stack.set_visible_child_name("set_new_pin");
            }
        ));
    }

    fn set_window_size(&self) {
        let width = 200;
        let height = 400;

        self.set_default_size(width, height);
    }
}
