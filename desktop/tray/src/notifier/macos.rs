//! macOS: UNUserNotificationCenter, from the tray helper app
//! (com.autumated.tunlion.tray). The notification center needs a bundle, so
//! a development build run outside one shows no notifications.
//!
//! - Permission is asked at the first ask, not at launch. If it is refused,
//!   nothing is shown, the menu-bar icon's knock remains, and the menu says
//!   notifications are off (#903). While they are off, the tray asks the OS
//!   again now and then (`recheck`), so the line goes once they are on.
//! - A single ask's category has two actions. Accept requires
//!   authentication, so it cannot be pressed on a locked Mac without
//!   unlocking it. Decline needs no unlock.
//! - Posting a request with the same identifier replaces the notification,
//!   which is how a confirmation takes the place of its ask.

use super::{ASKING, Backend, NOT_ASKED, Permission, after_check, after_request, press, set_off};
use crate::Ev;
use crate::app::log;
use crate::notice::{Act, Notice};
use block2::RcBlock;
use objc2::rc::Retained;
use objc2::runtime::{Bool, ProtocolObject};
use objc2::{AnyThread, define_class, msg_send};
use objc2_foundation::{NSArray, NSBundle, NSError, NSObject, NSObjectProtocol, NSSet, NSString};
use objc2_user_notifications::{
    UNAuthorizationOptions, UNAuthorizationStatus, UNNotificationSettings, UNMutableNotificationContent, UNNotification, UNNotificationAction, UNNotificationActionOptions,
    UNNotificationCategory, UNNotificationCategoryOptions, UNNotificationDefaultActionIdentifier, UNNotificationPresentationOptions,
    UNNotificationRequest, UNNotificationResponse, UNNotificationSound, UNUserNotificationCenter, UNUserNotificationCenterDelegate,
};
use std::sync::atomic::{AtomicU8, Ordering};
use std::sync::mpsc::Sender;
use std::sync::{Mutex, OnceLock};

/// Where presses go. Set once, by `Mac::new`.
static TX: OnceLock<Mutex<Sender<Ev>>> = OnceLock::new();
/// The tray's request: notifier::{NOT_ASKED, ASKING, GRANTED, REFUSED}.
static AUTH: AtomicU8 = AtomicU8::new(NOT_ASKED);
/// Notifications waiting for the permission answer.
static QUEUE: Mutex<Vec<Notice>> = Mutex::new(Vec::new());

define_class!(
    // SAFETY: NSObject has no subclassing requirements, and this class has
    // no Drop.
    #[unsafe(super(NSObject))]
    #[name = "TunlionTrayNoticeDelegate"]
    struct Delegate;

    unsafe impl NSObjectProtocol for Delegate {}

    unsafe impl UNUserNotificationCenterDelegate for Delegate {
        /// Show it even while the app counts as active.
        #[unsafe(method(userNotificationCenter:willPresentNotification:withCompletionHandler:))]
        fn will_present(&self, _c: &UNUserNotificationCenter, _n: &UNNotification, done: &block2::DynBlock<dyn Fn(UNNotificationPresentationOptions)>) {
            done.call((UNNotificationPresentationOptions::Banner | UNNotificationPresentationOptions::List | UNNotificationPresentationOptions::Sound,));
        }

        #[unsafe(method(userNotificationCenter:didReceiveNotificationResponse:withCompletionHandler:))]
        fn did_receive(&self, _c: &UNUserNotificationCenter, r: &UNNotificationResponse, done: &block2::DynBlock<dyn Fn()>) {
            let action = r.actionIdentifier().to_string();
            let key = r.notification().request().identifier().to_string();
            let default = unsafe { UNNotificationDefaultActionIdentifier }.to_string();
            let act = match action.as_str() {
                "accept" => Some(Act::Accept),
                "decline" => Some(Act::Decline),
                a if a == default => Some(Act::Open),
                _ => None,
            };
            if let (Some(act), Some(tx)) = (act, TX.get()) {
                let tx = tx.lock().unwrap_or_else(|e| e.into_inner());
                press(&tx, &key, act);
            }
            done.call(());
        }
    }
);

impl Delegate {
    fn new() -> Retained<Self> {
        let this = Self::alloc();
        unsafe { msg_send![this, init] }
    }
}

pub struct Mac {
    _delegate: Retained<Delegate>,
    /// Accept labels with a registered category.
    labels: Vec<String>,
}

fn center() -> Retained<UNUserNotificationCenter> {
    UNUserNotificationCenter::currentNotificationCenter()
}

fn category_id(label: &str) -> String {
    format!("ask:{label}")
}

/// The category of an ask with Decline only (no one-click Accept).
const DECLINE_ONLY: &str = "ask-decline";

fn set_categories(labels: &[String]) {
    let decline = || {
        UNNotificationAction::actionWithIdentifier_title_options(
            &NSString::from_str("decline"),
            &NSString::from_str("Decline"),
            UNNotificationActionOptions::empty(),
        )
    };
    let category = |id: &str, actions: &[Retained<UNNotificationAction>]| {
        UNNotificationCategory::categoryWithIdentifier_actions_intentIdentifiers_options(
            &NSString::from_str(id),
            &NSArray::from_retained_slice(actions),
            &NSArray::new(),
            UNNotificationCategoryOptions::empty(),
        )
    };
    let mut cats: Vec<Retained<UNNotificationCategory>> = labels
        .iter()
        .map(|l| {
            let accept = UNNotificationAction::actionWithIdentifier_title_options(
                &NSString::from_str("accept"),
                &NSString::from_str(l),
                UNNotificationActionOptions::AuthenticationRequired,
            );
            // Decline first: the first item is the one that grants nothing.
            category(&category_id(l), &[decline(), accept])
        })
        .collect();
    cats.push(category(DECLINE_ONLY, &[decline()]));
    center().setNotificationCategories(&NSSet::from_retained_slice(&cats));
}

fn post(n: &Notice) {
    let content = UNMutableNotificationContent::new();
    content.setTitle(&NSString::from_str(&n.title));
    if !n.body.is_empty() {
        content.setBody(&NSString::from_str(&n.body));
    }
    content.setThreadIdentifier(&NSString::from_str("asks"));
    match (&n.accept, n.decline) {
        (Some(l), _) => content.setCategoryIdentifier(&NSString::from_str(&category_id(l))),
        (None, true) => content.setCategoryIdentifier(&NSString::from_str(DECLINE_ONLY)),
        (None, false) => {}
    }
    if n.decline || n.key.starts_with("asks-") {
        content.setSound(Some(&UNNotificationSound::defaultSound()));
    }
    let req = UNNotificationRequest::requestWithIdentifier_content_trigger(&NSString::from_str(&n.key), &content, None);
    let key = n.key.clone();
    let done = RcBlock::new(move |err: *mut NSError| {
        if let Some(e) = unsafe { err.as_ref() } {
            log(&format!("notifications: {key} not shown: {}", e.localizedDescription()));
        }
    });
    center().addNotificationRequest_withCompletionHandler(&req, Some(&done));
}

impl Mac {
    pub fn new(tx: Sender<Ev>) -> Option<Mac> {
        if NSBundle::mainBundle().bundleIdentifier().is_none() {
            log("notifications: not running from an app bundle; none shown");
            return None;
        }
        let _ = TX.set(Mutex::new(tx));
        let delegate = Delegate::new();
        center().setDelegate(Some(ProtocolObject::from_ref(&*delegate)));
        let labels = vec!["Accept".to_string(), format!("Accept for {}", crate::model::window_words("1h"))];
        set_categories(&labels);
        Some(Mac { _delegate: delegate, labels })
    }

    fn ask_permission() {
        if AUTH.compare_exchange(NOT_ASKED, ASKING, Ordering::SeqCst, Ordering::SeqCst).is_err() {
            return;
        }
        let done = RcBlock::new(|granted: Bool, err: *mut NSError| {
            let ok = granted.as_bool();
            let (off, auth) = after_request(ok);
            AUTH.store(auth, Ordering::SeqCst);
            set_off(off);
            let queued: Vec<Notice> = std::mem::take(&mut *QUEUE.lock().unwrap_or_else(|e| e.into_inner()));
            if ok {
                log("notifications: allowed");
                for n in &queued {
                    post(n);
                }
            } else {
                let why = unsafe { err.as_ref() }.map(|e| e.localizedDescription().to_string()).unwrap_or_else(|| "turned off".into());
                log(&format!("notifications: not allowed ({why}); the menu-bar icon knocks instead"));
            }
        });
        center().requestAuthorizationWithOptions_completionHandler(UNAuthorizationOptions::Alert | UNAuthorizationOptions::Sound, &done);
    }
}

/// Ask the OS for the current permission (getNotificationSettings, which
/// never prompts) and update the menu line and the request state from it.
pub fn recheck() {
    if NSBundle::mainBundle().bundleIdentifier().is_none() {
        return;
    }
    let done = RcBlock::new(|s: std::ptr::NonNull<UNNotificationSettings>| {
        // SAFETY: the center hands a valid settings object for the call.
        let status = unsafe { s.as_ref() }.authorizationStatus();
        let p = if status == UNAuthorizationStatus::Denied {
            Permission::Denied
        } else if status == UNAuthorizationStatus::NotDetermined {
            Permission::NotDetermined
        } else {
            Permission::Allowed
        };
        // A request answered meanwhile changes AUTH: decide again from it.
        let off = loop {
            let a = AUTH.load(Ordering::SeqCst);
            let (o, next) = after_check(p, a);
            if AUTH.compare_exchange(a, next, Ordering::SeqCst, Ordering::SeqCst).is_ok() {
                break o;
            }
        };
        if let Some(o) = off {
            set_off(o);
            if !o {
                log("notifications: allowed again");
            }
        }
    });
    center().getNotificationSettingsWithCompletionHandler(&done);
}

impl Backend for Mac {
    fn show(&mut self, n: &Notice) {
        if let Some(l) = &n.accept {
            if !self.labels.contains(l) {
                self.labels.push(l.clone());
                set_categories(&self.labels);
            }
        }
        match AUTH.load(Ordering::SeqCst) {
            super::GRANTED => post(n),
            super::REFUSED => {}
            _ => {
                {
                    let mut q = QUEUE.lock().unwrap_or_else(|e| e.into_inner());
                    q.retain(|x| x.key != n.key);
                    q.push(n.clone());
                }
                Self::ask_permission();
            }
        }
    }

    fn withdraw(&mut self, key: &str) {
        QUEUE.lock().unwrap_or_else(|e| e.into_inner()).retain(|x| x.key != key);
        let ids = NSArray::from_retained_slice(&[NSString::from_str(key)]);
        let c = center();
        c.removePendingNotificationRequestsWithIdentifiers(&ids);
        c.removeDeliveredNotificationsWithIdentifiers(&ids);
    }
}
