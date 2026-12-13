//! Encryption of the local databases, as the user meets it: the status and the
//! optional startup password in Settings, and the screen that asks for the
//! password (or reports a locked system keychain) before the app opens its
//! data.
//!
//! The key handling itself is in `postexia_core::db::key` and `key_wrap`; this
//! only decides what to show and carries the user's choices there. Nothing on
//! these screens deletes data: a forgotten password cannot be reset here.

use crate::{AppWindow, InboxState, LocalEncryption};
use postexia_core::db::key::{DataKey, LocalDataProtection};
use postexia_core::db::key_wrap::{self, MIN_PASSWORD_CHARS, StartupBlock, StartupMode};
use postexia_core::Core;
use postexia_core::error::CoreError;
use slint::ComponentHandle;
use std::cell::RefCell;
use std::rc::Rc;
use std::sync::{Arc, Mutex, PoisonError};

/// The key the startup password opened, kept for a retry of the startup.
pub(crate) type UnlockedKey = Arc<Mutex<Option<Arc<DataKey>>>>;

pub(crate) fn unlocked(key: &UnlockedKey) -> Option<Arc<DataKey>> {
    key.lock().unwrap_or_else(PoisonError::into_inner).clone()
}

/// What startup does first.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum StartupStep {
    /// Ask for the startup password before anything is read.
    AskPassword,
    /// Go on and open the data.
    Open,
}

pub(crate) fn startup_step(mode: StartupMode, password_entered: bool) -> StartupStep {
    match mode {
        StartupMode::Password if !password_entered => StartupStep::AskPassword,
        StartupMode::Password | StartupMode::Keychain => StartupStep::Open,
    }
}

/// The screen for a block, as `LocalEncryption.lock` names it.
pub(crate) fn lock_screen(block: StartupBlock) -> &'static str {
    match block {
        StartupBlock::PasswordRequired => "password",
        StartupBlock::KeychainLocked => "keychain",
    }
}

/// How Settings names the protection, as `LocalEncryption.status` reads it.
pub(crate) fn status_name(protection: &LocalDataProtection) -> &'static str {
    match protection {
        LocalDataProtection::Keychain => "keychain",
        LocalDataProtection::Password => "password",
        LocalDataProtection::Unprotected(_) => "unprotected",
    }
}

/// A change of the startup password the dialog asked for.
#[derive(Debug, PartialEq, Eq)]
pub(crate) enum Change {
    Set { new: String },
    Change { current: String, new: String },
    Remove { current: String },
}

/// Check what the dialog collected. The error is what `LocalEncryption.error`
/// shows.
pub(crate) fn plan(
    mode: &str,
    current: &str,
    new: &str,
    repeated: &str,
) -> Result<Change, &'static str> {
    let check_new = || {
        if new.chars().count() < MIN_PASSWORD_CHARS {
            Err("short")
        } else if new != repeated {
            Err("mismatch")
        } else {
            Ok(())
        }
    };
    match mode {
        "set" => {
            check_new()?;
            Ok(Change::Set { new: new.into() })
        }
        "change" => {
            if current.is_empty() {
                return Err("wrong");
            }
            check_new()?;
            Ok(Change::Change {
                current: current.into(),
                new: new.into(),
            })
        }
        "remove" => {
            if current.is_empty() {
                return Err("wrong");
            }
            Ok(Change::Remove {
                current: current.into(),
            })
        }
        _ => Err("failed"),
    }
}

/// What the dialog says about a failed change.
pub(crate) fn error_code(error: &CoreError) -> &'static str {
    match error {
        CoreError::WrongStartupPassword => "wrong",
        CoreError::CredentialStoreUnavailable(_) | CoreError::Keyring(_) | CoreError::Auth(_) => {
            "keychain"
        }
        _ => "failed",
    }
}

/// Tell Settings how the data is protected, once the core is open.
pub(crate) fn core_ready(app: &AppWindow, core: &Core) {
    let ui = app.global::<LocalEncryption>();
    ui.set_lock("".into());
    ui.set_status(status_name(&core.local_data_protection()).into());
}

pub(crate) fn install(
    app: &AppWindow,
    state: &Rc<RefCell<InboxState>>,
    runtime: &tokio::runtime::Handle,
    paths: &postexia_core::config::Paths,
    unlocked_key: UnlockedKey,
) {
    let ui = app.global::<LocalEncryption>();

    let weak = app.as_weak();
    ui.on_quit(move || {
        if let Some(app) = weak.upgrade() {
            crate::window_controller::quit(&app);
        }
    });

    let weak = app.as_weak();
    ui.on_try_again(move || {
        if let Some(app) = weak.upgrade() {
            app.invoke_retry_startup();
        }
    });

    let (weak, runtime_handle, paths) = (app.as_weak(), runtime.clone(), paths.clone());
    ui.on_unlock(move |password| {
        let Some(app) = weak.upgrade() else { return };
        let ui = app.global::<LocalEncryption>();
        if ui.get_lock_busy() {
            return;
        }
        ui.set_lock_busy(true);
        ui.set_lock_error("".into());
        let password = password.to_string();
        let (weak, paths, unlocked_key) = (weak.clone(), paths.clone(), unlocked_key.clone());
        runtime_handle.spawn_blocking(move || {
            let result = key_wrap::unlock(&paths, &password);
            drop(password);
            let _ = slint::invoke_from_event_loop(move || {
                let Some(app) = weak.upgrade() else { return };
                let ui = app.global::<LocalEncryption>();
                ui.set_lock_busy(false);
                match result {
                    Ok(key) => {
                        *unlocked_key.lock().unwrap_or_else(PoisonError::into_inner) =
                            Some(Arc::new(key));
                        ui.set_lock_error("".into());
                        app.invoke_retry_startup();
                    }
                    Err(CoreError::WrongStartupPassword) => ui.set_lock_error("wrong".into()),
                    Err(error) => {
                        tracing::warn!(%error, "the startup password could not be checked");
                        ui.set_lock_error("failed".into());
                    }
                }
            });
        });
    });

    let (weak, state, runtime_handle) = (app.as_weak(), Rc::clone(state), runtime.clone());
    ui.on_apply(move |mode, current, new, repeated| {
        let Some(app) = weak.upgrade() else { return };
        let ui = app.global::<LocalEncryption>();
        if ui.get_busy() {
            return;
        }
        let change = match plan(&mode, &current, &new, &repeated) {
            Ok(change) => change,
            Err(code) => {
                ui.set_error(code.into());
                return;
            }
        };
        let Some(core) = state.borrow().core.as_ref().map(|core| core.file_core()) else {
            ui.set_error("failed".into());
            return;
        };
        ui.set_error("".into());
        ui.set_busy(true);
        let weak = weak.clone();
        runtime_handle.spawn(async move {
            let result = match change {
                Change::Set { new } => core.set_startup_password(new).await,
                Change::Change { current, new } => core.change_startup_password(current, new).await,
                Change::Remove { current } => core.remove_startup_password(current).await,
            };
            let status = status_name(&core.local_data_protection());
            let _ = slint::invoke_from_event_loop(move || {
                let Some(app) = weak.upgrade() else { return };
                let ui = app.global::<LocalEncryption>();
                ui.set_busy(false);
                match result {
                    Ok(()) => {
                        ui.set_status(status.into());
                        ui.set_error("".into());
                        ui.set_dialog("".into());
                    }
                    Err(error) => {
                        if !matches!(error, CoreError::WrongStartupPassword) {
                            tracing::warn!(%error, "changing the startup password failed");
                        }
                        ui.set_error(error_code(&error).into());
                    }
                }
            });
        });
    });
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn startup_asks_for_the_password_only_when_one_is_set_and_not_entered() {
        assert_eq!(
            startup_step(StartupMode::Keychain, false),
            StartupStep::Open
        );
        assert_eq!(
            startup_step(StartupMode::Password, false),
            StartupStep::AskPassword
        );
        assert_eq!(startup_step(StartupMode::Password, true), StartupStep::Open);
    }

    #[test]
    fn blocks_pick_their_screens() {
        assert_eq!(lock_screen(StartupBlock::PasswordRequired), "password");
        assert_eq!(lock_screen(StartupBlock::KeychainLocked), "keychain");
        assert_eq!(status_name(&LocalDataProtection::Keychain), "keychain");
        assert_eq!(status_name(&LocalDataProtection::Password), "password");
        assert_eq!(
            status_name(&LocalDataProtection::Unprotected("none".into())),
            "unprotected"
        );
    }

    #[test]
    fn the_dialog_is_checked_before_anything_changes() {
        assert_eq!(
            plan("set", "", "long enough", "long enough"),
            Ok(Change::Set {
                new: "long enough".into()
            })
        );
        assert_eq!(plan("set", "", "short", "short"), Err("short"));
        assert_eq!(plan("set", "", "long enough", "long enougH"), Err("mismatch"));
        assert_eq!(plan("change", "", "long enough", "long enough"), Err("wrong"));
        assert_eq!(
            plan("change", "old one", "long enough", "long enough"),
            Ok(Change::Change {
                current: "old one".into(),
                new: "long enough".into()
            })
        );
        assert_eq!(plan("remove", "", "", ""), Err("wrong"));
        assert_eq!(
            plan("remove", "old one", "", ""),
            Ok(Change::Remove {
                current: "old one".into()
            })
        );
        assert_eq!(plan("other", "", "", ""), Err("failed"));
    }

    #[test]
    fn failures_map_to_dialog_messages() {
        assert_eq!(error_code(&CoreError::WrongStartupPassword), "wrong");
        assert_eq!(
            error_code(&CoreError::CredentialStoreUnavailable("x".into())),
            "keychain"
        );
        assert_eq!(error_code(&CoreError::Other("x".into())), "failed");
    }
}
