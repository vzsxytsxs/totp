//! Passkeys: the window that answers a website's request (through the
//! browser extension) and the list of saved passkeys.

use std::time::Instant;

use authenticator::browser::Request;
use authenticator::passkey::{self, Options, Passkey};
use slint::{ModelRc, VecModel};
use zeroize::Zeroizing;

use super::browser::{Reply, WAIT_LIMIT, answered, failure, now, respond};
use super::session::{pin_wait, wrong_pin};
use super::*;

/// A website waits for the user to create a passkey or sign in with one.
pub struct PasskeyRequest {
    client: String,
    request_id: String,
    creating: bool,
    options: Options,
    /// The PIN was typed just now, to unlock the app for this request.
    verified: bool,
    /// Passkeys the user can choose from (ids).
    choices: Vec<String>,
    /// There is nothing to confirm, only something to tell; answered with this error.
    problem: Option<&'static str>,
    reply: Reply,
    pub deadline: Instant,
}

impl PasskeyRequest {
    pub fn error(self, error: &str) {
        self.reply.error(error);
    }
}

/// Queues the request; returns the reply back with an error when there is nothing to ask.
pub fn receive(s: &mut State, client: &str, req: &Request, reply: Reply) -> Result<(), (Reply, &'static str)> {
    let creating = req.action == "passkey-create";
    let Some(options) = Options::parse(&req.options) else { return Err((reply, "not-allowed")) };
    if creating && !options.supported() {
        return Err((reply, "unsupported"));
    }
    if s.browser.passkeys.len() >= 4 {
        return Err((reply, "busy"));
    }
    let saved = &s.vault.as_ref().expect("unlocked").passkeys;
    let choices: Vec<String> =
        if creating { Vec::new() } else { options.matching(saved).iter().map(|p| p.id.clone()).collect() };
    let problem = if creating {
        options.already_has(saved).then_some("exists")
    } else {
        choices.is_empty().then_some("denied")
    };
    s.browser.passkeys.push_back(PasskeyRequest {
        client: client.to_string(),
        request_id: req.id.clone(),
        creating,
        options,
        verified: s.browser.just_unlocked,
        choices,
        problem,
        reply,
        deadline: Instant::now() + WAIT_LIMIT,
    });
    Ok(())
}

/// Fills the window with the first request.
pub fn prepare(ui: &AppWindow, s: &State) {
    let Some(r) = s.browser.passkeys.front() else { return };
    let a = app(ui);
    let saved = s.vault.as_ref().map(|v| v.passkeys.as_slice()).unwrap_or_default();
    let accounts: Vec<slint::SharedString> = if r.creating {
        let user = &r.options.user;
        vec![if user.name.is_empty() { &user.display_name } else { &user.name }.as_str().into()]
    } else {
        r.choices.iter().filter_map(|id| saved.iter().find(|p| p.id == *id)).map(|p| p.account().into()).collect()
    };
    a.set_passkey_creating(r.creating);
    a.set_passkey_site(r.options.site().into());
    a.set_passkey_accounts(ModelRc::new(VecModel::from(accounts)));
    a.set_passkey_index(0);
    a.set_passkey_ask_pin(!r.verified);
    a.set_passkey_problem(
        match r.problem {
            None => String::new(),
            Some("exists") => tr!("This account already has a passkey in Authenticator. You do not need another one."),
            Some(_) if r.options.wants_another(saved) => tr!(
                "The website is asking for another passkey of this account, not the one saved here. It may be on your phone. Websites do this, for example, to approve a new passkey with an older one."
            ),
            Some(_) => tr!("There is no passkey for this website in Authenticator."),
        }
        .into(),
    );
}

fn refuse(ui: &AppWindow, elsewhere: bool) {
    with_state(|s| {
        let Some(r) = s.browser.passkeys.pop_front() else { return };
        let error = if elsewhere { "elsewhere" } else { r.problem.unwrap_or("denied") };
        respond(s, &r.client, &r.request_id, r.reply, failure(error));
    });
    answered(ui);
}

/// The website gave up on a request.
pub fn cancel(s: &mut State, client: &str, request_id: &str) -> bool {
    let list = &mut s.browser.passkeys;
    let Some(at) = list.iter().position(|r| r.client == client && r.request_id == request_id) else { return false };
    list.remove(at).expect("found").error("cancelled");
    true
}

/// "Continue": checks the PIN (unless it was typed just now), then answers the website.
fn accept(ui: &AppWindow, pin: Zeroizing<String>, index: usize) {
    enum Next {
        Nothing,
        Finish(String),
        Wait(u64),
        Check(String, authenticator::vault::PinCheck),
    }
    let next = with_state(|s| {
        let Some(r) = s.browser.passkeys.front().filter(|r| r.problem.is_none()) else { return Next::Nothing };
        let (id, verified) = (r.request_id.clone(), r.verified);
        if verified {
            return Next::Finish(id);
        }
        if pin.is_empty() {
            return Next::Nothing;
        }
        if let Some(wait) = pin_wait(s) {
            return Next::Wait(wait);
        }
        s.vault.as_ref().map_or(Next::Nothing, |v| Next::Check(id, v.pin_check()))
    });
    match next {
        Next::Nothing => {}
        Next::Finish(id) => finish(ui, &id, index),
        Next::Wait(wait) => report(ui, true, tr!("Too many wrong attempts. Try again in {} s.", wait)),
        Next::Check(id, check) => {
            set_busy(ui, &tr!("Checking…"));
            let weak = ui.as_weak();
            std::thread::spawn(move || {
                let ok = check.verify(&pin);
                let _ = weak.upgrade_in_event_loop(move |ui| {
                    app(&ui).set_busy(false);
                    if ok {
                        with_state(|s| {
                            s.failed_attempts = 0;
                            s.locked_until = None;
                        });
                        finish(&ui, &id, index);
                    } else {
                        let message = with_state(wrong_pin);
                        report(&ui, true, message);
                    }
                });
            });
        }
    }
}

fn finish(ui: &AppWindow, request_id: &str, index: usize) {
    with_state(|s| {
        // The request may have been cancelled while the PIN was being checked.
        if s.vault.is_none() || s.browser.passkeys.front().is_none_or(|r| r.request_id != request_id) {
            return;
        }
        let r = s.browser.passkeys.pop_front().expect("checked");
        let vault = s.vault.as_mut().expect("checked");
        let answer = if r.creating {
            match passkey::create(&r.options, now()) {
                None => None,
                Some((passkey, answer)) => {
                    // Saved first: the website must never get a passkey that is lost here.
                    vault.passkeys.push(passkey);
                    if save(ui, s) {
                        toast(ui, false, tr!("Passkey for {} saved.", r.options.site()));
                        Some(answer)
                    } else {
                        s.vault.as_mut().expect("checked").passkeys.pop();
                        None
                    }
                }
            }
        } else {
            r.choices
                .get(index)
                .and_then(|id| vault.passkeys.iter().find(|p| p.id == *id))
                .and_then(|p| passkey::sign_in(p, &r.options))
        };
        let body = match answer {
            Some(answer) => serde_json::json!({ "ok": true, "response": answer }),
            None => failure("failed"),
        };
        respond(s, &r.client, &r.request_id, r.reply, body);
    });
    answered(ui);
}

// ------------------------------------------------------------------ the list

fn sorted(passkeys: &[Passkey]) -> Vec<&Passkey> {
    let mut list: Vec<&Passkey> = passkeys.iter().collect();
    list.sort_by_key(|p| (p.rp_id.clone(), p.account().to_lowercase()));
    list
}

fn refresh(ui: &AppWindow, s: &State) {
    let passkeys = s.vault.as_ref().map(|v| v.passkeys.as_slice()).unwrap_or_default();
    let rows: Vec<PasskeyRow> = sorted(passkeys)
        .into_iter()
        .map(|p| PasskeyRow {
            id: p.id.as_str().into(),
            site: p.rp_id.as_str().into(),
            account: p.account().into(),
            created: platform::local_date(p.created).into(),
        })
        .collect();
    app(ui).set_passkey_rows(ModelRc::new(VecModel::from(rows)));
}

pub fn wire(ui: &AppWindow) {
    callback!(ui, on_passkey_continue, |ui, pin| {
        let index = app(&ui).get_passkey_index().max(0) as usize;
        accept(&ui, Zeroizing::new(pin.to_string()), index);
    });
    callback!(ui, on_passkey_cancel, |ui| refuse(&ui, false));
    callback!(ui, on_passkey_elsewhere, |ui| refuse(&ui, true));

    callback!(ui, on_open_passkeys, |ui| {
        let unlocked = with_state(|s| {
            refresh(&ui, s);
            s.vault.is_some()
        });
        if unlocked {
            app(&ui).set_passkey_delete_id("".into());
            open_dialog(&ui, Dialog::Passkeys);
        }
    });
    callback!(ui, on_delete_passkey, |ui, id| {
        with_state(|s| {
            let Some(vault) = s.vault.as_mut() else { return };
            let Some(at) = vault.passkeys.iter().position(|p| p.id == id.as_str()) else { return };
            let removed = vault.passkeys.remove(at);
            if save(&ui, s) {
                toast(&ui, false, tr!("Passkey deleted. Remove it in the settings of the website too."));
            } else if let Some(vault) = s.vault.as_mut() {
                vault.passkeys.insert(at, removed);
            }
            refresh(&ui, s);
        });
        app(&ui).set_passkey_delete_id("".into());
    });
}
