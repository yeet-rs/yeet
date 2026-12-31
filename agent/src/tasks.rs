//! Runs the one-shot tasks the server hands out with the poll

use std::{env, fs, path::Path, time::Duration};

use backon::{ConstantBuilder, Retryable as _};
use color_eyre::Result;
use httpsig_hyper::prelude::SecretKey;
use rand::seq::IndexedRandom as _;
use tracing::{info, warn};
use url::Url;

use crate::{
    accounts::Account,
    firmware::{self, Firmware, Refusal, Status},
    hash::hash_password,
};

/// Words in a generated password. The wordlist has 7776 words, so every word adds
/// about 12.9 bits and 5 words are good for about 64 bits
const PASSWORD_WORDS: usize = 5;

/// Everything we can check without D-Bus. Own function so it can be unit tested
fn check_username(username: &str) -> Result<(), String> {
    // the name ends up in the url of the artifact, so nothing fancy in there
    let boring = |char: char| char.is_ascii_alphanumeric() || matches!(char, '_' | '-' | '.');
    if username.is_empty() || !username.chars().all(boring) {
        return Err(format!("{username:?} is not a valid user name"));
    }
    if username == "root" {
        return Err("Changing the password of root is not permitted".to_owned());
    }
    Ok(())
}

/// A few random words, something like `crisply-outage-relish-tinsmith-unbundle`
fn generate_password() -> String {
    let mut rng = rand::rng();
    let words: Vec<&str> = (0..PASSWORD_WORDS)
        .filter_map(|_| api::EFF_LARGE_WORDLIST.choose(&mut rng).copied())
        .collect();
    words.join("-")
}

async fn set_password(url: &Url, key: &SecretKey, username: &str) -> Result<(), String> {
    check_username(username)?;

    let account = Account::find(username)
        .await
        .map_err(|err| format!("{err:#}"))?;

    let info = account.info().await.map_err(|err| format!("{err:#}"))?;
    if info.system_account || info.uid < 1000 {
        return Err(format!(
            "{username} is a system account, changing its password is not permitted"
        ));
    }
    if !info.local_account {
        return Err(format!(
            "{username} is not a local account (e.g. LDAP), its password can not be changed here"
        ));
    }

    let password = generate_password();
    let hashed_password = hash_password(&password).map_err(|err| format!("{err:#}"))?;

    // The server gets the password before the account does. The other way around a failed
    // upload would leave the user with a password nobody knows
    let artifact = api::password_artifact_name(username);
    api::store_artifact(url, key, &artifact, password.as_bytes())
        .await
        .map_err(|err| format!("Could not store the new password on the server: {err}"))?;

    account
        .set_password(&hashed_password)
        .await
        .map_err(|err| format!("{err:#}"))?;
    info!("Changed password of user {username}");
    Ok(())
}

/// Letters of a generated BIOS password. Somebody types it at the BIOS prompt later and
/// nobody knows which keyboard layout the BIOS assumes there. These 20 are on the same key
/// on qwerty, qwertz and azerty. No digits, azerty needs shift for them
const BIOS_ALPHABET: &[u8] = b"bcdefghijklnoprstuvx";

/// 20 letters out of 20 are good for about 86 bits
const BIOS_PASSWORD_LENGTH: usize = 20;

/// Is there after a change was tried, and gone after a reboot like everything in /run.
/// Not in /run/yeet, systemd empties that one whenever the agent restarts
const BIOS_MARKER_PATH: &str = "/run/yeet-bios-password-attempted";

/// Set by yeet.nix. The host has to allow this, not the server
const BIOS_ENABLE_ENV: &str = "YEET_BIOS_PASSWORD";

/// Tries and pause for storing the password the firmware accepted
const BIOS_RECORD_TRIES: usize = 5;
const BIOS_RECORD_PAUSE: Duration = Duration::from_secs(5);

fn generate_bios_password() -> String {
    let mut rng = rand::rng();
    (0..BIOS_PASSWORD_LENGTH)
        .filter_map(|_| BIOS_ALPHABET.choose(&mut rng).copied())
        .map(char::from)
        .collect()
}

/// Everything the files in /sys say about whether a change can work.
/// Only looks at the status so it can be unit tested
fn check_firmware(status: &Status) -> Result<(), String> {
    // has to come first, with a certificate is_enabled is 1 as well
    if status.mechanism != "password" {
        return Err(
            "The BIOS of this host uses certificate authentication, its password can not be changed here"
                .to_owned(),
        );
    }
    if !status.supervisor_set {
        return Err(
            "No supervisor password is set on this host. The first one has to be set by hand in the BIOS setup"
                .to_owned(),
        );
    }
    if status.pending_reboot {
        return Err(
            "BIOS settings were changed since the last boot, reboot the host first".to_owned(),
        );
    }
    // nobody wrote down what the rules of StrongPassword are, lowercase letters may not be enough
    if status
        .strong_password
        .as_deref()
        .is_some_and(|value| value != "Disable")
    {
        return Err(
            "StrongPassword is enabled in the BIOS of this host, the generated password may be refused"
                .to_owned(),
        );
    }
    // the kernel only keeps max - 1 characters of a password, so it has to stay below the max
    if BIOS_PASSWORD_LENGTH < status.min_length || BIOS_PASSWORD_LENGTH >= status.max_length {
        return Err(format!(
            "The firmware wants passwords of {} to {} characters, the generated ones have {BIOS_PASSWORD_LENGTH}",
            status.min_length,
            status.max_length.saturating_sub(1)
        ));
    }
    Ok(())
}

/// Which password is the current one when the task doesn't name a secret.
/// `recorded` is the newest one the firmware accepted, `pending` the newest one it was asked
/// to take. If they are not the same a change was started and nobody knows how it ended
fn pick_current(recorded: Option<String>, pending: Option<String>) -> Result<String, String> {
    match (recorded, pending) {
        (Some(recorded), None) => Ok(recorded),
        (Some(recorded), Some(pending)) if recorded == pending => Ok(recorded),
        (None, None) => Err(
            "No BIOS password is recorded for this host yet, run again and pick the secret that holds the current one"
                .to_owned(),
        ),
        (_, Some(_)) => Err(format!(
            "An earlier BIOS password change of this host did not finish cleanly. Find out which password is active, then delete the newest {} artifact or run again with a secret that holds the active one",
            api::BIOS_PASSWORD_PENDING_ARTIFACT
        )),
    }
}

/// The kernel glues the password into a text for the firmware where , ; : are separators,
/// and newer models only take ascii. The error says the rule and never the password
fn check_sendable(password: &str, status: &Status) -> Result<(), String> {
    let printable = |char: char| char.is_ascii_graphic() || char == ' ';
    let sendable = password
        .chars()
        .all(|char| printable(char) && !matches!(char, ',' | ';' | ':'));
    let fits = password.len() >= status.min_length && password.len() < status.max_length;

    if sendable && fits {
        Ok(())
    } else {
        Err(format!(
            "it has to be printable ascii without , ; : and {} to {} characters long",
            status.min_length,
            status.max_length.saturating_sub(1)
        ))
    }
}

/// Newest artifact of that name this host stored, as text
async fn bios_record(url: &Url, key: &SecretKey, name: &str) -> Result<Option<String>, String> {
    let record = api::get_artifact_by_name(url, key, name.to_owned())
        .await
        .map_err(|err| {
            format!("Could not read the BIOS password records from the server: {err}")
        })?;
    record
        .map(String::from_utf8)
        .transpose()
        .map_err(|_err| format!("The artifact {name} of this host is not valid utf-8"))
}

/// The current password comes from the secret the admin named, or from our own records
async fn current_bios_password(
    url: &Url,
    key: &SecretKey,
    current_secret: Option<&str>,
) -> Result<String, String> {
    let Some(secret) = current_secret else {
        let recorded = bios_record(url, key, api::BIOS_PASSWORD_ARTIFACT).await?;
        let pending = bios_record(url, key, api::BIOS_PASSWORD_PENDING_ARTIFACT).await?;
        return pick_current(recorded, pending);
    };

    if secret.is_empty() {
        return Err("The name of the secret with the current BIOS password is empty".to_owned());
    }
    // the word of the admin wins, the records are not looked at
    let password = api::get_secret(url, key, secret.to_owned())
        .await
        .map_err(|err| format!("Could not read the secret {secret} from the server: {err}"))?
        .ok_or_else(|| {
            format!(
                "The secret {secret} does not exist or this host is not allowed to read it (yeet secret allow)"
            )
        })?;
    String::from_utf8(password).map_err(|_err| format!("The secret {secret} is not valid utf-8"))
}

/// The part of the change that can leave something behind. Own function so the caller can
/// clean up in one place afterwards
async fn change_bios_password(
    url: &Url,
    key: &SecretKey,
    firmware: &Firmware,
    new: &str,
) -> Result<(), String> {
    // The server gets the password before the firmware does. A supervisor password nobody
    // knows can't be reset
    api::store_artifact(
        url,
        key,
        api::BIOS_PASSWORD_PENDING_ARTIFACT,
        new.as_bytes(),
    )
    .await
    .map_err(|err| format!("Could not store the new password on the server: {err}"))?;

    // from here on this boot is used up
    fs::write(BIOS_MARKER_PATH, b"").map_err(|err| {
        format!(
            "Could not write {BIOS_MARKER_PATH}: {err}. Nothing was changed, delete the newest {} artifact of this host before the next try",
            api::BIOS_PASSWORD_PENDING_ARTIFACT
        )
    })?;

    firmware.set_new(new).map_err(|refusal| {
        let answer = match refusal {
            Refusal::AccessDenied => {
                "The firmware refused the change (access denied), the current password is probably wrong."
                    .to_owned()
            }
            Refusal::InvalidParameter => {
                "The firmware refused the change (invalid parameter), it probably does not accept the new password."
                    .to_owned()
            }
            Refusal::Busy => "The firmware is busy with changes that need a reboot first.".to_owned(),
            Refusal::NotSupported => {
                "The firmware of this host does not support changing this password from the system."
                    .to_owned()
            }
            Refusal::Other(text) => format!("The firmware gave an unexpected answer ({text})."),
        };
        // the kernel sends every call twice and reports one error, so an error is no
        // proof that nothing changed
        format!(
            "{answer} The new password is stored as {} in case the change went through anyway. Reboot the host before the next try",
            api::BIOS_PASSWORD_PENDING_ARTIFACT
        )
    })
}

/// The firmware said yes, so this is the password the next change needs as the current one
async fn record_bios_password(url: &Url, key: &SecretKey, new: &str) -> Result<(), String> {
    (|| async { api::store_artifact(url, key, api::BIOS_PASSWORD_ARTIFACT, new.as_bytes()).await })
        .retry(
            ConstantBuilder::new()
                .with_max_times(BIOS_RECORD_TRIES)
                .with_delay(BIOS_RECORD_PAUSE),
        )
        .await
        .map(|_status| ())
        .map_err(|err| {
            format!(
                "The BIOS password WAS changed, but it could not be recorded: {err}. The new password is the newest {} artifact of this host",
                api::BIOS_PASSWORD_PENDING_ARTIFACT
            )
        })
}

/// Only changes a supervisor password that is already there. Everything up to
/// `remember_current` only reads, so a task that stops before can just be queued again
async fn set_bios_password(
    url: &Url,
    key: &SecretKey,
    current_secret: Option<&str>,
) -> Result<(), String> {
    if !env::var(BIOS_ENABLE_ENV).is_ok_and(|value| value == "true") {
        return Err(
            "BIOS password changes are not enabled on this host (services.yeet.biosPassword.enable)"
                .to_owned(),
        );
    }
    // a new password only counts from the next boot, and nobody tried what a second change
    // in the same boot does
    if Path::new(BIOS_MARKER_PATH).exists() {
        return Err(
            "A BIOS password change was already tried since the last boot, reboot the host first"
                .to_owned(),
        );
    }

    let firmware = Firmware::new(firmware::THINKLMI);
    let status = firmware.status()?;
    check_firmware(&status)?;

    let current = current_bios_password(url, key, current_secret).await?;
    check_sendable(&current, &status).map_err(|rule| {
        format!("The current BIOS password can not be sent to the firmware, {rule}")
    })?;
    let new = generate_bios_password();
    check_sendable(&new, &status).map_err(|rule| {
        format!("The generated BIOS password can not be sent to the firmware, {rule}")
    })?;

    firmware.remember_current(&current)?;
    let changed = change_bios_password(url, key, &firmware, &new).await;
    // whatever happened, the kernel should not keep the password around
    firmware.forget_current();
    changed?;

    record_bios_password(url, key, &new).await?;
    info!("Changed the BIOS supervisor password, it is active after the next boot");
    Ok(())
}

/// Run one task and report how it went.
/// Nothing in here can stop the agent loop. A task that fails is reported as a Failure,
/// and a report that doesn't reach the server is only logged
#[tracing::instrument(skip(key))]
pub async fn run_task(url: &Url, key: &SecretKey, assigned: &api::AssignedTask) {
    let result = execute(url, key, &assigned.task).await;
    if let Err(err) = api::report_task(url, key, assigned.id, result).await {
        warn!("Could not report task {}: {err}", assigned.id);
    }
}

/// Can't fail, whatever happens ends up in the result
async fn execute(url: &Url, key: &SecretKey, task: &api::Task) -> api::TaskResult {
    let result = match task {
        api::Task::SetPassword { username } => set_password(url, key, username).await,
        api::Task::SetBiosPassword { current_secret } => {
            set_bios_password(url, key, current_secret.as_deref()).await
        }
        api::Task::Unknown => Err("Unsupported task type, update yeet-agent".to_owned()),
    };

    match result {
        Ok(()) => api::TaskResult::Success,
        Err(reason) => {
            warn!("Task failed: {reason}");
            api::TaskResult::Failure(reason)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn username_checks() {
        check_username("alice").unwrap();
        check_username("a.li-ce_2").unwrap();
        assert!(check_username("root").is_err());
        assert!(check_username("").is_err());
        assert!(check_username("../alice").is_err());
        assert!(check_username("alice?x=1").is_err());
        assert!(check_username("al ice").is_err());
    }

    #[test]
    fn generated_password() {
        let password = generate_password();
        assert!(!password.contains(' '));
        // no word in the list has a dash of its own
        assert_eq!(password.matches('-').count(), PASSWORD_WORDS - 1);
        assert_ne!(password, generate_password());
        // and it has to survive the trip into /etc/shadow
        hash_password(&password).unwrap();
    }

    #[test]
    fn bios_task_json() {
        // the cli of an admin who wants the recorded password may leave the secret out
        let task: api::Task = serde_json::from_str(r#"{"type":"SetBiosPassword"}"#).unwrap();
        assert_eq!(
            task,
            api::Task::SetBiosPassword {
                current_secret: None
            }
        );

        let named = api::Task::SetBiosPassword {
            current_secret: Some("bios-initial".to_owned()),
        };
        let json = serde_json::to_string(&named).unwrap();
        assert_eq!(
            json,
            r#"{"type":"SetBiosPassword","current_secret":"bios-initial"}"#
        );
        assert_eq!(serde_json::from_str::<api::Task>(&json).unwrap(), named);
    }

    /// What a thinkpad with a supervisor password says
    fn thinkpad() -> Status {
        Status {
            supervisor_set: true,
            mechanism: "password".to_owned(),
            min_length: 0,
            max_length: 128,
            pending_reboot: false,
            strong_password: None,
        }
    }

    #[test]
    fn generated_bios_password() {
        let password = generate_bios_password();
        assert_eq!(password.len(), BIOS_PASSWORD_LENGTH);
        assert!(password.bytes().all(|byte| BIOS_ALPHABET.contains(&byte)));
        assert_ne!(password, generate_bios_password());
        check_sendable(&password, &thinkpad()).unwrap();

        // every letter gets its turn, the last one of the alphabet too
        let many: String = std::iter::repeat_with(generate_bios_password)
            .take(500)
            .collect();
        assert!(
            BIOS_ALPHABET
                .iter()
                .all(|&byte| many.contains(char::from(byte)))
        );
    }

    #[test]
    fn firmware_checks() {
        check_firmware(&thinkpad()).unwrap();

        let refused = |change: fn(&mut Status)| {
            let mut status = thinkpad();
            change(&mut status);
            check_firmware(&status).unwrap_err()
        };
        assert!(
            refused(|status| status.mechanism = "certificate".to_owned()).contains("certificate")
        );
        assert!(refused(|status| status.supervisor_set = false).contains("by hand"));
        assert!(refused(|status| status.pending_reboot = true).contains("reboot"));
        assert!(
            refused(|status| status.strong_password = Some("Enable".to_owned()))
                .contains("StrongPassword")
        );
        assert!(
            refused(|status| status.min_length = BIOS_PASSWORD_LENGTH + 1).contains("characters")
        );
        // the kernel drops the last character of a password that is as long as the max
        assert!(refused(|status| status.max_length = BIOS_PASSWORD_LENGTH).contains("characters"));

        let mut status = thinkpad();
        status.strong_password = Some("Disable".to_owned());
        status.min_length = BIOS_PASSWORD_LENGTH;
        status.max_length = BIOS_PASSWORD_LENGTH + 1;
        check_firmware(&status).unwrap();
    }

    #[test]
    fn current_from_records() {
        let old = || Some("old-password".to_owned());
        let new = || Some("new-password".to_owned());

        assert_eq!(pick_current(old(), old()).unwrap(), "old-password");
        // record from before there was a pending one
        assert_eq!(pick_current(old(), None).unwrap(), "old-password");

        // a change was started and never confirmed
        let unfinished = pick_current(old(), new()).unwrap_err();
        assert!(unfinished.contains("did not finish cleanly"));
        assert!(!unfinished.contains("old-password") && !unfinished.contains("new-password"));
        let unfinished = pick_current(None, new()).unwrap_err();
        assert!(unfinished.contains("did not finish cleanly"));
        assert!(!unfinished.contains("new-password"));

        assert!(pick_current(None, None).unwrap_err().contains("secret"));
    }

    #[test]
    fn sendable_passwords() {
        let status = thinkpad();
        check_sendable("Correct Horse 7!", &status).unwrap();
        check_sendable(&"a".repeat(127), &status).unwrap();

        for password in [
            "semi;colon",
            "co:lon",
            "com,ma",
            "uml\u{e4}ut",
            "tab\tstop",
            "new\nline",
            &"a".repeat(128),
        ] {
            let rule = check_sendable(password, &status).unwrap_err();
            assert!(!rule.contains(password), "{rule}");
        }

        let mut status = thinkpad();
        status.min_length = 8;
        check_sendable("short", &status).unwrap_err();
        check_sendable("long enough", &status).unwrap();
    }
}
