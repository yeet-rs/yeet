//! Runs the one-shot tasks the server hands out with the poll

use std::{fs, io::ErrorKind};

use color_eyre::Result;
use httpsig_hyper::prelude::SecretKey;
use serde::Deserialize;
use tracing::{info, warn};
use url::Url;

use crate::{accounts::Account, hash::hash_password};

/// Written into the system closure by yeet.nix
const POLICY_PATH: &str = "/run/current-system/yeet-password-policy.json";

/// Words in a generated password. The wordlist has 7776 words, so every word adds
/// about 12.9 bits and 5 words are good for about 64 bits
const PASSWORD_WORDS: usize = 5;

/// Local policy of this host, the server can't change any of this
#[derive(Debug, Deserialize, Default)]
struct PasswordPolicy {
    enable: bool,
    #[serde(default)]
    declarative_users: Vec<String>,
}

/// No file means the feature is off
fn read_policy() -> Result<PasswordPolicy> {
    match fs::read_to_string(POLICY_PATH) {
        Ok(content) => Ok(serde_json::from_str(&content)?),
        Err(err) if err.kind() == ErrorKind::NotFound => Ok(PasswordPolicy::default()),
        Err(err) => Err(err.into()),
    }
}

/// Everything we can check without D-Bus. Own function so it can be unit tested
fn check_static(policy: &PasswordPolicy, username: &str) -> Result<(), String> {
    if !policy.enable {
        return Err(
            "Password changes are not enabled on this host (services.yeet.passwordChange.enable)"
                .to_owned(),
        );
    }
    // the name ends up in the url of the artifact, so nothing fancy in there
    let boring = |char: char| char.is_ascii_alphanumeric() || matches!(char, '_' | '-' | '.');
    if username.is_empty() || !username.chars().all(boring) {
        return Err(format!("{username:?} is not a valid user name"));
    }
    if username == "root" {
        return Err("Changing the password of root is not permitted".to_owned());
    }
    if policy.declarative_users.iter().any(|user| user == username) {
        return Err(format!(
            "The password of {username} is set in the NixOS configuration and would be reverted"
        ));
    }
    Ok(())
}

/// A few random words, something like `crisply-outage-relish-tinsmith-unbundle`
fn generate_password() -> String {
    let words = api::Format::Wordlist.generate(PASSWORD_WORDS);
    // the wordlist is plain ascii, lossy never has to replace anything
    String::from_utf8_lossy(&words).replace(' ', "-")
}

async fn set_password(url: &Url, key: &SecretKey, username: &str) -> Result<(), String> {
    // read it every time since the active system and with it the policy can change
    let policy =
        read_policy().map_err(|err| format!("Invalid password policy on host: {err:#}"))?;
    check_static(&policy, username)?;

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

/// Run one task and report how it went.
/// Nothing in here can stop the agent loop. A task that fails is reported as a Failure,
/// and a report that doesn't reach the server is only logged
#[tracing::instrument(skip(key))]
pub async fn run_task(url: &Url, key: &SecretKey, assigned: &api::AssignedTask) {
    let report = execute(url, key, &assigned.task).await;
    if let Err(err) = api::report_task(url, key, assigned.id, report).await {
        warn!("Could not report task {}: {err}", assigned.id);
    }
}

/// Can't fail, whatever happens ends up in the report
async fn execute(url: &Url, key: &SecretKey, task: &api::Task) -> api::TaskReport {
    let result = match task {
        api::Task::SetPassword { username } => set_password(url, key, username).await,
        api::Task::Unknown => Err("Unsupported task type, update yeet-agent".to_owned()),
    };

    match result {
        Ok(()) => api::TaskReport {
            result: api::TaskResult::Success,
            message: None,
        },
        Err(reason) => {
            warn!("Task failed: {reason}");
            api::TaskReport {
                result: api::TaskResult::Failure,
                message: Some(reason),
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn enabled() -> PasswordPolicy {
        PasswordPolicy {
            enable: true,
            declarative_users: vec!["bob".to_owned()],
        }
    }

    #[test]
    fn static_checks() {
        assert!(check_static(&PasswordPolicy::default(), "alice").is_err());
        check_static(&enabled(), "alice").unwrap();
        check_static(&enabled(), "a.li-ce_2").unwrap();
        assert!(check_static(&enabled(), "root").is_err());
        assert!(check_static(&enabled(), "bob").is_err());
        assert!(check_static(&enabled(), "").is_err());
        assert!(check_static(&enabled(), "../alice").is_err());
        assert!(check_static(&enabled(), "alice?x=1").is_err());
        assert!(check_static(&enabled(), "al ice").is_err());
    }

    #[test]
    fn policy_json() {
        let policy: PasswordPolicy = serde_json::from_str(r#"{"enable": true}"#).unwrap();
        assert!(policy.enable);
        assert_eq!(policy.declarative_users, Vec::<String>::new());

        let policy: PasswordPolicy =
            serde_json::from_str(r#"{"enable": true, "declarative_users": ["bob"]}"#).unwrap();
        assert_eq!(policy.declarative_users, ["bob"]);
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
}
