//! Runs the one-shot tasks the server hands out with the poll

use color_eyre::Result;
use httpsig_hyper::prelude::SecretKey;
use rand::seq::IndexedRandom as _;
use tracing::{info, warn};
use url::Url;

use crate::{accounts::Account, hash::hash_password};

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
}
