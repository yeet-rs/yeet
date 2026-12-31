//! Runs the one-shot tasks the server hands out with the poll

use color_eyre::{Result, eyre::eyre};
use httpsig_hyper::prelude::SecretKey;
use tracing::{info, warn};
use url::Url;

use crate::accounts::Account;

/// Lock, unlock or change the password mode of a normal local user. Everything but an unlock
/// also logs the user out.
/// root and the other system accounts are never touched, locking one of those from remote
/// is a good way to lose a machine
async fn set_user_mode(username: &str, mode: api::UserMode) -> Result<()> {
    let account = Account::find(username).await?;

    let info = account.info().await?;

    if info.system_account || info.uid < 1000 {
        return Err(eyre!(
            "{username} is a system account, changing it is not permitted"
        ));
    }

    // TODO: does password mode also work on non local account
    if !info.local_account {
        return Err(eyre!(
            "{username} is not a local account (e.g. LDAP), it can not be changed here"
        ));
    }

    account.set_mode(mode).await?;
    info!("User {username} is now: {mode}");

    // a lock or a removed password only counts for the next login, whoever is logged in
    // right now would just keep going
    if mode != api::UserMode::Unlocked {
        account.logout(info.uid).await.map_err(|err| {
            eyre!("{username} is now {mode} but could not be logged out: {err:#}")
        })?;
        info!("Logged out user {username}");
    }
    Ok(())
}

/// Run one task and report how it went.
/// Nothing in here can stop the agent loop. A task that fails is reported as a Failure,
/// and a report that doesn't reach the server is only logged
#[tracing::instrument(skip(key))]
pub async fn run_task(url: &Url, key: &SecretKey, assigned: &api::AssignedTask) {
    let result = execute(&assigned.task).await;
    if let Err(err) = api::report_task(url, key, assigned.id, result).await {
        warn!("Could not report task {}: {err}", assigned.id);
    }
}

/// Can't fail, whatever happens ends up in the result
async fn execute(task: &api::Task) -> api::TaskResult {
    let result = match task {
        api::Task::SetUserMode { username, mode } => set_user_mode(username, *mode)
            .await
            .map_err(|err| format!("{err:#}")),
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
