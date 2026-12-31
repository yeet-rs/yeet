use clap::{Args, Subcommand};
use color_eyre::Result;
use owo_colors::OwoColorize as _;
use tracing::info;

use crate::{
    cli::common,
    cli_args::Config,
    section::{self, DisplaySection as _, DisplaySectionItem as _},
    sig::ssh,
};

#[derive(Args)]
pub struct HostArgs {
    #[command(subcommand)]
    pub command: HostCommands,
}

#[derive(Subcommand)]
pub enum HostCommands {
    /// Rename an existing yeet host
    Rename,
    /// Delete an host including all authentication info
    Remove,
    /// Add a tag to this host
    Tag,
    /// Remove a tag from this host
    RemoveTag,
    /// Give a local user on a host a new random password. Applied on the next agent poll
    SetPassword,
    /// Give a Lenovo host a new random BIOS supervisor password. Applied on the next agent poll
    SetBiosPassword,
}

pub async fn handle_command(args: HostArgs, config: &Config) -> Result<()> {
    match args.command {
        HostCommands::Remove => remove(config).await,
        HostCommands::Rename => rename(config).await,
        HostCommands::Tag => tag(config).await,
        HostCommands::RemoveTag => remove_tag(config).await,
        HostCommands::SetPassword => set_password(config).await,
        HostCommands::SetBiosPassword => set_bios_password(config).await,
    }
}

#[tracing::instrument(skip(config))]
pub async fn remove(config: &Config) -> Result<()> {
    let url = common::get_server_url(config).await?;
    let secret_key = &ssh::key_by_url(&url)?;

    let hosts = api::list_hosts(&url, secret_key).await?;
    let selected_host = {
        let hostnames = {
            let mut hostnames: Vec<_> = hosts.iter().map(|host| host.hostname.clone()).collect();
            hostnames.sort();
            hostnames
        };

        inquire::Select::new("Which host do you want to delete>", hostnames).prompt()?
    };
    #[expect(
        clippy::unwrap_used,
        reason = "we fed the hosts into the select. inquire ensure a selection"
    )]
    let selected_host = hosts
        .into_iter()
        .find(|host| host.hostname == selected_host)
        .unwrap();

    // The user has to confirm the action
    let confirm = inquire::Confirm::new(&format!(
        "Are you sure you want to delete {}. It will delete every trace of this host.
            This action is not reversable",
        selected_host.hostname.red()
    ))
    .with_default(false)
    .prompt()?;

    if !confirm {
        info!("Aborting...");
        return Ok(());
    }

    info!("Deleting {}...", selected_host.hostname);

    // no takies backsies past this point

    api::delete_key(&url, secret_key, selected_host.key).await?;

    info!("Deleted!");

    Ok(())
}

#[tracing::instrument(skip(config))]
pub async fn rename(config: &Config) -> Result<()> {
    let url = common::get_server_url(config).await?;
    let secret_key = &ssh::key_by_url(&url)?;

    let hosts = api::list_hosts(&url, secret_key).await?;
    let selected_host = {
        let hostnames = {
            let mut hostnames: Vec<_> = hosts.iter().map(|host| host.hostname.clone()).collect();
            hostnames.sort();
            hostnames
        };

        inquire::Select::new("Which host do you want to rename>", hostnames).prompt()?
    };
    #[expect(
        clippy::unwrap_used,
        reason = "we fed the hosts into the select. inquire ensure a selection"
    )]
    let selected_host = hosts
        .into_iter()
        .find(|host| host.hostname == selected_host)
        .unwrap();

    let new_name = inquire::Text::new("What should the new name be?").prompt()?;

    // The user has to confirm the action
    let confirm = inquire::Confirm::new(&format!(
        "Are you sure you want to rename {} to {new_name}.",
        selected_host.hostname
    ))
    .with_default(false)
    .prompt()?;

    if !confirm {
        info!("Aborting...");
        return Ok(());
    }

    info!("Renaming {} to {new_name}...", selected_host.hostname);

    api::rename_host(&url, secret_key, selected_host.id, &new_name).await?;

    info!("Done!");

    Ok(())
}

#[tracing::instrument(skip(config))]
pub async fn hosts(config: &Config, full: bool) -> Result<()> {
    let url = common::get_server_url(config).await?;
    let secret_key = &ssh::key_by_url(&url)?;

    let hosts_section: Vec<(String, Vec<(String, String)>)> = {
        let mut hosts = api::list_hosts(&url, secret_key).await?;
        hosts.sort_by_key(|host| host.hostname.clone());

        if full {
            let hostnames = hosts.iter().map(|host| host.hostname.clone()).collect();
            let selected =
                inquire::MultiSelect::new("Which hosts do you want to display>", hostnames)
                    .prompt()?;
            hosts.retain(|host| selected.contains(&host.hostname));
            hosts.into_iter().map(|host| host.as_section()).collect()
        } else {
            vec![(
                "Hosts:".underline().to_string(),
                hosts
                    .into_iter()
                    .map(|host| host.as_section_item())
                    .collect(),
            )]
        }
    };

    section::print_sections(&hosts_section);

    Ok(())
}

#[tracing::instrument(skip(config))]
async fn tag(config: &Config) -> Result<()> {
    let url = common::get_server_url(config).await?;
    let key = &ssh::key_by_url(&url)?;

    let hosts = api::list_hosts(&url, key).await?;

    let hosts = inquire::MultiSelect::new("Which hosts do you want to tag?", hosts)
        .with_validator(|list: &[inquire::list_option::ListOption<&api::Host>]| {
            if list.is_empty() {
                return Ok(inquire::validator::Validation::Invalid(
                    "You must select a host!".into(),
                ));
            }
            Ok(inquire::validator::Validation::Valid)
        })
        .prompt()?;

    let tags = api::tag::list_tags(&url, key).await?;
    let tags = inquire::MultiSelect::new("Which tags should be assigned?", tags)
        .with_validator(
            |list: &[inquire::list_option::ListOption<&api::tag::Tag>]| {
                if list.is_empty() {
                    return Ok(inquire::validator::Validation::Invalid(
                        "You must select a tag!".into(),
                    ));
                }
                Ok(inquire::validator::Validation::Valid)
            },
        )
        .prompt()?;

    for tag in tags {
        for host in &hosts {
            api::tag::tag_resource(
                &url,
                key,
                api::tag::ResourceTag {
                    resource: api::tag::Resource::Host(host.id),
                    tag: tag.id,
                },
            )
            .await?;
            info!("Tagging {} with {}", host.hostname, tag.name);
        }
    }

    Ok(())
}

#[tracing::instrument(skip(config))]
async fn remove_tag(config: &Config) -> Result<()> {
    let url = common::get_server_url(config).await?;
    let key = &ssh::key_by_url(&url)?;

    let hosts = api::list_hosts(&url, key).await?;

    let hosts = inquire::MultiSelect::new("Which hosts do you want to modify?", hosts)
        .with_validator(|list: &[inquire::list_option::ListOption<&api::Host>]| {
            if list.is_empty() {
                return Ok(inquire::validator::Validation::Invalid(
                    "You must select a host!".into(),
                ));
            }
            Ok(inquire::validator::Validation::Valid)
        })
        .prompt()?;

    let tags = {
        let mut tags = hosts
            .iter()
            .flat_map(|host| host.tags.clone())
            .collect::<Vec<_>>();
        tags.dedup();
        tags
    };
    let tags = inquire::MultiSelect::new("Which tags should be removed?", tags)
        .with_validator(
            |list: &[inquire::list_option::ListOption<&api::tag::Tag>]| {
                if list.is_empty() {
                    return Ok(inquire::validator::Validation::Invalid(
                        "You must select a tag!".into(),
                    ));
                }
                Ok(inquire::validator::Validation::Valid)
            },
        )
        .prompt()?;

    for tag in tags {
        for host in &hosts {
            api::tag::delete_resource_from_tag(
                &url,
                key,
                api::tag::ResourceTag {
                    resource: api::tag::Resource::Host(host.id),
                    tag: tag.id,
                },
            )
            .await?;
            info!("Removing {} from {}", tag.name, host.hostname);
        }
    }

    Ok(())
}

/// How long to wait for the agent before giving the prompt back
const TASK_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(90);
/// How often to ask the server whether the agent has reported back
const TASK_POLL: std::time::Duration = std::time::Duration::from_secs(3);

/// Wait until the agent is done with a task.
/// A status that is still `Pending` or `InProgress` means the wait ran out
async fn wait_for_task(
    url: &url::Url,
    secret_key: &httpsig_hyper::prelude::SecretKey,
    id: api::TaskID,
) -> Result<api::TaskStatus> {
    let start = tokio::time::Instant::now();
    loop {
        let status = api::task_status(url, secret_key, id).await?;
        let waiting = matches!(
            status.state,
            api::TaskState::Pending | api::TaskState::InProgress
        );
        if !waiting || start.elapsed() >= TASK_TIMEOUT {
            return Ok(status);
        }
        tokio::time::sleep(TASK_POLL).await;
    }
}

#[tracing::instrument(skip(config))]
async fn set_password(config: &Config) -> Result<()> {
    use color_eyre::eyre::eyre;

    let url = common::get_server_url(config).await?;
    let secret_key = &ssh::key_by_url(&url)?;

    let hosts = api::list_hosts(&url, secret_key).await?;
    let host = inquire::Select::new("On which host?", hosts).prompt()?;

    let username = inquire::Text::new("Which user?").prompt()?;
    if username.is_empty() {
        return Err(eyre!("Username cannot be empty"));
    }
    if username == "root" {
        return Err(eyre!("Changing the password of root is not permitted"));
    }

    let confirm = inquire::Confirm::new(&format!(
        "Give {} on {} a new random password?",
        username.bold(),
        host.hostname.bold()
    ))
    .with_default(false)
    .prompt()?;

    if !confirm {
        info!("Aborting...");
        return Ok(());
    }

    let artifact = api::password_artifact_name(&username);
    let task = api::Task::SetPassword { username };
    let id = api::create_task(&url, secret_key, host.id, &task).await?;
    info!("Queued, waiting for {} to pick it up...", host.hostname);

    let status = wait_for_task(&url, secret_key, id).await?;
    match status.state {
        api::TaskState::Pending | api::TaskState::InProgress => {
            info!(
                "{} is not done yet (last seen {}). The task stays in the queue. Afterwards `yeet artifact show` has the password as {artifact}",
                host.hostname,
                api::time_diff(host.last_ping, jiff::Unit::Minute, 5.0, jiff::Unit::Second),
            );
            Ok(())
        }
        api::TaskState::Success => {
            info!("Password changed on {}", host.hostname.green());
            show_password(&url, secret_key, host.id, &artifact).await?;
            info!(
                "The password stays on the server as artifact {artifact}. Remove it with `yeet artifact delete` once the user has it"
            );
            Ok(())
        }
        api::TaskState::Failure => Err(eyre!(
            "{} refused: {}",
            host.hostname,
            status.message.unwrap_or_default()
        )),
        api::TaskState::Defective => Err(eyre!(
            "{} got the task but never reported a result. Nobody knows if the password was changed, so run the command again",
            host.hostname
        )),
    }
}

/// Where the agent gets the current BIOS password from
#[derive(Clone, Copy, PartialEq, Eq)]
enum CurrentBiosPassword {
    Recorded,
    Secret,
}

impl std::fmt::Display for CurrentBiosPassword {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            Self::Recorded => "The one yeet set last time",
            Self::Secret => "A secret on the server (first run, or after a failed run)",
        })
    }
}

#[tracing::instrument(skip(config))]
async fn set_bios_password(config: &Config) -> Result<()> {
    use color_eyre::eyre::eyre;

    let url = common::get_server_url(config).await?;
    let secret_key = &ssh::key_by_url(&url)?;

    let hosts = api::list_hosts(&url, secret_key).await?;
    let host = inquire::Select::new("On which host?", hosts).prompt()?;

    let source = inquire::Select::new(
        "Where is the current BIOS password?",
        vec![CurrentBiosPassword::Recorded, CurrentBiosPassword::Secret],
    )
    .prompt()?;

    let current_secret = if source == CurrentBiosPassword::Secret {
        let secret_list = api::list_secrets(&url, secret_key).await?;
        let secret = inquire::Select::new("Which secret?", secret_list).prompt()?;
        // the agent would refuse anyway, this just saves the round trip
        if !secret.hosts.contains(&host.id) {
            return Err(eyre!(
                "{} is not allowed to read {}, run `yeet secret allow` first",
                host.hostname,
                secret.name
            ));
        }
        Some(secret.name)
    } else {
        None
    };

    let confirm = inquire::Confirm::new(&format!(
        "Give {} a new random BIOS supervisor password? It is active after the next reboot",
        host.hostname.bold()
    ))
    .with_default(false)
    .prompt()?;

    if !confirm {
        info!("Aborting...");
        return Ok(());
    }

    let task = api::Task::SetBiosPassword { current_secret };
    let id = api::create_task(&url, secret_key, host.id, &task).await?;
    info!("Queued, waiting for {} to pick it up...", host.hostname);

    let status = wait_for_task(&url, secret_key, id).await?;
    match status.state {
        api::TaskState::Pending | api::TaskState::InProgress => {
            info!(
                "{} is not done yet (last seen {}). The task stays in the queue. Afterwards `yeet artifact show` has the password as {}",
                host.hostname,
                api::time_diff(host.last_ping, jiff::Unit::Minute, 5.0, jiff::Unit::Second),
                api::BIOS_PASSWORD_ARTIFACT,
            );
            Ok(())
        }
        api::TaskState::Success => {
            info!("BIOS password changed on {}", host.hostname.green());
            show_password(&url, secret_key, host.id, api::BIOS_PASSWORD_ARTIFACT).await?;
            info!(
                "Active after the next reboot of {}. Keep the artifact {}, the next change needs it",
                host.hostname,
                api::BIOS_PASSWORD_ARTIFACT
            );
            Ok(())
        }
        // not "refused" like for set-password, one of the messages says the password was changed
        api::TaskState::Failure => Err(eyre!(
            "{}: {}",
            host.hostname,
            status.message.unwrap_or_default()
        )),
        api::TaskState::Defective => Err(eyre!(
            "{} got the task but never reported a result. Nobody knows if the BIOS password was changed, so don't just run it again. Reboot the host and compare its newest {} and {} artifacts first",
            host.hostname,
            api::BIOS_PASSWORD_PENDING_ARTIFACT,
            api::BIOS_PASSWORD_ARTIFACT
        )),
    }
}

/// The agent stores a new artifact for every password it sets, the one with the highest id is
/// the current one
#[expect(
    clippy::print_stdout,
    reason = "the password is the output of this command and must not end up in a log"
)]
async fn show_password(
    url: &url::Url,
    secret_key: &httpsig_hyper::prelude::SecretKey,
    host: api::HostID,
    artifact: &str,
) -> Result<()> {
    use color_eyre::eyre::eyre;

    let newest = api::list_artifacts(url, secret_key)
        .await?
        .into_iter()
        .filter(|candidate| candidate.host == host && candidate.name == artifact)
        .max_by_key(|candidate| candidate.id)
        .ok_or_else(|| eyre!("The host reported success but did not store {artifact}"))?;

    let password = api::get_artifact_by_id(url, secret_key, newest.id).await?;
    let password = String::from_utf8(password)?;

    println!("{password}");
    Ok(())
}
