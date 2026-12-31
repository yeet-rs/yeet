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
    /// Lock or unlock a local user on a host, or change its password mode. Applied on the next agent poll
    SetUserMode,
}

pub async fn handle_command(args: HostArgs, config: &Config) -> Result<()> {
    match args.command {
        HostCommands::Remove => remove(config).await,
        HostCommands::Rename => rename(config).await,
        HostCommands::Tag => tag(config).await,
        HostCommands::RemoveTag => remove_tag(config).await,
        HostCommands::SetUserMode => set_user_mode(config).await,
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

// TODO: create a unified timeout and poll duration for global tasks
/// How long to wait for the agent before giving the prompt back
const TASK_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(90);
/// How often to ask the server whether the agent has reported back
const TASK_POLL: std::time::Duration = std::time::Duration::from_secs(3);

#[tracing::instrument(skip(config))]
async fn set_user_mode(config: &Config) -> Result<()> {
    use color_eyre::eyre::eyre;

    let url = common::get_server_url(config).await?;
    let secret_key = &ssh::key_by_url(&url)?;

    let hosts = api::list_hosts(&url, secret_key).await?;
    let host = inquire::Select::new("On which host?", hosts).prompt()?;

    // TODO: list users via osquery and query them
    let username = inquire::Text::new("Which user?").prompt()?;
    if username.is_empty() {
        return Err(eyre!("Username cannot be empty"));
    }

    let mode = inquire::Select::new(
        "What should the user be set to?",
        vec![
            // TODO: maybe use a derived vec of all variants
            api::UserMode::Locked,
            api::UserMode::Unlocked,
            api::UserMode::PasswordAtLogin,
            api::UserMode::NoPassword,
        ],
    )
    .prompt()?;

    // the agent ends all sessions of the user for everything but an unlock
    let logout = if mode == api::UserMode::Unlocked {
        ""
    } else {
        " The user gets logged out"
    };
    let confirm = inquire::Confirm::new(&format!(
        "Set {} on {} to {}?{logout}",
        username.bold(),
        host.hostname.bold(),
        mode.bold()
    ))
    .with_default(false)
    .prompt()?;

    if !confirm {
        info!("Aborting...");
        return Ok(());
    }

    let task = api::Task::SetUserMode { username, mode };
    let id = api::create_task(&url, secret_key, host.id, &task).await?;
    info!("Queued, waiting for {} to pick it up...", host.hostname);

    let start = tokio::time::Instant::now();
    loop {
        let status = api::task_status(&url, secret_key, id).await?;
        match status.state {
            api::TaskState::Pending | api::TaskState::InProgress
                if start.elapsed() >= TASK_TIMEOUT =>
            {
                info!(
                    "{} is not done yet (last seen {}). The task stays in the queue and runs on its next poll",
                    host.hostname,
                    api::time_diff(host.last_ping, jiff::Unit::Minute, 5.0, jiff::Unit::Second),
                );
                return Ok(());
            }
            api::TaskState::Pending | api::TaskState::InProgress => {
                tokio::time::sleep(TASK_POLL).await;
            }
            api::TaskState::Success => {
                info!("Done on {}", host.hostname.green());
                return Ok(());
            }
            api::TaskState::Failure => {
                return Err(eyre!(
                    "{} refused: {}",
                    host.hostname,
                    status.message.unwrap_or_default()
                ));
            }
            api::TaskState::Defective => {
                return Err(eyre!(
                    "{} got the task but never reported a result. Nobody knows if the user was changed, so run the command again",
                    host.hostname
                ));
            }
        }
    }
}
