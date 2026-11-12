//! Runs the one-shot tasks the server hands out with the poll

use httpsig_hyper::prelude::SecretKey;
use tracing::warn;
use url::Url;

/// Run one task and report how it went.
/// Nothing in here can stop the agent loop. A task that fails is reported as a Failure,
/// and a report that doesn't reach the server is only logged
#[tracing::instrument(skip(key))]
pub async fn run_task(url: &Url, key: &SecretKey, assigned: &api::AssignedTask) {
    let report = execute(&assigned.task);
    if let Err(err) = api::report_task(url, key, assigned.id, report).await {
        warn!("Could not report task {}: {err}", assigned.id);
    }
}

/// Can't fail, whatever happens ends up in the report
fn execute(task: &api::Task) -> api::TaskReport {
    let result: Result<(), String> = match task {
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
