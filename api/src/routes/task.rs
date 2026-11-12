use owo_colors::OwoColorize as _;
use serde::{Deserialize, Serialize};

use crate::{HostID, request};

crate::db_id!(TaskID);

/// One-shot thing the agent of a host should do.
///
/// Tasks are not secret. They are stored and sent as plain json,
/// so never put a password or a key in here
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
#[serde(tag = "type")]
pub enum Task {
    /// Give a local user a new random password via accounts-daemon.
    /// The agent makes up the password and stores it as an artifact, see `password_artifact_name`
    SetPassword { username: String },
    /// Task type this version doesn't know about. Agents report it as unsupported
    #[serde(other)]
    Unknown,
}

/// Name of the artifact an agent stores the generated password of a user in
#[must_use]
pub fn password_artifact_name(username: &str) -> String {
    format!("password-{username}")
}

/// A task on its way to the agent. The id is what the agent puts in its report
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
pub struct AssignedTask {
    pub id: TaskID,
    pub task: Task,
}

#[derive(Serialize, Deserialize, Clone, Copy, Debug, PartialEq, Eq)]
#[cfg_attr(feature = "hazard", derive(sqlx::Type))]
pub enum TaskState {
    /// Queued, the agent did not get it yet
    Pending,
    /// Handed to the agent, no report yet
    InProgress,
    Success,
    Failure,
    /// Stopped by an admin. Nothing sets this yet
    Aborted,
    /// The agent got the task but never reported back
    Defective,
}

impl std::fmt::Display for TaskState {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let colored = match self {
            TaskState::Pending => "Pending".blue().to_string(),
            TaskState::InProgress => "In progress".cyan().to_string(),
            TaskState::Success => "Success".green().to_string(),
            TaskState::Failure => "Failure".red().to_string(),
            TaskState::Aborted => "Aborted".yellow().to_string(),
            TaskState::Defective => "Defective".purple().to_string(),
        };
        write!(f, "{colored}")
    }
}

/// How a task ended. The only two things an agent can report
#[derive(Serialize, Deserialize, Clone, Copy, Debug, PartialEq, Eq)]
pub enum TaskResult {
    Success,
    Failure,
}

impl From<TaskResult> for TaskState {
    #[inline]
    fn from(result: TaskResult) -> Self {
        match result {
            TaskResult::Success => Self::Success,
            TaskResult::Failure => Self::Failure,
        }
    }
}

#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
pub struct TaskReport {
    pub result: TaskResult,
    /// Human readable reason, mostly for failed tasks
    pub message: Option<String>,
}

#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
pub struct TaskStatus {
    pub id: TaskID,
    pub host: HostID,
    pub state: TaskState,
    pub message: Option<String>,
    pub creation_time: jiff::Timestamp,
    /// Time of the latest history row
    pub update_time: jiff::Timestamp,
}

request!(
    create_task(host: HostID, task: &Task),
    post("/task/create/{host}") -> TaskID,
    body: task
);

request!(
    task_status(task: TaskID),
    get("/task/{task}") -> TaskStatus
);

request!(
    report_task(task: TaskID, report: TaskReport),
    put("/system/reports/task/{task}") -> StatusCode,
    body: &report
);
