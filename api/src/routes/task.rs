use owo_colors::OwoColorize as _;
use serde::{Deserialize, Serialize};

use crate::{HostID, request};

crate::db_id!(TaskID);

/// One-shot thing the agent of a host should do.
///
/// Tasks are not secret. They are stored and sent as plain json,
/// so never put a password or a key in here
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
// `other` needs the tag. without it a newer task that has fields is a parse error on an
// older agent instead of Unknown
#[serde(tag = "type")]
pub enum Task {
    /// Give a local user a new random password via accounts-daemon.
    /// The agent makes up the password and stores it as an artifact, see `password_artifact_name`
    SetPassword { username: String },
    /// Give a Lenovo machine a new random BIOS supervisor password.
    /// The agent makes up the password and stores it as an artifact, see `BIOS_PASSWORD_ARTIFACT`.
    /// `current_secret` is the name of a server secret that holds the current password, never
    /// the password itself. Without it the agent uses the password it stored the last time
    SetBiosPassword { current_secret: Option<String> },
    /// Task type this version doesn't know about. Agents report it as unsupported
    #[serde(other)]
    Unknown,
}

/// Name of the artifact an agent stores the generated password of a user in
#[must_use]
pub fn password_artifact_name(username: &str) -> String {
    format!("password-{username}")
}

/// Artifact with the BIOS password the firmware of a host accepted last.
/// The agent stores it after a change went through and reads it as the current one for the next
pub const BIOS_PASSWORD_ARTIFACT: &str = "bios-password";

/// Artifact with the BIOS password an agent is about to hand to the firmware. Stored before the
/// change, so the password is on the server even if everything after that goes wrong
pub const BIOS_PASSWORD_PENDING_ARTIFACT: &str = "bios-password-pending";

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
    /// The execution failed (with error message)
    Failure,
    /// The agent asked for a new task without reporting this one
    Defective,
}

impl std::fmt::Display for TaskState {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let colored = match self {
            TaskState::Pending => "Pending".blue().to_string(),
            TaskState::InProgress => "In progress".cyan().to_string(),
            TaskState::Success => "Success".green().to_string(),
            TaskState::Failure => "Failure".red().to_string(),
            TaskState::Defective => "Defective".purple().to_string(),
        };
        write!(f, "{colored}")
    }
}

/// How a task ended. The only two things an agent can report
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
pub enum TaskResult {
    Success,
    /// Human readable reason, it becomes the message of the task
    Failure(String),
}

#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
pub struct TaskStatus {
    pub id: TaskID,
    pub host: HostID,
    pub state: TaskState,
    pub message: Option<String>,
    pub creation_time: jiff::Timestamp,
    /// Last state modification
    pub last_state_change: jiff::Timestamp,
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
    report_task(task: TaskID, result: TaskResult),
    put("/system/reports/task/{task}") -> StatusCode,
    body: &result
);
