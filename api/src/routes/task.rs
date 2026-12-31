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
    /// Lock or unlock a local user, or change how its password works. The agent does it
    /// through accounts-daemon
    SetUserMode { username: String, mode: UserMode },
    /// Task type this version doesn't know about. Agents report it as unsupported
    #[serde(other)]
    Unknown,
}

/// What `Task::SetUserMode` does to the user
#[derive(Serialize, Deserialize, Clone, Copy, Debug, PartialEq, Eq)]
pub enum UserMode {
    /// The user can not log in anymore and is logged out
    Locked,
    Unlocked,
    /// The password is removed and the user is logged out. A new one has to be picked at
    /// the next login
    PasswordAtLogin,
    /// The password is removed and the user is logged out, the next login needs none
    NoPassword,
}

impl std::fmt::Display for UserMode {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            Self::Locked => "Locked",
            Self::Unlocked => "Unlocked",
            Self::PasswordAtLogin => "New password at next login",
            Self::NoPassword => "No password",
        })
    }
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
