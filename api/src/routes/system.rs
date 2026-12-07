use serde::{Deserialize, Serialize};

use crate::{AssignedTask, StorePath, request};

// Action the server want the client to take

#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
pub enum AgentAction {
    Nothing,
    Detach,
    SwitchTo(RemoteStorePath),
    /// Run this task and report the result. Only sent to callers that set `accepts_tasks`
    RunTask(AssignedTask),
}

impl Default for AgentAction {
    #[inline]
    fn default() -> Self {
        Self::Nothing
    }
}

#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
pub struct VersionRequest {
    pub store_path: StorePath,
    /// The caller will run a task if it gets one. Only the poll loop of the agent sets this.
    /// Everything else that calls check (yeet status, yeet update) just wants to know the
    /// update state and must not take a task out of the queue. Old agents don't send it
    #[serde(default)]
    pub accepts_tasks: bool,
}

#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq, Hash)]
/// Represents a Version
/// Each Version can have its own nix cache
pub struct RemoteStorePath {
    /// The public key the cache uses to sign the store path
    pub public_key: String,
    /// The store path to fetch from the nix cache
    pub store_path: StorePath,
    /// The substitutor (nix cache) to fetch the store path from
    pub substitutor: String,
    /// Normal updates are installed manually if the host is in attended mode
    /// In unattended mode, `Normal` updates are installed without interaction
    #[serde(default)]
    pub priority: UpdatePriority,
}

#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq, Hash, Default)]
#[non_exhaustive]
#[cfg_attr(feature = "hazard", derive(sqlx::Type))]
pub enum UpdatePriority {
    #[default]
    Normal,
    Emergency,
}

request! (
    detach_self(),
    put("/system/self/detach") -> StatusCode
);

request! (
    attach_self(),
    put("/system/self/attach") -> StatusCode
);

request! (
    check_system(version: VersionRequest),
    post("/system/check") -> AgentAction,
    body: &version
);
