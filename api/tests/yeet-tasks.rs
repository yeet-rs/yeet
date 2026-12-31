use std::{collections::HashMap, str::FromStr as _};

use ed25519_dalek::SigningKey;
use httpsig_hyper::prelude::{AlgorithmName, SecretKey};
use yeet_api as api;

/// Register a host through the real enrollment flow and return its key and id
#[expect(
    clippy::unwrap_used,
    reason = "test helper: a failed setup should panic"
)]
async fn enroll(
    url: &url::Url,
    admin: &SecretKey,
    seed: u8,
    hostname: &str,
) -> (SecretKey, api::HostID) {
    let signing = SigningKey::from_bytes(&[seed; 32]);
    let key = SecretKey::from_bytes(&AlgorithmName::Ed25519, &[seed; 32]).unwrap();

    let code = api::add_verification_attempt(
        url,
        &key,
        api::VerificationAttempt {
            key: signing.verifying_key(),
            nixos_facter: None,
        },
    )
    .await
    .unwrap();
    api::accept_attempt(url, admin, code as u32, hostname)
        .await
        .unwrap();

    let id = api::list_hosts(url, admin)
        .await
        .unwrap()
        .into_iter()
        .find(|host| host.hostname == hostname)
        .unwrap()
        .id;
    (key, id)
}

/// HTTP status of a failed request
#[expect(
    clippy::panic,
    clippy::rest_pattern_accessible_field,
    clippy::wildcard_enum_match_arm,
    reason = "test helper: anything but a server error means the test setup is broken"
)]
fn status_code(err: api::ResponseError) -> http::StatusCode {
    match err {
        api::ResponseError::ServerError { code, .. } => code,
        other => panic!("expected a server error, got {other}"),
    }
}

/// Put a task into the queue behind the back of the server.
/// `create_task` refuses the unknown type, so write the two rows by hand
#[expect(
    clippy::unwrap_used,
    reason = "test helper: a failed setup should panic"
)]
async fn queue_unknown(pool: &sqlx::SqlitePool, host: api::HostID) -> api::TaskID {
    let now = jiff::Timestamp::now().to_string();
    let task: api::TaskID = sqlx::query_scalar(
        "INSERT INTO host_tasks (host_id, task, creation_time) VALUES ($1, $2, $3) RETURNING id",
    )
    .bind(host)
    .bind(r#"{"type":"Unknown"}"#)
    .bind(&now)
    .fetch_one(pool)
    .await
    .unwrap();
    sqlx::query(
        "INSERT INTO host_task_history (task_id, state, update_time) VALUES ($1, 'Pending', $2)",
    )
    .bind(task)
    .bind(&now)
    .execute(pool)
    .await
    .unwrap();
    task
}

/// What a host does on every poll. Only the agent loop sets `fetch_tasks`
#[expect(
    clippy::unwrap_used,
    reason = "test helper: a failed setup should panic"
)]
async fn check(
    url: &url::Url,
    host: &SecretKey,
    store_path: &str,
    fetch_tasks: bool,
) -> api::AgentAction {
    api::check_system(
        url,
        host,
        api::VersionRequest {
            store_path: store_path.to_owned(),
            fetch_tasks,
        },
    )
    .await
    .unwrap()
}

/// Publish a version for host-a, like `yeet publish` does
#[expect(
    clippy::unwrap_used,
    reason = "test helper: a failed setup should panic"
)]
async fn publish(url: &url::Url, admin: &SecretKey, store_path: &str) {
    api::update_hosts(
        url,
        admin,
        api::HostUpdateRequest {
            hosts: HashMap::from([("host-a".into(), store_path.into())]),
            public_key: "mypublickey".into(),
            substitutor: "mycache".into(),
            priority: api::UpdatePriority::Normal,
        },
    )
    .await
    .unwrap();
}

/// The action a host gets for a task made by `queue_unknown`
fn run_unknown(id: api::TaskID) -> api::AgentAction {
    api::AgentAction::RunTask(api::AssignedTask {
        id,
        task: api::Task::Unknown,
    })
}

fn switch_to(store_path: &str, priority: api::UpdatePriority) -> api::AgentAction {
    api::AgentAction::SwitchTo(api::RemoteStorePath {
        public_key: "mypublickey".into(),
        store_path: store_path.into(),
        substitutor: "mycache".into(),
        priority,
    })
}

#[sqlx::test]
#[expect(
    clippy::tests_outside_test_module,
    reason = "integration tests are their own crate"
)]
async fn tasks_e2e(pool: sqlx::SqlitePool) {
    let _handle = yeetd::launch(yeetd::Config {
        addr: "[::1]:4340".parse().unwrap(),
        pool: pool.clone(),
        age_key: age::x25519::Identity::generate(),
        tls: None,
        splunk: None,
        osquery_packs: indexmap::IndexMap::default(),
    })
    .await;
    let url = url::Url::from_str("http://localhost:4340").unwrap();

    // bootstrap, the first user can be created without credentials
    let admin = SecretKey::from_bytes(&AlgorithmName::Ed25519, &[4; 32]).unwrap();
    api::create_user(
        &url,
        &admin,
        api::CreateUser {
            key: SigningKey::from_bytes(&[4; 32]).verifying_key(),
            level: api::AuthLevel::Admin,
            username: "admin".into(),
            all_tag: true,
        },
    )
    .await
    .unwrap();

    let (host_a, host_a_id) = enroll(&url, &admin, 3, "host-a").await;
    let (host_b, host_b_id) = enroll(&url, &admin, 5, "host-b").await;

    // === task types the server doesn't know are rejected right away
    let err = api::create_task(&url, &admin, host_a_id, &api::Task::Unknown)
        .await
        .unwrap_err();
    assert_eq!(status_code(err), http::StatusCode::BAD_REQUEST);

    // === authorization
    // a host that doesn't exist is a host the admin has no access to
    let nowhere = api::HostID::new(9999);
    let err = api::create_task(&url, &admin, nowhere, &api::Task::Unknown)
        .await
        .unwrap_err();
    assert_eq!(status_code(err), http::StatusCode::FORBIDDEN);

    // a host must not create tasks
    let err = api::create_task(&url, &host_a, host_a_id, &api::Task::Unknown)
        .await
        .unwrap_err();
    assert_eq!(status_code(err), http::StatusCode::FORBIDDEN);

    // a leaked CI key (Build) must not be able to queue anything
    api::create_user(
        &url,
        &admin,
        api::CreateUser {
            key: SigningKey::from_bytes(&[6; 32]).verifying_key(),
            level: api::AuthLevel::Build,
            username: "ci".into(),
            all_tag: true,
        },
    )
    .await
    .unwrap();
    let build = SecretKey::from_bytes(&AlgorithmName::Ed25519, &[6; 32]).unwrap();
    let err = api::create_task(&url, &build, host_a_id, &api::Task::Unknown)
        .await
        .unwrap_err();
    assert_eq!(status_code(err), http::StatusCode::FORBIDDEN);

    // === tasks that don't exist. TaskID::new needs the hazard feature which we
    // get for free through the yeetd dev dependency
    let missing = api::TaskID::new(9999);
    let err = api::task_status(&url, &admin, missing).await.unwrap_err();
    assert_eq!(status_code(err), http::StatusCode::NOT_FOUND);
    let err = api::report_task(&url, &host_a, missing, api::TaskResult::Success)
        .await
        .unwrap_err();
    assert_eq!(status_code(err), http::StatusCode::NOT_FOUND);

    // === nothing queued, nothing to do
    assert_eq!(
        check(&url, &host_a, "v1", true).await,
        api::AgentAction::Nothing
    );

    // === a queued task waits for the agent loop
    let task = queue_unknown(&pool, host_a_id).await;
    let status = api::task_status(&url, &admin, task).await.unwrap();
    assert_eq!(status.state, api::TaskState::Pending);
    assert_eq!(status.host, host_a_id);

    // the host can't report a task it never got
    let err = api::report_task(&url, &host_a, task, api::TaskResult::Success)
        .await
        .unwrap_err();
    assert_eq!(status_code(err), http::StatusCode::CONFLICT);

    // `yeet status` also calls check. it doesn't ask for tasks, so it doesn't get one
    assert_eq!(
        check(&url, &host_a, "v1", false).await,
        api::AgentAction::Nothing
    );
    // and another host never sees it
    assert_eq!(
        check(&url, &host_b, "v1", true).await,
        api::AgentAction::Nothing
    );
    let status = api::task_status(&url, &admin, task).await.unwrap();
    assert_eq!(status.state, api::TaskState::Pending);

    // === a task goes before an update
    publish(&url, &admin, "v2").await;
    // whoever doesn't ask for tasks just sees the update, the task stays where it is
    assert_eq!(
        check(&url, &host_a, "v1", false).await,
        switch_to("v2", api::UpdatePriority::Normal)
    );
    let status = api::task_status(&url, &admin, task).await.unwrap();
    assert_eq!(status.state, api::TaskState::Pending);

    // the agent loop gets the task first
    assert_eq!(check(&url, &host_a, "v1", true).await, run_unknown(task));
    let status = api::task_status(&url, &admin, task).await.unwrap();
    assert_eq!(status.state, api::TaskState::InProgress);

    // only the host that owns the task can report it
    let err = api::report_task(&url, &host_b, task, api::TaskResult::Success)
        .await
        .unwrap_err();
    assert_eq!(status_code(err), http::StatusCode::NOT_FOUND);
    // an admin is not a host
    let err = api::report_task(&url, &admin, task, api::TaskResult::Success)
        .await
        .unwrap_err();
    assert_eq!(status_code(err), http::StatusCode::FORBIDDEN);

    // === the report reaches the admin
    let failure = api::TaskResult::Failure("Unsupported task type".to_owned());
    api::report_task(&url, &host_a, task, failure)
        .await
        .unwrap();
    let status = api::task_status(&url, &admin, task).await.unwrap();
    assert_eq!(status.state, api::TaskState::Failure);
    assert_eq!(status.message.as_deref(), Some("Unsupported task type"));

    // reporting again is accepted, the newest report is the one that counts
    api::report_task(&url, &host_a, task, api::TaskResult::Success)
        .await
        .unwrap();
    let status = api::task_status(&url, &admin, task).await.unwrap();
    assert_eq!(status.state, api::TaskState::Success);

    // === the task is done, now the update comes through
    assert_eq!(
        check(&url, &host_a, "v1", true).await,
        switch_to("v2", api::UpdatePriority::Normal)
    );

    // === a task the host got but never reported
    let lost = queue_unknown(&pool, host_a_id).await;
    assert_eq!(check(&url, &host_a, "v2", true).await, run_unknown(lost));
    // a status check in between doesn't count as "the agent is done"
    assert_eq!(
        check(&url, &host_a, "v2", false).await,
        api::AgentAction::Nothing
    );
    let status = api::task_status(&url, &admin, lost).await.unwrap();
    assert_eq!(status.state, api::TaskState::InProgress);
    // the next poll of the agent loop does
    assert_eq!(
        check(&url, &host_a, "v2", true).await,
        api::AgentAction::Nothing
    );
    let status = api::task_status(&url, &admin, lost).await.unwrap();
    assert_eq!(status.state, api::TaskState::Defective);

    // === set-password from start to end, with the calls the cli and the agent make
    let set_password = api::Task::SetPassword {
        username: "alice".into(),
    };
    let id = api::create_task(&url, &admin, host_a_id, &set_password)
        .await
        .unwrap();
    assert_eq!(
        check(&url, &host_a, "v2", true).await,
        api::AgentAction::RunTask(api::AssignedTask {
            id,
            task: set_password,
        })
    );

    // the agent stores the password before it sets it. an older one is still around,
    // and host-b has an alice too
    let name = api::password_artifact_name("alice");
    api::store_artifact(&url, &host_a, &name, b"old-words")
        .await
        .unwrap();
    api::store_artifact(&url, &host_b, &name, b"other-host")
        .await
        .unwrap();
    api::store_artifact(&url, &host_a, &name, b"new-words")
        .await
        .unwrap();
    api::report_task(&url, &host_a, id, api::TaskResult::Success)
        .await
        .unwrap();
    let status = api::task_status(&url, &admin, id).await.unwrap();
    assert_eq!(status.state, api::TaskState::Success);

    // the admin reads the newest artifact of that name on that host
    let newest = api::list_artifacts(&url, &admin)
        .await
        .unwrap()
        .into_iter()
        .filter(|artifact| artifact.host == host_a_id && artifact.name == name)
        .max_by_key(|artifact| artifact.id)
        .unwrap();
    let password = api::get_artifact_by_id(&url, &admin, newest.id)
        .await
        .unwrap();
    assert_eq!(password, b"new-words");

    // === set-bios-password, same idea. no firmware in here so this is the server side of it
    let set_bios_password = api::Task::SetBiosPassword {
        current_secret: Some("bios-initial".into()),
    };
    let id = api::create_task(&url, &admin, host_a_id, &set_bios_password)
        .await
        .unwrap();
    // the name of the secret arrives at the agent the way the admin sent it
    assert_eq!(
        check(&url, &host_a, "v2", true).await,
        api::AgentAction::RunTask(api::AssignedTask {
            id,
            task: set_bios_password,
        })
    );

    // nothing recorded yet, that is what the agent sees on the very first run
    let pending = api::BIOS_PASSWORD_PENDING_ARTIFACT;
    let recorded = api::BIOS_PASSWORD_ARTIFACT;
    assert_eq!(
        api::get_artifact_by_name(&url, &host_a, recorded.to_owned())
            .await
            .unwrap(),
        None
    );

    // an older change is still around and host-b has a bios password too
    for (host, password) in [
        (&host_a, b"old-letters"),
        (&host_b, b"other-host!"),
        (&host_a, b"new-letters"),
    ] {
        // first pending, then the firmware is asked, then recorded
        api::store_artifact(&url, host, pending, password)
            .await
            .unwrap();
        api::store_artifact(&url, host, recorded, password)
            .await
            .unwrap();
    }
    // the next run of the agent starts with these two and they have to be the same
    for name in [pending, recorded] {
        assert_eq!(
            api::get_artifact_by_name(&url, &host_a, name.to_owned())
                .await
                .unwrap()
                .as_deref(),
            Some(b"new-letters".as_slice())
        );
    }

    api::report_task(&url, &host_a, id, api::TaskResult::Success)
        .await
        .unwrap();
    let status = api::task_status(&url, &admin, id).await.unwrap();
    assert_eq!(status.state, api::TaskState::Success);

    // and this is what the cli prints
    let newest = api::list_artifacts(&url, &admin)
        .await
        .unwrap()
        .into_iter()
        .filter(|artifact| artifact.host == host_a_id && artifact.name == recorded)
        .max_by_key(|artifact| artifact.id)
        .unwrap();
    let password = api::get_artifact_by_id(&url, &admin, newest.id)
        .await
        .unwrap();
    assert_eq!(password, b"new-letters");

    // === tasks don't care about the provision state
    // host-b never got an update, so it is still NotSet
    let fresh = queue_unknown(&pool, host_b_id).await;
    assert_eq!(check(&url, &host_b, "v1", true).await, run_unknown(fresh));
    // and a detached host still gets its tasks, but only when it asks for them
    api::detach_self(&url, &host_b).await.unwrap();
    let detached = queue_unknown(&pool, host_b_id).await;
    assert_eq!(
        check(&url, &host_b, "v1", false).await,
        api::AgentAction::Detach
    );
    assert_eq!(
        check(&url, &host_b, "v1", true).await,
        run_unknown(detached)
    );
}
