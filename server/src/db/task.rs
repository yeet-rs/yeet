//! One-shot tasks the agent of a host runs.
//!
//! Tasks are not secret, they are stored as plain json. The state of a task is the newest
//! row in `host_task_history`. Rows are only ever added, same idea as the other history tables

use jiff_sqlx::ToSqlx as _;
use sqlx::{Acquire as _, types::Json};

error_set::error_set! {
    ReportTaskError := {
        #[display("Task does not exist")]
        NotFound,
        #[display("Task was not handed to the host yet")]
        NotStarted,
        SQLX(sqlx::Error),
    }
}

/// Max length of a message a host can report. nobody needs to read a novel
const MAX_MESSAGE_CHARS: usize = 1000;
/// Message of the Defective row
const NEVER_REPORTED: &str = "The agent got this task but never reported a result";

/// Add a row to the history of a task, this is how a task changes its state
async fn add_state(
    conn: &mut sqlx::SqliteConnection,
    task: api::TaskID,
    state: api::TaskState,
    message: Option<&str>,
) -> Result<(), sqlx::Error> {
    let now = jiff::Timestamp::now().to_sqlx();
    sqlx::query!(
        r#"
        INSERT INTO host_task_history (task_id, state, message, update_time)
        VALUES ($1, $2, $3, $4)"#,
        task,
        state,
        message,
        now
    )
    .execute(conn)
    .await?;
    Ok(())
}

/// Queue a task for a host. It starts out as Pending
pub async fn create_task(
    conn: &mut sqlx::SqliteConnection,
    host: api::HostID,
    created_by: api::UserID,
    task: &api::Task,
) -> Result<api::TaskID, sqlx::Error> {
    let now = jiff::Timestamp::now().to_sqlx();
    let task = Json(task);

    let mut tx = conn.begin().await?;

    let id = sqlx::query_scalar!(
        r#"
        INSERT INTO host_tasks (host_id, created_by, task, creation_time)
        VALUES ($1, $2, $3, $4)
        RETURNING id AS "id!: api::TaskID""#,
        host,
        created_by,
        task,
        now
    )
    .fetch_one(&mut *tx)
    .await?;

    add_state(&mut tx, id, api::TaskState::Pending, None).await?;

    tx.commit().await?;
    Ok(id)
}

/// True if a task is waiting to be handed to the host
pub async fn has_pending_task(
    conn: &mut sqlx::SqliteConnection,
    host: api::HostID,
) -> Result<bool, sqlx::Error> {
    let pending = api::TaskState::Pending;
    sqlx::query_scalar!(
        r#"
        SELECT EXISTS (
            SELECT 1 FROM host_tasks t
            WHERE t.host_id = $1
              AND (SELECT h.state FROM host_task_history h
                   WHERE h.task_id = t.id
                   ORDER BY h.id DESC
                   LIMIT 1) = $2
        ) AS "pending!: bool""#,
        host,
        pending
    )
    .fetch_one(conn)
    .await
}

/// An agent that asks for work again is done with whatever it got before.
/// So tasks of the host that are still in progress were never reported and become defective
pub async fn mark_defective(
    conn: &mut sqlx::SqliteConnection,
    host: api::HostID,
) -> Result<(), sqlx::Error> {
    let in_progress = api::TaskState::InProgress;
    let defective = api::TaskState::Defective;
    let now = jiff::Timestamp::now().to_sqlx();
    sqlx::query!(
        r#"
        INSERT INTO host_task_history (task_id, state, message, update_time)
        SELECT t.id, $3, $4, $5
        FROM host_tasks t
        WHERE t.host_id = $1
          AND (SELECT h.state FROM host_task_history h
               WHERE h.task_id = t.id
               ORDER BY h.id DESC
               LIMIT 1) = $2"#,
        host,
        in_progress,
        defective,
        NEVER_REPORTED,
        now
    )
    .execute(conn)
    .await?;
    Ok(())
}

/// Take the oldest pending task of a host out of the queue and mark it as in progress.
/// Filtering by host is the access control here, a host only ever gets its own tasks
pub async fn next_task(
    conn: &mut sqlx::SqliteConnection,
    host: api::HostID,
) -> Result<Option<api::AssignedTask>, sqlx::Error> {
    let pending = api::TaskState::Pending;

    let mut tx = conn.begin().await?;

    // ids only grow, so the smallest id is the task that waits the longest
    let row = sqlx::query!(
        r#"
        SELECT t.id AS "id: api::TaskID", t.task
        FROM host_tasks t
        WHERE t.host_id = $1
          AND (SELECT h.state FROM host_task_history h
               WHERE h.task_id = t.id
               ORDER BY h.id DESC
               LIMIT 1) = $2
        ORDER BY t.id
        LIMIT 1"#,
        host,
        pending
    )
    .fetch_optional(&mut *tx)
    .await?;

    let Some(row) = row else {
        return Ok(None);
    };

    let task = match serde_json::from_str::<api::Task>(&row.task) {
        Ok(task) => task,
        // should never happen. but a task nobody can read would sit at the front of the
        // queue forever, so it fails right here and the next poll gets the task after it
        Err(err) => {
            let message = format!("The stored task can not be read: {err}");
            add_state(&mut tx, row.id, api::TaskState::Failure, Some(&message)).await?;
            tx.commit().await?;
            return Ok(None);
        }
    };

    add_state(&mut tx, row.id, api::TaskState::InProgress, None).await?;

    tx.commit().await?;
    Ok(Some(api::AssignedTask { id: row.id, task }))
}

/// Store the result a host reports for one of its tasks
pub async fn report_task(
    conn: &mut sqlx::SqliteConnection,
    host: api::HostID,
    task: api::TaskID,
    report: api::TaskReport,
) -> Result<(), ReportTaskError> {
    let mut tx = conn.begin().await?;

    let row = sqlx::query!(
        r#"
        SELECT
            t.host_id AS "host_id: api::HostID",
            (SELECT h.state FROM host_task_history h
             WHERE h.task_id = t.id
             ORDER BY h.id DESC
             LIMIT 1) AS "state!: api::TaskState"
        FROM host_tasks t
        WHERE t.id = $1"#,
        task
    )
    .fetch_optional(&mut *tx)
    .await?;

    // same error for "does not exist" and "belongs to another host" so nobody can probe for ids
    let Some(row) = row.filter(|row| row.host_id == host) else {
        return Err(ReportTaskError::NotFound);
    };

    match row.state {
        api::TaskState::InProgress => {}
        // the host never got this task, so there is nothing it could report
        api::TaskState::Pending => return Err(ReportTaskError::NotStarted),
        // already finished. reporting again is fine but we don't store it
        api::TaskState::Success
        | api::TaskState::Failure
        | api::TaskState::Aborted
        | api::TaskState::Defective => return Ok(()),
    }

    let message = report
        .message
        .map(|message| message.chars().take(MAX_MESSAGE_CHARS).collect::<String>());
    add_state(&mut tx, task, report.result.into(), message.as_deref()).await?;

    tx.commit().await?;
    Ok(())
}

/// Host a task belongs to, needed for the tag check
pub async fn task_host(
    conn: &mut sqlx::SqliteConnection,
    task: api::TaskID,
) -> Result<Option<api::HostID>, sqlx::Error> {
    sqlx::query_scalar!(
        r#"
        SELECT host_id AS "host_id: api::HostID" FROM host_tasks
        WHERE id = $1"#,
        task
    )
    .fetch_optional(conn)
    .await
}

pub async fn task_status(
    conn: &mut sqlx::SqliteConnection,
    task: api::TaskID,
) -> Result<Option<api::TaskStatus>, sqlx::Error> {
    let row = sqlx::query!(
        r#"
        SELECT
            t.id AS "id: api::TaskID",
            t.host_id AS "host_id: api::HostID",
            t.creation_time AS "creation_time: jiff_sqlx::Timestamp",
            h.state AS "state: api::TaskState",
            h.message,
            h.update_time AS "update_time: jiff_sqlx::Timestamp"
        FROM host_tasks t
        JOIN host_task_history h ON h.id = (
            SELECT id FROM host_task_history
            WHERE task_id = t.id
            ORDER BY id DESC
            LIMIT 1
        )
        WHERE t.id = $1"#,
        task
    )
    .fetch_optional(conn)
    .await?;

    Ok(row.map(|row| api::TaskStatus {
        id: row.id,
        host: row.host_id,
        state: row.state,
        message: row.message,
        creation_time: row.creation_time.to_jiff(),
        update_time: row.update_time.to_jiff(),
    }))
}

#[cfg(test)]
mod test_task {
    use ed25519_dalek::{SigningKey, VerifyingKey};
    use jiff_sqlx::ToSqlx as _;

    use crate::db::{self, task::ReportTaskError};

    struct Setup {
        conn: sqlx::pool::PoolConnection<sqlx::Sqlite>,
        host: api::HostID,
        user: api::UserID,
    }

    async fn setup(pool: sqlx::SqlitePool) -> Setup {
        let mut conn = crate::sql_conn(pool).await;
        let host = db::hosts::add_host(&mut conn, VerifyingKey::default(), "host".into())
            .await
            .unwrap();
        let user = db::user::create_user(
            &mut conn,
            "admin".into(),
            SigningKey::from_bytes(&[1; 32]).verifying_key(),
            "admin".into(),
            api::AuthLevel::Admin,
            true,
        )
        .await
        .unwrap();
        Setup { conn, host, user }
    }

    /// Queue a task. There is no real task type yet and the queue never looks inside a
    /// task anyway, so Unknown does the job
    async fn queue(
        conn: &mut sqlx::SqliteConnection,
        host: api::HostID,
        user: api::UserID,
    ) -> api::TaskID {
        db::task::create_task(conn, host, user, &api::Task::Unknown)
            .await
            .unwrap()
    }

    /// What `next_task` returns for a task made by `queue`
    fn unknown(id: api::TaskID) -> api::AssignedTask {
        api::AssignedTask {
            id,
            task: api::Task::Unknown,
        }
    }

    fn report(result: api::TaskResult, message: Option<&str>) -> api::TaskReport {
        api::TaskReport {
            result,
            message: message.map(ToOwned::to_owned),
        }
    }

    fn success() -> api::TaskReport {
        report(api::TaskResult::Success, None)
    }

    async fn status(conn: &mut sqlx::SqliteConnection, task: api::TaskID) -> api::TaskStatus {
        db::task::task_status(conn, task).await.unwrap().unwrap()
    }

    /// Number of rows in the status history of a task
    async fn history_rows(conn: &mut sqlx::SqliteConnection, task: api::TaskID) -> i64 {
        sqlx::query_scalar!(
            r#"SELECT COUNT(*) AS "count!: i64" FROM host_task_history WHERE task_id = $1"#,
            task
        )
        .fetch_one(conn)
        .await
        .unwrap()
    }

    /// The normal life of a task: pending, in progress, success
    #[sqlx::test]
    async fn lifecycle(pool: sqlx::SqlitePool) {
        let Setup {
            mut conn,
            host,
            user,
        } = setup(pool).await;
        let task = queue(&mut conn, host, user).await;

        let queued = status(&mut conn, task).await;
        assert_eq!(queued.state, api::TaskState::Pending);
        assert_eq!(queued.host, host);
        assert!(db::task::has_pending_task(&mut conn, host).await.unwrap());

        let next = db::task::next_task(&mut conn, host).await.unwrap();
        assert_eq!(next, Some(unknown(task)));
        assert_eq!(
            status(&mut conn, task).await.state,
            api::TaskState::InProgress
        );
        // a task is handed out exactly once
        assert!(!db::task::has_pending_task(&mut conn, host).await.unwrap());
        assert_eq!(db::task::next_task(&mut conn, host).await.unwrap(), None);

        db::task::report_task(&mut conn, host, task, success())
            .await
            .unwrap();
        assert_eq!(status(&mut conn, task).await.state, api::TaskState::Success);
        assert_eq!(history_rows(&mut conn, task).await, 3);
    }

    /// One task per call, oldest first
    #[sqlx::test]
    async fn oldest_first(pool: sqlx::SqlitePool) {
        let Setup {
            mut conn,
            host,
            user,
        } = setup(pool).await;
        let first = queue(&mut conn, host, user).await;
        let second = queue(&mut conn, host, user).await;

        let next = db::task::next_task(&mut conn, host).await.unwrap();
        assert_eq!(next.map(|next| next.id), Some(first));
        assert_eq!(
            status(&mut conn, second).await.state,
            api::TaskState::Pending
        );

        let next = db::task::next_task(&mut conn, host).await.unwrap();
        assert_eq!(next.map(|next| next.id), Some(second));
    }

    /// Hosts can't get or report tasks of other hosts
    #[sqlx::test]
    async fn host_isolation(pool: sqlx::SqlitePool) {
        let Setup {
            mut conn,
            host,
            user,
        } = setup(pool).await;
        let task = queue(&mut conn, host, user).await;
        let other = db::hosts::add_host(
            &mut conn,
            SigningKey::from_bytes(&[2; 32]).verifying_key(),
            "other".into(),
        )
        .await
        .unwrap();

        assert!(!db::task::has_pending_task(&mut conn, other).await.unwrap());
        assert_eq!(db::task::next_task(&mut conn, other).await.unwrap(), None);

        // hand it out so a report would be accepted from the right host
        db::task::next_task(&mut conn, host).await.unwrap();
        db::task::mark_defective(&mut conn, other).await.unwrap();
        let result = db::task::report_task(&mut conn, other, task, success()).await;
        assert!(matches!(result, Err(ReportTaskError::NotFound)));
        // same error as for a task that does not exist at all
        let missing = api::TaskID::new(9999);
        let result = db::task::report_task(&mut conn, host, missing, success()).await;
        assert!(matches!(result, Err(ReportTaskError::NotFound)));

        // the other host changed nothing
        assert_eq!(
            status(&mut conn, task).await.state,
            api::TaskState::InProgress
        );
    }

    /// A task the agent got but never reported ends up Defective
    #[sqlx::test]
    async fn defective(pool: sqlx::SqlitePool) {
        let Setup {
            mut conn,
            host,
            user,
        } = setup(pool).await;
        let lost = queue(&mut conn, host, user).await;
        let waiting = queue(&mut conn, host, user).await;

        // nothing was handed out yet, so nothing can be lost
        db::task::mark_defective(&mut conn, host).await.unwrap();
        assert_eq!(status(&mut conn, lost).await.state, api::TaskState::Pending);

        db::task::next_task(&mut conn, host).await.unwrap();
        db::task::mark_defective(&mut conn, host).await.unwrap();

        let lost_status = status(&mut conn, lost).await;
        assert_eq!(lost_status.state, api::TaskState::Defective);
        assert_eq!(lost_status.message.as_deref(), Some(super::NEVER_REPORTED));
        // tasks that were not handed out are left alone
        assert_eq!(
            status(&mut conn, waiting).await.state,
            api::TaskState::Pending
        );

        // a report that shows up after all doesn't bring it back
        db::task::report_task(&mut conn, host, lost, success())
            .await
            .unwrap();
        assert_eq!(
            status(&mut conn, lost).await.state,
            api::TaskState::Defective
        );

        // and marking again doesn't add more rows
        db::task::mark_defective(&mut conn, host).await.unwrap();
        assert_eq!(history_rows(&mut conn, lost).await, 3);
    }

    /// Only a task that was handed out takes a report, and only the first one
    #[sqlx::test]
    async fn report_rules(pool: sqlx::SqlitePool) {
        let Setup {
            mut conn,
            host,
            user,
        } = setup(pool).await;
        let task = queue(&mut conn, host, user).await;

        let result = db::task::report_task(&mut conn, host, task, success()).await;
        assert!(matches!(result, Err(ReportTaskError::NotStarted)));
        assert_eq!(history_rows(&mut conn, task).await, 1);

        db::task::next_task(&mut conn, host).await.unwrap();
        let failure = report(api::TaskResult::Failure, Some(&"x".repeat(5000)));
        db::task::report_task(&mut conn, host, task, failure)
            .await
            .unwrap();
        // a late, different report does not overwrite the first one
        db::task::report_task(&mut conn, host, task, success())
            .await
            .unwrap();

        let reported = status(&mut conn, task).await;
        assert_eq!(reported.state, api::TaskState::Failure);
        // long messages are cut off
        assert_eq!(
            reported.message.map(|message| message.chars().count()),
            Some(super::MAX_MESSAGE_CHARS)
        );
        // Pending + InProgress + one Failure
        assert_eq!(history_rows(&mut conn, task).await, 3);
    }

    /// A row that is not a task fails instead of blocking the queue
    #[sqlx::test]
    async fn unreadable_task(pool: sqlx::SqlitePool) {
        let Setup {
            mut conn,
            host,
            user,
        } = setup(pool).await;

        // create_task can't produce this, so write the row by hand
        let now = jiff::Timestamp::now().to_sqlx();
        let broken = sqlx::query_scalar!(
            r#"
            INSERT INTO host_tasks (host_id, created_by, task, creation_time)
            VALUES ($1, $2, 'not json', $3)
            RETURNING id AS "id!: api::TaskID""#,
            host,
            user,
            now
        )
        .fetch_one(&mut *conn)
        .await
        .unwrap();
        super::add_state(&mut conn, broken, api::TaskState::Pending, None)
            .await
            .unwrap();
        let good = queue(&mut conn, host, user).await;

        assert_eq!(db::task::next_task(&mut conn, host).await.unwrap(), None);
        let broken_status = status(&mut conn, broken).await;
        assert_eq!(broken_status.state, api::TaskState::Failure);
        assert!(
            broken_status
                .message
                .unwrap()
                .starts_with("The stored task can not be read")
        );

        // the task behind it is next
        let next = db::task::next_task(&mut conn, host).await.unwrap();
        assert_eq!(next, Some(unknown(good)));
    }
}
