-- === Users

-- Create "keys" table
CREATE TABLE keys(
    id              INTEGER PRIMARY KEY NOT NULL,
    keyid           TEXT    NOT NULL UNIQUE,
    verifying_key   BLOB    NOT NULL UNIQUE);

-- Create "users" table
CREATE TABLE users(
    id              INTEGER PRIMARY KEY NOT NULL,
    key_id          INTEGER NOT NULL REFERENCES keys(id) ON DELETE CASCADE,
    level           TEXT    NOT NULL,
    username        TEXT    NOT NULL DEFAULT 'name not set',
    all_tag         INTEGER NOT NULL DEFAULT 0);

-- === Hosts

-- keyid - hostname - verifying_key
CREATE TABLE hosts(
    id              INTEGER     PRIMARY KEY NOT NULL,
    key_id          INTEGER     NOT NULL REFERENCES keys(id) ON DELETE CASCADE,
    hostname        TEXT        NOT NULL UNIQUE,
    last_ping       TEXT        NOT NULL);

-- 6 digit number -> unverified pub key
CREATE TABLE verification_attempts(
    id              INTEGER     PRIMARY KEY NOT NULL,
    verifying_key   BLOB        NOT NULL,
    timestamp       TEXT        NOT NULL,
    nixos_facter    TEXT);

-- === Updates

-- Create "version_history" table
CREATE TABLE version_history(
    id          INTEGER PRIMARY KEY NOT NULL,
    host_id     INTEGER NOT NULL REFERENCES hosts(id)   ON DELETE CASCADE,
    store_path  TEXT    NOT NULL,
    update_time TEXT    NOT NULL,
    UNIQUE (host_id, store_path, update_time));

-- TODO: add user who requested the update
CREATE TABLE update_request_history(
    id          INTEGER PRIMARY KEY NOT NULL,
    host_id     INTEGER NOT NULL REFERENCES hosts(id)   ON DELETE CASCADE,
    store_path  TEXT    NOT NULL,
    remote      INTEGER NOT NULL REFERENCES nix_remotes(id)   ON DELETE RESTRICT,
    update_time TEXT    NOT NULL,
    priority    TEXT    NOT NULL);

-- TODO: api to list / create remotes
CREATE TABLE nix_remotes(
    id          INTEGER PRIMARY KEY NOT NULL,
    public_key  TEXT    NOT NULL UNIQUE,
    substitutor TEXT    NOT NULL UNIQUE);

-- Create "state_history" table
CREATE TABLE state_history(
    id          INTEGER PRIMARY KEY NOT NULL,
    host_id     INTEGER NOT NULL REFERENCES hosts(id) ON DELETE CASCADE,
    state       TEXT    NOT NULL,
    update_time  TEXT    NOT NULL);


-- === Auth

-- Create "tags" table
CREATE TABLE IF NOT EXISTS tags(
    id              INTEGER PRIMARY KEY NOT NULL,
    name            TEXT    NOT NULL UNIQUE);

-- Create "policies" table
CREATE TABLE policies(
    user_id         INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    tag_id          INTEGER NOT NULL REFERENCES tags(id) ON DELETE CASCADE,
    -- action          TEXT    NOT NULL,
    PRIMARY KEY (user_id, tag_id) -- action
    );

-- Create "resource_tags" table
CREATE TABLE resource_tags(
    resource_id     INTEGER NOT NULL,
    resource_type   TEXT NOT NULL,
    tag_id          INTEGER NOT NULL REFERENCES tags(id) ON DELETE CASCADE,
    PRIMARY KEY (resource_id, resource_type, tag_id));

CREATE VIEW IF NOT EXISTS access AS
    -- 1. Restricted Users (Specific Policies)
    SELECT
        p.user_id,
        rt.resource_id,
        rt.resource_type,
        rt.tag_id
    FROM policies p
    JOIN resource_tags rt ON p.tag_id = rt.tag_id
    JOIN users u ON u.id = p.user_id
    WHERE u.all_tag = 0

    UNION

    -- 2. Super Users (All Resources + Their Associated Tags)
    SELECT
        u.id AS user_id,
        all_resources.id,
        all_resources.resource_type,
        rt.tag_id -- Will be NULL for untagged resources, or populated with actual IDs
    FROM users u
    CROSS JOIN (
        SELECT id, 'Secret' AS resource_type FROM secrets
        UNION
        SELECT id, 'Host' AS resource_type FROM hosts
    ) all_resources
    LEFT JOIN resource_tags rt
        ON all_resources.id = rt.resource_id
        AND all_resources.resource_type = rt.resource_type
    WHERE u.all_tag = 1;


-- === Secrets

-- keyid - hostname - verifying_key
CREATE TABLE secrets
(
    id              INTEGER PRIMARY KEY NOT NULL,
    name            TEXT    NOT NULL UNIQUE,
    secret          BLOB    NOT NULL);

-- Create "secrets_acl" table
CREATE TABLE secrets_acl
(
    secret_id   INTEGER NOT NULL REFERENCES secrets(id) ON DELETE CASCADE,
    host_id     INTEGER NOT NULL REFERENCES hosts(id)   ON DELETE CASCADE,
    PRIMARY KEY (secret_id, host_id)
);

-- Create "artifacts" table
CREATE TABLE artifacts(
    id              INTEGER PRIMARY KEY NOT NULL,
    -- host supplied name - can be duplicated (e.g. superceeding)
    name            TEXT    NOT NULL,
    -- host that registered the artifact
    host_id         INTEGER NOT NULL REFERENCES hosts(id) ON DELETE CASCADE,
    artifact        BLOB    NOT NULL,
    creation_time   TEXT    NOT NULL);

-- === Tasks

-- one-shot tasks the agent of a host runs. rows never change after the insert
CREATE TABLE host_tasks(
    id              INTEGER PRIMARY KEY NOT NULL,
    host_id         INTEGER NOT NULL REFERENCES hosts(id) ON DELETE CASCADE,
    -- admin that created the task. becomes NULL when the user gets deleted so we keep the rest of the audit trail
    created_by      INTEGER          REFERENCES users(id) ON DELETE SET NULL,
    -- the api::Task as json. tasks are not secret
    task            TEXT    NOT NULL,
    creation_time   TEXT    NOT NULL);

-- append only status history, the current state is the newest row (highest id)
CREATE TABLE host_task_history(
    id              INTEGER PRIMARY KEY NOT NULL,
    task_id         INTEGER NOT NULL REFERENCES host_tasks(id) ON DELETE CASCADE,
    state           TEXT    NOT NULL CHECK (state IN ('Pending', 'InProgress', 'Success', 'Failure', 'Defective')),
    message         TEXT,
    update_time     TEXT    NOT NULL);

-- === Osquery

-- Create "osquery_nodes" table
CREATE TABLE osquery_nodes(
    id              INTEGER PRIMARY KEY NOT NULL,
    node_key        BINARY  UNIQUE NOT NULL,
    host_identifier TEXT    UNIQUE NOT NULL,
    platform_type   TEXT    NOT NULL,
    platform_name   TEXT,
    osquery_version TEXT,
    os_version      TEXT,
    cpu_arch        TEXT,
    platform        TEXT,
    hardware_serial TEXT,
    last_ping       TEXT    NOT NULL
);


-- Create "osquery_dq_queries" table
CREATE TABLE osquery_dq_queries(
    id              INTEGER PRIMARY KEY AUTOINCREMENT NOT NULL,
    user_id         INTEGER NOT NULL REFERENCES users(id) ON DELETE RESTRICT,
    splunk_status   TEXT    NOT NULL, -- if the query sent event has been sent to splunk
    persistent      INTEGER NOT NULL DEFAULT 0, -- if 0 the query will be deleted once the data has been sent to splunk
    creation_time   TEXT    NOT NULL, -- Time when the user create the query
    query           TEXT    NOT NULL
);

-- Create "osquery_dq_requests" table
CREATE TABLE osquery_dq_requests(
    query_id        INTEGER NOT NULL REFERENCES osquery_dq_queries(id) ON DELETE RESTRICT,
    node_id         INTEGER NOT NULL REFERENCES osquery_nodes(id) ON DELETE RESTRICT,
    PRIMARY KEY (query_id, node_id));

-- Create "osquery_dq_responses" table
CREATE TABLE osquery_dq_responses(
    id              INTEGER PRIMARY KEY NOT NULL,
    query_id        INTEGER NOT NULL REFERENCES osquery_dq_queries(id) ON DELETE RESTRICT,
    node_id         INTEGER NOT NULL REFERENCES osquery_nodes(id) ON DELETE RESTRICT,
    response        TEXT    NOT NULL,
    splunk_status   TEXT    NOT NULL, -- if the query sent event has been sent to splunk
    response_time   TEXT    NOT NULL, -- Time when the client responded
    status          INTEGER NOT NULL -- sqlite status code (sent from client)
);

-- Create "osquery_status_log" table
CREATE TABLE osquery_status_log(
    id              INTEGER PRIMARY KEY NOT NULL,
    node_id         INTEGER NOT NULL REFERENCES osquery_nodes(id) ON DELETE RESTRICT,
    splunk_status   TEXT    NOT NULL, -- if the query sent event has been sent to splunk
    calendar_time   TEXT    NOT NULL, -- time when the client logged
    received_time   TEXT    NOT NULL, -- timestamp when the log was received by yeet
    unix_time       INTEGER NOT NULL, -- unix timestamp when the log was sent. TODO: windows?
    filename        TEXT    NOT NULL, -- file where the error came from
    line            INTEGER NOT NULL, -- line where on the file the error occured
    message         TEXT    NOT NULL, -- log message
    severity        INTEGER NOT NULL, -- severity of the log
    version         TEXT    NOT NULL  -- osquery version
);

-- Create "osquery_result_log" table
CREATE TABLE osquery_result_log(
    id              INTEGER PRIMARY KEY NOT NULL,
    node_id         INTEGER NOT NULL REFERENCES osquery_nodes(id) ON DELETE RESTRICT,
    splunk_status   TEXT    NOT NULL, -- if the query sent event has been sent to splunk
    calendar_time   TEXT    NOT NULL, -- time when the client logged
    received_time   TEXT    NOT NULL, -- timestamp when the log was received by yeet
    unix_time       INTEGER NOT NULL, -- unix timestamp when the log was sent. TODO: windows?
    numerics        INTEGER NOT NULL, -- This is an indicator for all results, true if osquery attempted to log numerics as numbers, otherwise false indicates they were logged as strings.
    epoch           INTEGER NOT NULL, -- used with event format. if the epoch changes the node will send the full table again
    pack_name       TEXT    NOT NULL, -- which pack the log originated from
    log             TEXT    NOT NULL,  -- one of removed, added, snapshot
    counter         INTEGER NOT NULL DEFAULT 0
);
