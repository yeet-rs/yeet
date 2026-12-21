export DATABASE_URL := "sqlite:yeet.db"
export YEET_URL := "https://localhost:4337"

# env.YEET_HOST = "0.0.0.0";
# # env.YEET_URL = "https://example.com";
# env.YEET_SPLUNK_URL = "http://localhost";
# env.YEET_SPLUNK_INDEX = "my_index";
# env.YEET_SPLUNK_TOKEN = "<>";

[positional-arguments]
@cli *args:
    cargo run --bin yeet -- "$@"

serve:
    #!/usr/bin/env bash
    if [ ! -f "cert.pem" ]; then
        just certs
    fi
    if [ ! -f "yeet.db" ]; then
        just db-reset
    fi
    cargo run --bin yeetd

# create openssl certs required when using osquery / tls
certs:
    openssl req -x509 -newkey rsa:4096 -keyout key.pem -out cert.pem -sha256 -days 365 \
        -nodes -subj "/CN=hostname" \
        -addext "subjectAltName=DNS:hostname" \
        -addext "basicConstraints=CA:FALSE"

    ssh-keygen -t ed25519 -f yeet-admin.key -N ''
    rm yeet-admin.key.pub

# removes files like database, certificate and encryption keys
clean:
    #!/usr/bin/env sh
    rm server/yeet.db
    rm key.pem
    rm cert.pem
    rm age.key
    rm yeet-admin.key

# deletes and creates a fresh database
[working-directory('server')]
db-reset:
    #!/usr/bin/env sh
    rm yeet.db
    cat schema.sql | sqlite3 yeet.db

[working-directory('server')]
db-hash:
    atlas migrate hash

# create migration scripts based on diff between migration scripts and the schema.sql
[working-directory('server')]
db-migration:
    #!/usr/bin/env sh
    rm yeet.db
    cat schema.sql | sqlite3 yeet.db
    atlas migrate diff -c "file://atlas.hcl" --dev-url "sqlite://dev?mode=memory" --to "sqlite://yeet.db"

crate2nix:
    nix run nixpkgs#crate2nix -- generate

# use this to prepare sqlx statements against the db
[working-directory('server')]
sqlx:
    cargo sqlx prepare -D sqlite:$PWD/yeet.db
    cargo sqlx prepare -D sqlite:$PWD/yeet.db -- --tests

check:
    cargo clippy -- -D warnings
    cargo +nightly fmt -- --check --color always

fmt:
    cargo +nightly fmt

test:
    cargo test -p yeetd
    cargo test -p yeet-api
    cargo test -p yeet
