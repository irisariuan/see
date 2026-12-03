# Team server

The team server lets a team share function metadata, in the spirit of IDA's Lumina and Ghidra's
BSim server. Each pushed function carries its name, prototype, comment and the user types that
prototype uses. It also carries its similarity features ([similarity.md](similarity.md)), so
other people can find it in their own binaries: the same build, another build, or code compiled
differently. The server records who pushed each version.

The server can also share a project live. Renames, comments, prototypes and types that one
person makes in a binary reach everyone who has the same file open.

Network use is opt-in. With no server configured, See never makes a network request for this
feature, and the tools, CLI commands and menu items refuse to run. Push and pull send or fetch
only when you ask. Project sharing runs only when you turn it on.

The engine lives in `Sources/SeeSimilarity/Team*.swift` (wire format, SQLite store, HTTP server,
client). The client logic is in `Sources/SeeTools/TeamSync.swift`, the tools are in
`Tools+TeamServer.swift`, the CLI is in `Sources/see/Command+Server.swift`, and the app side is in
`Sources/SeeUI/TeamServerUI.swift`.

## Running a server

```bash
see server add-user alice          # prints alice's token once; only its SHA-256 is stored
see server add-user bob
see server serve --host 0.0.0.0 --port 7878 --verbose
```

- The database defaults to `~/Library/Application Support/See/TeamServer/team.seeteam`. Pass
  `--db PATH` to every command to use another file.
- `--host 127.0.0.1` (the default) accepts connections from this Mac only. `0.0.0.0` accepts
  connections on every interface.
- The server speaks plain HTTP. On a shared network, put it behind a TLS reverse proxy (Caddy,
  nginx) and give clients the `https://` URL. Clients refuse to send a token over plain `http://`
  to another machine unless you allow it explicitly.
- `see server users` lists users. `see server remove-user NAME` revokes a token; that user's
  records stay. Running `add-user` again for an existing name issues a new token and the old one
  stops working.

The server is built on Network.framework. It adds no package dependency.

## Connecting a client

Each Mac has one client configuration. The CLI, the MCP tools and the app all share it.

- **App:** Settings → Team. Enter the URL and token, then click **Test and Save**. The token is
  checked against the server before it is saved. **Disconnect** deletes the configuration.
- **CLI:** `see server login --url https://see.example.com --token …` (add `--project-sharing` to
  turn sharing on in the app). `see server logout` removes the configuration. `see server status`
  shows who you are signed in as.
- **Environment:** `SEE_TEAM_SERVER` and `SEE_TEAM_TOKEN` override the file, which suits CI.
  `SEE_TEAM_ALLOW_INSECURE=1` allows plain HTTP to another host. `SEE_TEAM_CONFIG` moves the
  configuration file.

The configuration file is `~/Library/Application Support/See/team-server.json`, with mode 0600:

```json
{ "url": "https://see.example.com", "token": "…", "allow_insecure": false,
  "project_sharing": false, "poll_interval": 10 }
```

## Push and pull

### App

- **Edit → Push Function Metadata** sends every function that has a real name, a prototype or a
  comment. An alert reports how many records are new, updated and unchanged. It also lists the
  records that replaced another user's different metadata.
- **Edit → Pull Function Metadata…** queries the server for every function of the binary. A review
  sheet then lists each function whose server metadata differs from yours: the local and server
  names, who pushed it and when, the confidence, and which fields would change. Select a row to
  compare the local and server name, prototype and comment side by side. A row is a **conflict**
  (⚠︎) when it would replace a name, prototype or comment you already have. Conflict rows start
  unticked. Ticking one and applying it overwrites your value. Each change is one undoable edit.

### CLI

```bash
see sim push app.bin                     # named functions, prototypes, comments
see sim push app.bin --only-user-edits   # only what you renamed/commented/typed in this project
see sim push app.bin --dry-run           # list, send nothing
see sim pull stripped.bin                # list candidates
see sim pull stripped.bin --apply        # apply them; conflicts are kept local
see sim pull stripped.bin --apply --overwrite
```

`see sim push` reads the binary's saved project, so renames made in the app are pushed.
`see sim pull --apply` saves the changes to the project.

### MCP tools

| Tool | What it does |
|---|---|
| `similarity_push` | Push a binary's functions, or one `address`. Options: `only_user_edits`, `min_instructions`, `dry_run`. Returns created, updated, unchanged, rejected and replaced records. |
| `similarity_pull` | Query the server and return candidates with the remote user and time, `changes` and `conflicts`. `apply` applies them; `overwrite` also replaces conflicting local values. `names`, `prototypes`, `comments` and `types` pick the fields. |
| `team_server_status` | Whether a server is configured (never the token), your user, and the record counts. |
| `team_project_sync` | Project sharing for one open binary: `start`, `sync` (with `wait` to long-poll), `stop`, `status`. |

### How matching works

The client extracts the same p-code feature vectors as the local corpus and sends them to the
server. For each function, the server returns:

1. The same function of the same file (same SHA-256, architecture and address), if anyone pushed
   it. This match has confidence 1. It is how a team working on one binary shares names.
2. Functions with the same exact hash (identical code apart from addresses and registers).
3. LSH candidates re-ranked by the corpus similarity score, limited to the same instruction-set
   family unless `cross_architecture` is set.

Confidence uses the same formula as the local corpus. A pull candidate needs confidence of at
least `min_confidence` (default 0.6) and must differ from the local metadata. Prototypes are
compared without the function name.

### Storage and attribution

A record's key is (file SHA-256, architecture, address). A push replaces the record's current
version (last writer wins) and moves the earlier version into a history table. Every version keeps
the user who pushed it and when. `GET /v1/binaries/{sha256}/history` returns the history. Records
that fail validation are rejected one by one, and the rest of the push still goes through. The
limits are a 64-hex SHA-256, a name of 1 to 4096 characters, bounded metadata sizes, and at most
4096 vector features.

## Project sharing

Turn sharing on in Settings → Team, or with `see server login --project-sharing`. After that, every
binary you open joins the shared project for its SHA-256. The window polls the server and long-polls
up to the poll interval, so remote edits usually arrive within a second.

Each sync round does this:

1. Compare the program's user names, comments, prototypes and user types with their state at the
   last round. The differences are your local changes.
2. Fetch the remote events since the last round, ignoring this client's own events.
3. Apply each remote change that you did not also change locally. Each one is an ordinary undoable
   edit.
4. If you changed the same thing to a different value, keep your value and report a **conflict**.
5. Publish your local changes. Because they reach the server after the remote change, every client
   ends up with your value (last writer wins).

In the app, a conflict opens **Project Sharing Conflicts**, which you can reopen from
Edit → Project Sharing Conflicts…. Each entry shows your value and the other person's. **Use Theirs**
applies their value, and the next round publishes it to everyone.

Edits made before sharing started are not published. Joining a project applies the team's history
to your copy.

Agents use `team_project_sync`. `start` joins and syncs once. Each `sync` call does one round.

## HTTP API

Every request needs `Authorization: Bearer <token>`. Bodies are JSON with snake_case keys. 64-bit
hashes are sent as 16-digit hex strings. The server closes the connection after each response.

| Method and path | Body → response |
|---|---|
| `GET /v1/status` | → `{protocol_version, feature_version, user, functions, binaries, users, latest_event}` |
| `POST /v1/functions/push` | `{functions: [record]}` → `{created, updated, unchanged, rejected, replaced}` |
| `POST /v1/functions/query` | `{functions: [{key, binary_sha256, address, architecture, exact_hash, instructions, feature_version, vector}], top_k, min_similarity, cross_architecture}` → `{results: [{key, matches: [{record, similarity, confidence, exact, same_function}]}]}` |
| `GET /v1/functions?exact_hash=HEX` | → `[record]` |
| `GET /v1/binaries/{sha256}/functions` | → `[record]` |
| `GET /v1/binaries/{sha256}/history?architecture=A&address=HEX` | → `[record]` (oldest first) |
| `POST /v1/projects/{sha256}/events` | `{client, events: [{kind, address, name, value}]}` → `{events, latest}` |
| `GET /v1/projects/{sha256}/events?since=N&wait=S` | → `{events, latest}`. Waits up to S seconds (at most 60) for an event. |

A record is `{binary_sha256, binary_name, architecture, address, exact_hash, instructions, blocks,
feature_version, vector: {ids, weights}, name, prototype, comment, types, user, updated}`. The
server sets `user` and `updated`. The event kinds are `rename`, `comment`, `prototype` and `types`.
A `types` event carries the type's `name`, and its `value` is the C definition. A `null` value
removes the name, comment, prototype or type.

## Tests

`Tests/SeeTests/TeamServerTests.swift` runs the server in process on a free loopback port. It
covers tokens, push with history and replacement reporting, similarity queries, the HTTP client and
router, long-polling, the opt-in configuration (file mode 0600, plain-HTTP refusal), push from a
named binary and pull into a stripped build (names, comments, prototypes, types, conflicts), two
clients sharing one project with a conflict, and the tools with and without a configured server.

## Limitations

- No built-in TLS: use a reverse proxy for anything beyond one machine. Tokens are bearer tokens
  stored in a plain file (mode 0600), not the Keychain.
- All users can read and write everything. There are no roles, per-project permissions or
  read-only tokens. History is kept, but there is no command to roll a record back.
- Project sharing covers function and label names, function comments, prototypes and user type
  definitions. It does not cover inline or listing comments, bookmarks, local variable names or
  types, stack frames, data definitions or patches. Removing a user type does not propagate.
- Project sharing compares state between rounds. If several edits to one item happen within a
  round, only the last value is sent. Conflicts are detected per round, not per keystroke.
- Sharing keys on the file's SHA-256. A rebuilt binary is a different project; use push and pull to
  carry names across builds.
- The server answers queries with SQL lookups over its LSH table, one function at a time. It suits
  team-sized databases (hundreds of thousands of functions). It does not suit Lumina-scale public
  databases.
- One request per connection, with no HTTP keep-alive and no chunked request bodies. A push or
  query body can be at most 64 MiB. The client splits large pushes and queries into batches.
- Feature vectors from another extractor version are not compared (`feature_version`). A pushed
  record still matches its own file and address.
