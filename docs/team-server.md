# Team server

The team server lets a team share function metadata, in the spirit of IDA's Lumina and Ghidra's
BSim server. Each pushed function carries its name, prototype, comment and the user types that
prototype uses. It also carries its similarity features ([similarity.md](similarity.md)), so
other people can find it in their own binaries: the same build, another build, or code compiled
differently. The server records who pushed each version.

The server can also share a project live. Renames, comments, prototypes, types, local variables,
stack frames, data definitions, bookmarks and function tags that one person makes in a binary
reach everyone who has the same file open, or a linked rebuild of it.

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
- **TLS.** `--tls-p12 server.p12` makes the server speak HTTPS (TLS 1.2 or later) with the
  certificate and key in that PKCS#12 file; the password comes from the environment variable named
  by `--tls-password-env` (default `SEE_TEAM_TLS_PASSWORD`). The server prints the certificate's
  SHA-256. A self-signed certificate is enough when clients pin it:

  ```bash
  openssl req -x509 -newkey rsa:2048 -nodes -keyout key.pem -out cert.pem -days 825 \
    -subj /CN=see.example.com -addext subjectAltName=DNS:see.example.com
  openssl pkcs12 -export -inkey key.pem -in cert.pem -out server.p12 -passout env:SEE_TEAM_TLS_PASSWORD
  see server serve --host 0.0.0.0 --tls-p12 server.p12
  ```

  A TLS reverse proxy (Caddy, nginx) in front of a plain-HTTP server works as well. Clients refuse
  to send a token over plain `http://` to another machine unless you allow it explicitly.
- `see server users` lists users and their roles. `see server remove-user NAME` revokes a token;
  that user's records stay. Running `add-user` again for an existing name issues a new token and
  the old one stops working.
- `see server rollback SHA256 ADDRESS --architecture A [--version N]` restores an earlier version
  of a record (`-1`, the default, is the newest earlier one). The replaced version goes to the
  history, so a rollback can itself be rolled back. Writers can do the same over HTTP.

### Roles and project access

Every user has a role: `admin`, `writer` (the default) or `reader`
(`see server set-role NAME reader`). Readers can query and read records, history and events;
writers can also push and publish; admins can do everything on every project.

A project (a binary SHA-256) is open to every user, by role, until someone is granted access to
it. From the first grant on, only the users granted (and admins) can see it:

```bash
see server grant SHA256 alice                 # writer access (capped by alice's role)
see server grant SHA256 rita --level reader
see server access SHA256                      # list grants
see server revoke SHA256 alice                # no grants left: open again
```

The server checks access on every route: a push to a project you cannot write is rejected per
record, query results and exact-hash lookups leave out projects you cannot read, and the project
routes answer 403.

The server is built on Network.framework. It adds no package dependency.

## Connecting a client

Each Mac has one client configuration. The CLI, the MCP tools and the app all share it.

- **App:** Settings → Team. Enter the URL and token, then click **Test and Save**. The token is
  checked against the server before it is saved. **Disconnect** deletes the configuration.
- **CLI:** `see server login --url https://see.example.com --token …` (add `--project-sharing` to
  turn sharing on in the app, `--pin SHA256` to pin the server certificate). `see server logout`
  removes the configuration. `see server status` shows who you are signed in as and your role.
- **Environment:** `SEE_TEAM_SERVER` and `SEE_TEAM_TOKEN` override the file, which suits CI.
  `SEE_TEAM_ALLOW_INSECURE=1` allows plain HTTP to another host. `SEE_TEAM_PINNED_CERT` pins the
  certificate. `SEE_TEAM_CONFIG` moves the configuration file.

The configuration file is `~/Library/Application Support/See/team-server.json`, with mode 0600:

```json
{ "url": "https://see.example.com", "token": "…", "allow_insecure": false,
  "project_sharing": false, "poll_interval": 10, "pinned_certificate_sha256": "…" }
```

With `pinned_certificate_sha256` set (64 hex digits; colons are accepted), the client accepts
the server only if its certificate's SHA-256 matches, and the system trust store is not used.
That is what makes a self-signed certificate safe. A pin needs an `https://` URL.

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
| `team_project_sync` | Project sharing for one open binary: `start`, `sync` (with `wait` to long-poll), `link` (a rebuild, `other_sha256`, or every rebuild the server records), `stop`, `status`. |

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

The server gathers candidates for a whole request at once: one temp-table join of the query
buckets against the LSH table (buckets with more than 4096 functions are skipped), one `IN` query
per 500 exact hashes, and one fetch of all candidate rows. Scoring then runs per function.

**Other extractor versions.** Feature ids are one-way hashes, so a vector cannot be recomputed
for another extractor version. `FeatureSchemes` records which hashing scheme each feature
category uses in each version. A record from another known version is compared on the categories
both versions hash the same way: both vectors are cut to those categories and renormalised, the
similarity is scaled by how much of each vector those categories carry, the match is marked
`partial` and its confidence is lowered by 20 %. A record from a version this server does not
know is skipped. A pushed record always matches its own file and address.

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

Shared items: function and label names, function comments, listing comments (inline,
repeatable, pre, post, plate), prototypes, user types (removals too), decompiler local names and
types, stack frame members, data definitions, bookmarks and function tags.

**Per-edit journal.** The client observes the program. Right after each edit it compares the
shared items with the last known state and appends each difference to a journal, in order;
changes made while remote edits are applied are not journaled. Each journal entry is published as
its own event, so two renames between rounds are two events and every client sees the same
history. (Edits that land in the same instant, such as one batch, become one entry per item.)

Each sync round does this:

1. Add any change the observer has not seen yet to the journal.
2. Fetch the remote events since the last round, ignoring this client's own events, and those of
   linked rebuilds (below).
3. Apply each remote change to an item you did not also change locally. Each one is an ordinary
   undoable edit.
4. If you changed the same item to a different value, keep your value and report a **conflict**.
5. Publish the journal. Because it reaches the server after the remote change, every client ends
   up with your value (last writer wins). If publishing fails, the journal is kept for the next
   round.

**Rebuilt binaries.** A rebuild has a different SHA-256 and so its own project. `link` (tool
action, or `TeamProjectSync.link(to:)`) connects them: the client fetches the server's records of
the other file, maps its functions to the local ones (a unique exact hash with the same instruction
count first, then a mutual best similarity of at least 0.85), records the link on the server, and
from then on applies the other project's new events through that map. Function-level items move
to the mapped function; addresses inside a function move by their offset when the two functions
matched by exact hash, and are skipped otherwise; types pass through. Local edits are still
published to the local project, and clients of the rebuild pick them up through their own link.
`link` without a SHA links every rebuild the server records for this file. The other build's
records must be on the server (push them first).

Old clients get only the four original event kinds: a client lists the kinds it understands in
`kinds=`, and the server filters the rest out.

In the app, a conflict opens **Project Sharing Conflicts**, which you can reopen from
Edit → Project Sharing Conflicts…. Each entry shows your value and the other person's. **Use Theirs**
applies their value, and the next round publishes it to everyone.

Edits made before sharing started are not published. Joining a project applies the team's history
to your copy.

Agents use `team_project_sync`. `start` joins and syncs once. Each `sync` call does one round.

## HTTP API

Every request needs `Authorization: Bearer <token>`. Bodies are JSON with snake_case keys. 64-bit
hashes are sent as 16-digit hex strings. Connections are kept alive (HTTP/1.1 default, closed
after 30 idle seconds, 1000 requests, or `Connection: close`), and pipelined requests are served
in order. Request bodies may use `Content-Length` or `Transfer-Encoding: chunked`; the client
streams bodies over 1 MiB. A body can be at most 64 MiB, and the client splits large pushes and
queries into batches. A known user without permission gets 403.

| Method and path | Body → response |
|---|---|
| `GET /v1/status` | → `{protocol_version, feature_version, user, functions, binaries, users, latest_event, role}` |
| `POST /v1/functions/push` | `{functions: [record]}` → `{created, updated, unchanged, rejected, replaced}` |
| `POST /v1/functions/query` | `{functions: [{key, binary_sha256, address, architecture, exact_hash, instructions, feature_version, vector}], top_k, min_similarity, cross_architecture}` → `{results: [{key, matches: [{record, similarity, confidence, exact, same_function}]}]}` |
| `GET /v1/functions?exact_hash=HEX` | → `[record]` |
| `GET /v1/binaries/{sha256}/functions` | → `[record]` |
| `GET /v1/binaries/{sha256}/history?architecture=A&address=HEX` | → `[record]` (oldest first) |
| `POST /v1/projects/{sha256}/events` | `{client, events: [{kind, address, name, value}]}` → `{events, latest}` |
| `GET /v1/projects/{sha256}/events?since=N&wait=S&kinds=K,…` | → `{events, latest}`. Waits up to S seconds (at most 60) for an event. Without `kinds`, only the original four kinds. |
| `POST /v1/binaries/{sha256}/rollback` | `{architecture, address, version}` → the restored record |
| `GET /v1/projects/{sha256}/links` | → `{links}` (rebuilds, both directions) |
| `POST /v1/projects/{sha256}/links` | `{other}` → `{links}` |

A record is `{binary_sha256, binary_name, architecture, address, exact_hash, instructions, blocks,
feature_version, vector: {ids, weights}, name, prototype, comment, types, user, updated}`. The
server sets `user` and `updated`. A match also has `partial: true` when it came from another
extractor version.

Event kinds (a `null` value removes the item):

| Kind | `address` | `name` | `value` |
|---|---|---|---|
| `rename` | item | | name |
| `comment` | item | | function comment |
| `prototype` | function | | C prototype |
| `types` | 0 | type name | C definition |
| `local` | function | original variable name | new name |
| `local_type` | function | original variable name | C type |
| `stack_var` | function | entry-SP offset (decimal) | JSON `{name, type, size, comment, deleted}` |
| `data` | item | | JSON `{type, count}` |
| `bookmark` | item | | JSON `{note, tags}` |
| `tag` | function | | comma-separated tags |
| `listing_comment` | item | `inline`, `repeatable`, `pre`, `post` or `plate` | text |

## Tests

`Tests/SeeTests/TeamServerTests.swift` runs the server in process on a free loopback port. It
covers tokens, push with history and replacement reporting, similarity queries, the HTTP client and
router, long-polling, the opt-in configuration (file mode 0600, plain-HTTP refusal), push from a
named binary and pull into a stripped build (names, comments, prototypes, types, conflicts), two
clients sharing one project with a conflict, and the tools with and without a configured server.
It also covers roles and project grants on every route, rollback, batched queries giving the same
results as single ones, partial matches across extractor versions, keep-alive with pipelined and
chunked requests over a raw socket and a streamed 1800-record push, event-kind filtering for old
clients, HTTPS with a certificate made by `openssl` (pinned, wrong pin, unpinned), sharing of
locals, stack members, bookmarks, tags, listing comments and data (and their removal), the
per-edit journal, address translation for links, and a link between a named build and a stripped
`-O2` build that carries a rename and a comment across.

## Limitations

- Tokens are bearer tokens stored in a plain file (mode 0600), not the Keychain; the server
  stores only their SHA-256.
- Project sharing does not cover patches: a patched byte changes the file, and the project is
  keyed on the file's hash. Operand equates, formats and colours are not shared live either (they
  travel through the interop formats).
- Rebuild links translate addresses only through functions: data outside functions, and addresses
  inside functions that matched by similarity rather than by exact hash, are not translated,
  because nothing in the records places them in the other build.
- Feature vectors from an extractor version the server does not know (a newer client) are not
  compared, because the server cannot know how that version hashes its features.
- The store is one SQLite file. It suits team-sized databases (hundreds of thousands of
  functions), not Lumina-scale public ones.
