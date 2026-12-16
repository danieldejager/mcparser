# Changelog

## 0.3.8 - 2026-12-16

Signed and notarized macOS build, plus the fixes from the 0.3.6 release candidates.

### macOS

- The macOS disk image is signed with a Developer ID certificate, notarized and stapled, so it opens without the "McParser is damaged" warning

### Fixed

- The installed app no longer crashes at startup with "Cannot find module './bazaar-autoupdate'". A packaging test fails if any module the app loads is left out of the package
- The JSON functions in queries are built in, so queries using json_extract_string work in the signed Mac app and offline. DuckDB extension autoinstall and autoload are turned off, so a missing extension fails locally instead of fetching from the network
- Query output renders every DuckDB type as readable text, including booleans, numbers, decimals, dates, timestamps, intervals, blobs, lists, structs and maps
- Reopening a saved PE analysis from a case shows its flags and newer sections correctly

### Release process

- The macOS build runs on the macos-15 runner, because the macos-14 runner image has been retired
- The macOS release check validates the stapled notarisation ticket on the disk image, mounts the image, and verifies the signed app inside with codesign and Gatekeeper

### Dependencies

- evtx 0.15.1, serde_json 1.0.157, rusqlite 0.44 (libsqlite3-sys 0.41.0) and age 0.13 (curve25519-dalek 5.1.0), which fix published security advisories against the earlier versions

## 0.3.6-rc4 - 2026-11-02

### Fixed

- Query output now renders every DuckDB type as readable text. Booleans show as true or false, and numbers, decimals, dates, timestamps, intervals, blobs, lists, structs and maps are no longer blank or truncated. Text that looks like a number is shown as stored
- Reopening a saved PE analysis from a case now shows its flags and newer sections correctly

## 0.3.6-rc3 - 2026-11-02

### Fixed

- The JSON functions in queries no longer download an extension. They are built in, so queries using json_extract_string work in the signed Mac app and offline. McParser also turns off DuckDB extension autoinstall and autoload, so a missing extension fails locally instead of fetching from the network

## 0.3.6-rc2 - 2026-11-01

Fixes a launch crash in 0.3.6-rc1.

### Fixed

- The installed app crashed at startup with "Cannot find module './bazaar-autoupdate'" because the file was not packaged. It is now included, and a test fails if any module the app loads is left out of the package

### Release process

- Release candidate tags (containing -rc) now build the macOS installer only and are marked as prereleases

## 0.3.6-rc1 - 2026-10-31

Release candidate to verify the macOS signing pipeline.

### macOS

- macOS builds are now signed with a Developer ID certificate and notarized
- No other changes

## 0.3.5 - 2026-10-31

PE file analyzer, IOC extraction from strings, PE data in the case, and UI hardening.

### PE file analyzer

- File > Analyze PE File... (Open PE file) analyzes a Windows executable without running, loading or disassembling it. Every offset and size is bounds-checked and hostile input returns an error instead of crashing
- Header and section views, with entropy per section and the overlay
- Imports and exports, with an import tree
- Resources tree of type folders, names or ids, and languages. A selected resource shows its hashes, size, offset, a MalwareBazaar state from the local dump, and a hex preview
- Certificates from the Authenticode certificate table are parsed and shown. Signatures are not verified
- Version info, manifest and icon cards
- Strings, and a paged hex view (4 KB or 64 KB pages, jump to offset, offset links from tables). Reads are capped at 1 MB and only read the file you picked
- View > Mode sets light or dark mode app-wide

### IOC extraction

- Hex / Strings lists IOC candidates found in the strings: URLs, domains, IPv4 and IPv6 addresses, emails, registry keys, Windows paths, named pipes and user agents
- Candidates are shown defanged, so nothing on screen is a live link
- Filter by type or text, and hide benign hints and private IPs
- With a case open, tick rows and choose Add selected to IOC list to use them in a hunt
- Candidates are hints, not verdicts. No DNS or reputation lookup is made

### PE data in the case

- Analysis results are stored in the case in pe_* tables, including pe_iocs, pe_header_fields, pe_mitigations, pe_debug and pe_signatures. File bytes and resource payloads are never stored, only offsets, sizes and hashes
- Right-click a pe_files row in the results grid and choose Open PE analysis to rebuild the PE view from the case. Hex is enabled only when the file on disk matches the saved SHA256
- Cases from earlier builds open as before. Analyzing a file again adds the new tables and columns

### Ask

- The AI models receive PE and IOC data: the pe_* tables, the MalwareBazaar tables and a summary row per analyzed PE file. IOC candidates are written defanged
- The schema lists only tables that exist in the case

### Security

- The UI sets a Content-Security-Policy and explicit webPreferences
- IPC handlers accept calls only from the main window
- PE hex reads use a file opened once and checked, not a path that could be swapped after it was verified
- The certificate date range is labelled Validity period, so it does not read like a trust verdict

### Dependencies

- cms 0.2.3, der 0.7.10 and x509-cert 0.2.5 for certificate parsing

### CI

- CodeQL analyze uses the same explicit category in the test and release workflows

## 0.3.4 — 2026-10-30

MalwareBazaar full dump, rebuilt. One card, its own database, a SQL table, and a background match with a report.

### Marketplace

- SQL: malwarebazaar is a six column lookup view (sha256, sha1, md5, signature, file_name, first_seen). malwarebazaar_full has every column. Long result cells are cut with an ellipsis and show the full value on hover
- MalwareBazaar full by abuse.ch replaces the MalwareBazaar card. The id stays malwarebazaar, so the right-click hash lookup keeps working
- Fetch recent downloads the abuse.ch recent export with the stored key. The key never appears in logs, messages, settings, or reports, and any address shown has it replaced with ***
- 401, 403, and 429 answers get clear messages. The temporary download is deleted on success and on failure
- Upload zip or csv stays available as an alternative
- The card shows the row count, the newest sample date, the load time, and the file date, because the export covers recent samples only
- The dump lives in malwarebazaar.duckdb next to marketplace.sqlite. Loads report added, updated, and unchanged rows
- Every CSV field has its own column, hashes first: sha256, md5, sha1, sha3_384, imphash, tlsh, ssdeep, telfhash, gimphash, dhash_icon, then first_seen, last_seen, reporter, file_name, file_type, mime_type, file_size, signature, clamav, vtpercent, tags, delivery_method, origin_country, intelligence. note keeps only unknown header columns as JSON and is otherwise NULL
- The importer accepts # header lines, header name variants, quoted fields, and n/a values. A dump from an earlier build is migrated out of the note JSON
- The old import-hashes and match-hashes path is removed. No source used it any more
- Uninstall deletes the dump database
- Endpoints and the online lookup are settings in the source config JSON
- lookupEndpoint and exportUrl are https only: http and other schemes are refused and not saved, requests and redirects that are not https are refused, and a host outside abuse.ch shows a warning
- When the card is installed and a key is stored, the dump updates itself once per app start, with Updating MalwareBazaar..... and a result line in the Results area (or its status line when your results are showing). Turn it off with "autoUpdate": false. A failed update keeps the existing dump
- The app connects to abuse.ch at start-up only when the card is installed and a key is stored. Otherwise nothing goes out at start-up

### Why the lookup view is narrow

- `SELECT * FROM malwarebazaar` stays readable. It returns sha256, sha1, md5, signature (the malware family, for example AgentTesla), file_name, and first_seen. Nothing is dropped: `malwarebazaar_full` keeps every column
- md5 is included because analysts often receive an md5 from other tools. first_seen shows how fresh a sample is
- file_name is included because the signature is often blank, as with many RFQ and invoice lure files
- Long hash values no longer overlap the next column in the results grid
- The matcher, the report, and the chat keep reading the full data, so nothing else changes

### Matching

- Match case gathers hashes from Amcache, event data, Prefetch, and Shimcache and joins them against the dump in the background with progress
- Reports go to reports/malwarebazaar-<time>.csv and .md, plus a list of unmatched hashes. Signature, file name, and file type come from their own columns
- Hits are saved as hunt matches with their own run
- An optional online lookup, off by default and capped per run, checks misses against the get_info API and backs off on 429. Each hit names its source, local dump or online lookup

### Query

- SELECT * FROM malwarebazaar works in the SQL editor with or without an open case
- A result over 50 MB says so instead of drawing

### Command line

- New commands: bazaar-import, bazaar-info, bazaar-match, bazaar-online-hits, and source-config
- Removed: import-hashes and match-hashes
- query no longer requires --case

### Dependencies

- ctutils is updated to 0.4.7 for RUSTSEC-2026-0385

### Security

- The zip import for the MalwareBazaar dump now writes its temporary csv with a random name, owner-only permissions and exclusive creation, instead of a predictable file in the shared temp folder

## 0.3.3 — 2026-10-21

MalwareBazaar full dump. The machine holds the hashes. The case holds the hits.

### Full dump

- MalwareBazaar full is a second card. Fetch with the stored key, or upload a zip or csv
- The dump lives in its own database next to the marketplace store. It is not in the case
- New hashes are added. An existing row updates only when a column changed
- Uninstall removes the database
- A query of SELECT * FROM malwarebazaar reads the store. No case is required
- A result larger than 50 MB says so instead of crashing the window

### Chat

- The AI schema names the malwarebazaar table
- The case context and the coverage check include a sample of its rows

### Dev

- Uncaught errors in dev mode write to debug.log in the app data folder

### Supply chain

- A CycloneDX SBOM (mcparser.cdx.json) is attached to the release
- SHA256SUMS.txt lists the hash of every release asset


## 0.3.2 — 2026-10-13

Thirty-three commits. A marketplace for hash sources, a right-click lookup, and Amcache hashes from a Velociraptor collection.

### Marketplace

- Hash Sources marketplace. Machine-local, not in the case. Menu under Administration, toolbar button, sheet that fills the window
- A card shows the source. Install is the action. The API key is asked in the sheet and stored in the keychain
- MalwareBazaar is the first API source. Test posts a known hash and shows the result on the card. Uninstall removes the key
- Upload a CSV of IOCs under Administration, IOC Management. Progress shows. The result lands in the results pane. The IOC tables are queryable in the SQL editor
- The custom hash list is gone. Upload replaces it

### Lookup

- Right click a result row. Choose Add note or MalwareBazaar lookup
- The lookup posts the hash from the row. The status bar shows the result
- Left click selects the row. The note sheet sits above the results grid

### Amcache

- A Velociraptor collection zip carries InventoryApplicationFile.json, not a raw Amcache.hve
- The loader reads the JSONL. Rows with a SHA1 go into the amcache table
- The file name is URL-encoded. The finder decodes it and matches the leaf

### Polish

- File menu gains Save and Save All. Save All writes every SQL tab
- Run is renamed Execute. The label is white
- Marketplace toolbar button is an icon. The sheet is wide. The heading is white
- The marketplace rebuilds its menu on focus
- Schema documented, with a query example

## 0.3.1 — 2026-10-10

IOCs are a working list on the case. A hunt scans the timeline and the loaded artifacts, and the hits stay with the case.

### Added

- IOC list on the case. Add, edit and remove indicators. The list travels in the handoff
- Hunt scans events, prefetch, Amcache, shimcache, UserAssist, services, tasks and SRUM
- Hits are written to the catalog and to the events database, so the SQL editor can read them
- Click a hunt in the trail or in Runs to open its matches
- Toolbar labels. Results headers stick and sort. A clicked row highlights
- Trail kinds are coloured. The left panes start closed and remember their state
- The case summary shows the last hunt and the last AI question
- Ctrl+Enter runs, Ctrl+S saves, Ctrl+H hunts

### Fixed

- Clicking a hunt no longer puts the word hunt in the SQL editor


## 0.3.0 — 2026-10-09

A case holds hosts and collections. One Velociraptor offline collector zip loads into the same DuckDB case as the event logs.

### Added

- Import a collector zip. Hosts are keyed by HostID, collections by session id
- Prefetch, shimcache, SRUM, services, scheduled tasks, UserAssist and Amcache sit beside the events
- The case window lists hosts and collections, and the import shows progress
- Ask reads a sample from each loaded source. The progress line counts seconds while the model thinks
- IOC matching against the timeline, kept in the case and carried in the handoff

### Fixed

- A second import of the same zip skips artifacts already recorded
- UserAssist and Amcache are written by the collection import, not only by a separate command


## 0.2.9 — 2026-10-08

The connect dialog names the key store for the machine it is running on.

### Fixed

- macOS still says the keychain
- Windows says DPAPI
- Ubuntu says the system keyring

## 0.2.8 — 2026-10-07

Icon fix, retagged. The packager rejects a four-part version, so 0.2.7.1 did not build.

### Fixed

- Mac, Windows, and Ubuntu packages use `ui/icon.png` instead of the Electron icon
- The window and tray look for that same file

## 0.2.7.1 — 2026-10-07

Icon fix. No change to the case or the handoff.

### Fixed

- Mac, Windows, and Ubuntu packages use `ui/icon.png` instead of the Electron icon
- The window and tray look for that same file

## 0.2.7 — 2026-10-07

A handoff is the case, locked with a password. No account and no server.

### Added

- File → Export handoff writes an encrypted `.mcpz`
- File → Open handoff decrypts it into a folder and opens that case
- The file holds the events, saved queries, runs, notes, and chat transcript
- The API key is not in the file
- A wrong password stops and says `Password rejected`
- `mcparser handoff` and `mcparser open-handoff`

### Not in this release

- The password is not recovered if it is lost
- A command-line query is still not a run

## 0.2.6 — 2026-10-07

The chat transcript stays in the case. The key does not.

### Added

- A completed ask stores the question, the vendor, the SELECT, and the answer in `catalog.sqlite`
- Opening the case puts those turns back in the AI Model pane
- `mcparser chats --case <dir>` and `mcparser save-chat`
- Copying the `.mcp` folder takes the transcript with it
- The API key stays in the OS keychain. It is not written to the case

### Proven

- Claude, question `is fsir an administrator?`, no rows for event ids 4672, 4732, 4728, 4756
- The pane restored that turn after a restart

### Not in this release

- A failed ask is not stored
- The transcript is not on Audit → Trail
- The installers are built by the tag workflow

## 0.2.5 — 2026-10-07

A run is part of the case. Audit lists the trail.

### Added

- A successful Run stores the SQL, the time, and the row count in `catalog.sqlite`
- Each run records the previous run id, so the list is a chain
- A hunt click labels the run. An editor run is labelled `query`
- Analyst name, stored on the run. The field stays in the window
- A click in Audit → Runs is a `replay`, not a second hunt
- Notes store a time. Audit → Trail lists notes and runs together
- Audit → Export trail writes `trail.csv`
- `mcparser save-run` and `mcparser runs`

### Not in this release

- A command-line query is not a run. Only the Run button writes the trail
- A trail line does not load the SQL. Audit → Runs does
- Chat is not on the trail
- New installer is built by the tag workflow when the runners accept the job

## 0.2.4 — 2026-10-06

Hunts are named SQL, filtered by MITRE tactic and technique. A click loads the query. Run still executes it.

### Added

- Hunts in the case pane: Successful logon, Network logon, Failed logon, Explicit credentials, Account created, Account changed, Special privileges, One account
- Tactic and technique selectors. The list shows only the hunts for that pair
- Case, Queries, and Hunts collapse
- Mappings: T1078, T1021, T1110, T1136, T1098, T1087

### Not in this release

- The other 20 or so Security-log hunts. This is the first set
- A note on a hunt is still a note on a record id

## 0.2.3 — 2026-10-06

The chat pane can use Grok, Claude, or OpenAI. The analyst picks the vendor. Each key is stored on its own.

### Added

- AI Integration menu. Connect Grok, Connect Claude, Connect OpenAI, Forget key
- AI Model pane with a vendor dropdown: Grok, Claude, OpenAI
- A vendor with no key says Configure this integration and no request is sent
- Claude calls `https://api.anthropic.com/v1/messages` with `claude-sonnet-4-5-20250929`
- OpenAI calls `https://api.openai.com/v1/chat/completions` with `gpt-4.1`
- Grok stays on `https://api.x.ai/v1/responses`
- Each key is encrypted with the macOS keychain or Windows DPAPI, in its own file: `grok-key.bin`, `claude-key.bin`, `openai-key.bin`
- Replies are prefixed with the vendor: `Grok:`, `Claude:`, `OpenAI:`
- The parser process does not inherit `XAI_API_KEY`, `ANTHROPIC_API_KEY`, or `OPENAI_API_KEY`
- The case file still stays on the machine. One SELECT, 50-row cap, confirm on the first ask

### Not in this release

- New installer. Build from `providers` to run it
- A failed vendor does not fall through to another

## 0.2.2 — 2026-10-06

A note is a record id and a sentence, stored in the case. Audit, then Notes, lists them after the fact.

### Added

- `mcparser save-note --case <dir> --record <id> [--sql <sql>] "<sentence>"`
- `mcparser notes --case <dir>`
- Notes stored in `catalog.sqlite`. The same record id replaces the sentence
- The note remembers the SQL that was in the editor when it was saved
- Click a result row to open the note sheet. The row must include `record_id`
- The grid shows a note column when `record_id` is selected
- Audit menu, Notes. The screen lists record, sentence, and query. A click loads that SQL and runs it

### Proven

- Record 51, the `fsir` account creation, can be marked as the start of the trail
- The note survives in the case folder

### Not in this release

- New installer. Build from `notes-in-a-row` to run it
- A note on a count query. There is no record id to attach it to
- Rendered provider messages

## 0.2.1 — 2026-10-06

Saved queries live in the case. Copy the `.mcp` folder and the queries go with it.

### Added

- `mcparser save-query --case <dir> --name <name> "<sql>"`
- `mcparser queries --case <dir>`
- Queries stored in `catalog.sqlite`, one name, one SELECT. The same name replaces the SQL
- Case pane lists saved queries. A click loads the editor. Run still executes it
- Save query asks for the name in the window. Electron does not show a browser prompt
- A relative case path in the window resolves from the repo, not from `ui/`

### Proven

- Security fixture re-ingested into `fixtures/data2.mcp`: 2261 events
- Saved query `fsir` returns 4720, 4722, 4723, 4724, 4738, 4624 (84), 4634 (8), 4647 (36), 4648 (43)
- The window lists `fsir` and `default` after Save query

### Not in this release

- New installer. Build from `saved-queries` to run it
- Query runs and notes are not stored yet
- Rendered provider messages

## 0.2.0 — 2026-10-06

Grok chat in the desktop app. Ask about the open case in plain language. The `.evtx` file and the DuckDB file stay on the machine.

### Added

- Grok menu between Window and Help: Connect Grok, Forget key, Show chat
- Chat pane: question, the SELECT that was run, and the answer
- Run on a reply copies that SQL into the editor and runs it with no row cap
- The key is encrypted with Electron safeStorage before it is written. macOS uses the login keychain. Windows uses DPAPI. The ciphertext is `grok-key.bin` in the app data folder, not in the case
- Forget key deletes that file
- First ask in a session asks the analyst to confirm that row text will leave the machine
- Only one SELECT is accepted. ATTACH, COPY, PRAGMA, and writes are rejected
- The local parser runs the SELECT with a 50-row cap. Those rows, the question, and the column names are what may be sent to `https://api.x.ai`
- The parser process does not inherit `XAI_API_KEY`

### Proven

- Security fixture, event 4624, `TargetUserName = SYSTEM`: 377
- Account `fsir`: 4720 created, 4722 enabled, 4738 changed, 4724 password reset, 4648 explicit logon from `127.0.0.1`
- A 403 before credits was a billing refusal. The same question succeeded after credits were added

### Not in this release

- New macOS or Windows installer. The 0.1.0 disk image and setup do not include the chat. Build from this branch to run it
- Signed or notarised macOS build
- Intel or x64 Windows installer
- Ubuntu package
- Rendered provider messages
- Saved chats

## 0.1.0 — 2026-10-05

First release. Offline `.evtx` ingest, SQL query, and desktop apps for macOS and Windows.

### Added

- Rust workspace: `evtx-read`, `model`, `case`, `cli`.
- `mcparser ingest --case <dir> <file.evtx> [more.evtx...]`
- `mcparser query --case <dir> [--format table|csv|jsonl] "<sql>"`
- `mcparser stats --case <dir>` for time range, channels, providers, and event ids
- Case directory with `events.duckdb` and `catalog.sqlite`
- Skip a file whose SHA-256 is already in the catalog
- Replace rows when the same path has a new hash
- Row columns: `source_sha256`, `record_id`, `event_id`, `channel`, `provider`, `computer`, `time_created`, `event_data`
- `event_data` stored as JSON, filterable with `json_extract_string`
- CSV query output includes column names
- Desktop UI in `ui/`: open an `.evtx`, create the case beside it, summarise the file, edit SQL, and export the grid as CSV
- Case summary: file name, size, SHA-256, event count, unique event ids, first and last time, channels, providers
- Menus: File, Edit, Window, Help. About names Daniel de Jager and links the repository and LinkedIn profile
- Unsigned macOS disk image, `McParser-0.1.0-arm64.dmg`, attached to this release
- Unsigned Windows installer, `McParser Setup 0.1.0.exe`, for ARM64 Windows. It runs on Windows 11 on Apple silicon. It is not an Intel build

### Proven

- Security fixture: 2261 records, 0 parse errors, 2261 mapped
- Event 4608 count 40, event 4624 count 583
- `TargetUserName = SYSTEM` on event 4624 returns 377
- Same-byte copy is skipped
- Replacing that path with the System sample leaves one source and 1881 rows
- Installed Mac app opens after the icon is no longer written into the packaged archive
- Windows ARM64 release parser builds with the Visual Studio 2022 ARM64 tools

### Not in this release

- Signed or notarised macOS build. Gatekeeper warns; right-click the app and choose Open
- Intel or x64 Windows installer
- Ubuntu package
- Homebrew, winget
- Rendered provider messages
- Shell, saved queries, query macros
- Automated `cargo test` locks for the fixture counts

Install and usage: [README.md](README.md).
