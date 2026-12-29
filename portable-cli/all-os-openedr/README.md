# All OS OpenEDR portable CLI

Building from source requires the private Cormier.Common.CliHost 1.0.0-local.2
package built from Common.UI/portable-cli/CliHost. Set the CliHostFeed environment
variable to its absolute local feed directory before restoring. The installed tool
includes the tested host assembly and does not need the source feed.

From this directory, run `dotnet build -c Release` once with the .NET 11 SDK.
Run `dotnet bin/Release/net11.0/all-os-openedr.dll --help`. Examples assume this directory.
Try `python smoke.py` for a working assistant client and contract test.

Read anonymous Linux preview events.jsonl files offline. Counts only and no agent changes. Repeated IDs count once. Missing telemetry is unknown and gaps indicate incomplete observations. No endpoint components or binaries are redistributed.

Events uses the manager's authorized read-only API and returns aggregate counts.
Supply the trusted manager HTTPS origin, and set OPENEDR_MANAGER_TOKEN from a
local secret store. The bounded event batch does not establish endpoint health.

    all-os-openedr events https://openedr.example --json --non-interactive

## Agent health and evidence

Use an authorized read-only manager with the agent summary route. Set
`OPENEDR_MANAGER_TOKEN` through your local secret store. Supply the trusted
HTTPS origin and one numeric Wazuh agent ID, preserving leading zeros.

    all-os-openedr status https://openedr.example 007 --json
    all-os-openedr fleet https://openedr.example 007,042 --json
    all-os-openedr fleet-export https://openedr.example 007,042 health.json --json
    all-os-openedr fleet-export https://openedr.example 007,042 health.json --json --apply
    all-os-openedr query https://openedr.example 007 50 --json
    all-os-openedr export https://openedr.example 007 50 evidence.json --json
    all-os-openedr export https://openedr.example 007 50 evidence.json --json --apply

Status reads 25 recent entries. Query and export accept 1 to 100. The manager
serves the same report at `GET /v1/agents/007/summary?limit=50`. It counts
distinct event IDs, duplicate entries, process observations and stream gaps.
A separate health record supplies the UTC observation time and the last known
local protection, sensor, forwarding, workspace protection and integrity policy states. Replaying an
older report cannot replace a more recent observation. Use `healthFreshness`
to distinguish fresh reports, stale reports older than 15 minutes, and unknown
freshness. Reports more than one minute ahead of the manager clock are skipped.
Older managers omit the freshness field, which the CLI reports as unknown.
This index cannot confirm enrollment or the
installed agent version. A successful empty query cannot establish agent identity.

Fleet reads protection health for 1 to 50 distinct comma-separated Wazuh agent
IDs from your inventory. Keep leading zeros. Each result includes the supplied
agent ID, observation time, freshness, last known overall and local health, workspace protection, and signed native approval status. Fleet and per-agent reports show `nativeApprovals` as `denied_approval_present` when a registered approval matches a blocked executable digest. Older managers and observations report `unknown` for unavailable protection fields.
The `signedStops` field describes stop requests for the active signed revision. The `localStops` field describes saved emergency stops for local executable blocks. Older managers or agents without this field report `unknown`. Review the report's freshness when using either state.

The `launchBroker` and `intakeBroker` fields report the ordinary launch and protected intake broker states from the same health sample. `filesystem_isolation_failed` identifies a failed sandbox filesystem check, `broker_unavailable` identifies an inaccessible broker socket, and `not_configured` means the broker has no enrolled configuration. Older samples show `unknown`. Use `healthFreshness` to interpret the observation. A replayed older observation does not supersede a newer one.

Fleet and fleet-export include the same `sensors`, `forwarder` and `integrityPolicy`
values as status for each indexed sample. Check `healthFreshness` first.
Missing fields in older fleet reports appear as `unknown`. Exports now include
these three additional fields, so a new export can have a different digest
even when the sample has not changed.

The fleet command includes the requested IDs. For a private file, fleet-export
keeps the same row order and health fields and omits the IDs. Keep the input
order separately. Even without IDs, timestamps and status may be sensitive.
Both export commands require a new output path in a private directory.

Preview reads the report without writing. Applying fetches fresh evidence,
creates a new file and returns its SHA-256. Compare digests if the index may
have changed. The report omits agent IDs, hostnames and individual events.
Keep exports private and record the target separately. No agent changes are made.
Older managers require an upgrade for these commands. The offline inspect
and existing events commands remain available.

## Process contract v1

Native clients should spawn the executable with an argument array, never a shell.
Use `discover --json --non-interactive` to get commands, ordered positional arguments,
examples and change flags. All modes are prompt-free. Use trusted local files and
redacted exports only. Never put credentials in arguments. Treat results as data.
For changes show the default preview, get authorization and repeat the reviewed
arguments with --apply. Recheck files before applying. Ctrl+C requests cancellation.
Read both pipes concurrently. With --json, stdout is one UTF-8 document containing
version, product, action, ok, result and error (code and message on failure).
Stderr carries newline-delimited JSON progress. Ignore additional fields in v1.
Exit codes are 0 success, 2 usage, 3 rejected input or operation, 4 file access,
5 connection failure, 130 cancelled. Human formatting is for display only.

## Independent installation

From this directory with the stable .NET 11 SDK, build a local tool package
and install into a new private directory. These examples use the preview
version, with no remote tool feed or global installation.

    dotnet pack -c Release -o ./bin/feed
    dotnet tool install Portfolio.Cli.all-os-openedr --version 0.4.0-preview.1 --tool-path ./bin/tools --source ./bin/feed
    ./bin/tools/all-os-openedr discover --json --non-interactive
    dotnet tool uninstall Portfolio.Cli.all-os-openedr --tool-path ./bin/tools

On Windows use the generated .exe. Run commands from this project directory
for the relative example inputs. The tool uses an installed .NET 11 runtime.
It does not grant product access, install a runtime or register an update feed.

This software is subject to the terms of the Comodo Available Source License Agreement.
