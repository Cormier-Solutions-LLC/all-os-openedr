# all-os-openedr portable CLI

From this directory, run `dotnet build -c Release` once with the .NET 10 SDK.
Run `dotnet bin/Release/net10.0/all-os-openedr.dll --help`. Examples assume this directory.
Try `python smoke.py` for a working assistant client and contract test.

Read anonymous Linux preview events.jsonl files offline. Counts only and no agent changes. Repeated IDs count once. Missing telemetry is unknown and gaps indicate incomplete observations. No endpoint components or binaries are redistributed.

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

Use the same framework-dependent Release output for both online delivery channels.
No runtime is bundled. This project neither registers an offer nor changes licensing.
Target Windows and Linux x64 and macOS arm64. Distribution requires separate qualification.
