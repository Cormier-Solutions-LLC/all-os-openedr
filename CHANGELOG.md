# Changelog

## 0.6.0 preview

- Rotate packaged core process logs locally and retain three backups during Wazuh forwarding outages.
- Verify both Debian 13 containment brokers before activation or managed login assignment and restore socket states if a readiness check fails.
- Include the core Wazuh process input in Debian and Ubuntu packages with bounded catch-up after the Wazuh agent restarts.
- Recover Debian signed executable policy updates interrupted between saving the checkpoint and switching the expected catalog digest.
- Recover completed gzip-compressed Wazuh alert rotations through the OpenSearch pipeline using a separate read-only replay input and cursor.
- Restore missing Debian workspace AppArmor profiles while offline and preserve profiles already loaded in enforce mode.
- Read historical agent health and export bounded, redacted event counts with the [portable CLI](portable-cli/all-os-openedr/README.md).

- Deploy the Kubernetes management preview through Rancher Fleet: beta from `main`, production from `release/**`, image on GHCR.
- Contain interactive Node.js sessions from enrolled Debian 13 terminals before the first prompt.
- Contain bounded Debian 13 Node.js projects and their local JavaScript and JSON dependencies through the enrolled shell.
- Contain standalone Node.js ES module files, eval, and noninteractive stdin in the Debian 13 enrolled shell.
- Contain Node.js eval, print, and noninteractive stdin source in the Debian 13 enrolled shell.
- Contain direct Node.js file operands in the Debian 13 enrolled shell, including scripts without a shebang or execute permission.
- Contain standalone Node.js scripts in enrolled Debian 13 workspaces and optionally block stock Node.js reads in those folders.
- Resume Debian health collection after a Wazuh collector restart and keep bounded local evidence for recovery across rotation.
- Report protected download intake outages independently of the launch broker and Wazuh forwarding.
- Preserve a local signed verdict checkpoint for offline recovery and continue rejecting old revisions when the active catalog is missing.
- Protect Debian 13 files and mounted shares from jobs started through `at` and `batch` while preserving standard job mail.
- Confine Debian 13 cron jobs for selected accounts, including writes to protected local and mounted directories with Wazuh offline.
- Enforce an AppArmor execution allowlist and protected-directory write rules for Debian 13 per-user services and timers.
- Validate a dedicated Debian 13 SFTP listener that confines transfers to a writable directory on a separate filesystem.
- Contain noninteractive OpenSSH command requests before the assigned Debian login shell evaluates them.
- Render and verify a per-account OpenSSH policy that stops user-owned startup hooks before the managed Debian login shell runs.
- Apply containment at normal Debian logins when an administrator assigns the managed Bash shell.
- Contain managed files passed to Debian's stock Bash, Dash, or sh from the enrolled shell.
- Seal and contain noninteractive shell source from standard input in enrolled Debian Bash sessions.
- Measure and contain Bash and Dash command strings launched from the enrolled Debian Bash shell.
- Measure and contain Python modules and packages launched from enrolled Debian workspaces.
- Start terminal Python sessions in containment before showing the first prompt in the enrolled Debian Bash shell.
- Apply local verdicts and containment to noninteractive Python source supplied on standard input in the enrolled Debian Bash shell.
- Apply local verdicts and containment to direct Python command input from the enrolled Debian Bash shell.
- Render a Debian AppArmor policy that blocks stock Bash, Dash, and Python script reads from enrolled workspaces.
- Contain unknown applications opened from enrolled Debian home workspaces in Nautilus and All OS OpenEDR Bash.
- Allow bounded reading sessions in approved Debian graphical viewers and dismiss Nautilus's opening dialog when containment starts.
- Open protected documents in approved viewers from Nautilus on Debian 13.
- Let enrolled Debian users read selected protected intake text and PDF documents through approved contained viewers.
- Contain explicit managed Python script filenames passed to Debian Python 3.13 from an enrolled Bash terminal.
- Check Bash startup files before loading them in the optional Debian shell and refuse executable expansion of startup filenames.
- Refuse to source managed Downloads and protected intake files into the caller's shell in the optional Debian Bash package.
- Contain regular script-file operands passed to the optional Debian Bash shell from enrolled Downloads or protected intake, including non-executable scripts.
- Keep stdout and stderr separate for contained commands in the optional Debian Bash shell, including pipelines and redirections.
- Ship an optional, versioned Debian 13 Bash package with corresponding source for offline containment of direct launches from enrolled directories.
- Include the systemd state of enabled kernel sensors in Debian endpoint health evidence and Wazuh alerts.
- Add opt-in Debian 13 amd64 process and socket evidence for cleartext HTTP GET and POST and FTP RETR over segmented TCP streams.
- Add opt-in Debian 13 amd64 DNS question evidence for outbound IPv4 and IPv6 UDP A and AAAA lookups, with process identity and resolver endpoints.
- Add opt-in kernel TCP connection evidence for IPv4 and IPv6 on Debian 13 amd64, with direction, process identity, socket lifetime, and Wazuh rules.
- Let enrolled Debian users open a selected executable in containment from the command line or a desktop application entry without administrator staging.
- Require IMA signatures for native execution and executable mappings of non-root-owned files by selected Debian users beyond the managed execution volume.
- Save a bounded export from a successful Debian containment session to a new user-selected file without granting the sandbox access to the destination.
- Open an explicitly selected document as a read-only snapshot from an enrolled Debian application without granting its host path.
- Let authorized Debian users provide input and receive plain-text output from opted-in contained commands through anonymous pipes.
- Observe selected file opens and socket creation results from contained Debian applications without altering enforcement.
- Look up the kernel-reported process tree and observed exec and exit events for a managed Debian containment launch.
- Record sandbox creation before the final launch decision and show both records through an authenticated, launch-scoped management endpoint.
- Give authorized Debian users a local launch client for administrator-staged applications on an IMA volume and record their caller UID in the containment audit event.
- Optionally require integrity approval for ordinary file reads on a dedicated execution volume, with a read exception for the managed containment service account.
- Run supported POSIX shell and Bash scripts in the managed Debian sandbox, with interpreter evidence in the launch record.
- Bind managed launches to an enrolled ext4 volume by UUID and require the kernel IMA approval attribute before permitting native execution from that volume.
- Run unknown executables inside an isolated environment when a managed Debian 13 service uses the local verdict launcher. Route launch decisions to Wazuh.
- Add kernel IMA execution approval for a dedicated Debian ext4 volume, with local SHA-256 approval and Wazuh appraisal failure alerts.
- Add opt-in Debian executable evidence from kernel event descriptors, with SHA-256, offline catalog verdicts, and Wazuh alerts for untrusted matches.
- Add opt-in Debian configuration change monitoring for selected system and user paths, with Linux Audit attribution and a Wazuh investigation rule.
- Add opt-in Debian file provenance with kernel file handles, rename pairs, process attribution, and Wazuh queue overflow alerts.
- Add opt-in Debian network isolation through Wazuh with signed endpoint-scoped approvals, audit records, and kernel-timed recovery.
- Add an optional Linux process connector service that captures fork, exec, and task exit events, links observed parents, and reports detected stream gaps to Wazuh.
- Add a Samba server policy for group-authorized writes from SMB clients, plus Wazuh rules for failed mutation requests.
- Add managed-workload file protection for local directories and mounted SMB shares, with separate writable output directories and Wazuh alerts for blocked file changes.
- Add opt-in AppArmor execution allowlists for Debian 13 managed workloads. The kernel enforces the allowlist offline, and Wazuh can alert when the workload is denied an executable.
- Add opt-in Debian 13 amd64 kernel Audit policy for protected-executable detection. An enrolled Wazuh agent can send the kernel event to a manager rule for operator investigation.
- Provide optional Audit rules for successful login-session executions, including processes that exit between polling samples.

## 0.5.0

- Publish versioned Arch Linux packages with pacman support for upgrading from nightly to stable.
- Reuse the hardened systemd service, leave startup opt-in, and retain event logs on package removal.

## 0.4.0

- Add a locally signed Alpine APK source build with a supervised, opt-in OpenRC service that runs as an unprivileged account.

## 0.3.0

- Add dedicated OpenSearch mappings, narrowly scoped forwarding and search roles, and an example retention policy.
- Route identical Wazuh alert replays by their original observation date and event ID. Provide a bounded persistent queue for interruption recovery.
- Verify the dedicated index route in a disposable Wazuh 4.14.11 lab, including restart recovery, restricted roles, and retention policy attachment.
- Run maintainer PR checks from the protected base workflow under the public fork's maintainer-only Actions policy.

## 0.2.0

- Add RPM source builds for Enterprise Linux and Fedora, with container checks for Rocky Linux 9 and 10 and Fedora 44.
- Require the maintainer identity again when a publication job is retried.
- Exclude nodes with untolerated taints from Helm scheduling calculations so a rollout can place its surge replica.
- Verify the Debian 13 systemd package lifecycle on amd64 and arm64.

## 0.1.0

- Add a Debian 13 package for unprivileged Linux process telemetry.
- Add a versioned plugin registry with explicit selection of locally installed plugins.
- Add direct Wazuh JSON ingestion, a Wazah OpenSearch routing guide, and a dedicated-index forwarding example.
- Add the read-only management container and a multi-replica Helm chart.
- Add the macOS installer stub and publish versioned preview artifacts with checksums and license notices.

Debian 13 container package checks, Wazuh rule tests, management API smoke tests, and a Kubernetes server-side dry run were used to qualify this preview. The project tracks systemd host and multi-architecture tests, live alert delivery, Kubernetes failover, and broader platform coverage.
