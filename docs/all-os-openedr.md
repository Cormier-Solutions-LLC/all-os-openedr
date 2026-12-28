# All OS OpenEDR preview

This software is subject to the terms of the Comodo Available Source License Agreement. See [the license](../LICENSE.md) and [redistribution notices](../NOTICE.md). Downstream distributions are free. Git history identifies the upstream code and downstream changes.

## Production interoperability and Windows distribution

CASL section 1.1(b) restricts use with third-party products. Section 1.4 permits MSSP and SOC use and service offerings. For a production Wazuh and OpenSearch deployment, record the operating organization, whether the deployment is part of its MSSP or SOC operations, and the applicable license basis in the interoperability ticket. Obtain separate permission when the intended use falls outside the grant. [Upstream CASL](https://github.com/ComodoSecurity/openedr/blob/main/LICENSE.md) · [Interoperability tracking](https://github.com/Cormier-Solutions-LLC/all-os-openedr/issues/26)

The upstream Windows build references Netfilter SDK through `nfwfpdrv.lib` and MadCodeHook through `madchook` and `madchookdrv`. Schedule A excludes both SDKs from the CASL grant. A downstream Windows package requires permission for the exact redistributable SDK components and a successful build from verified inputs. [Driver dependencies](https://github.com/ComodoSecurity/openedr/blob/30b36f203afbe5106c61812832bcd302d16c38fb/edrav2/iprj/edrdrv/build/vs2017/edrdrv.vcxproj) · [Windows common include and library paths](https://github.com/ComodoSecurity/openedr/blob/30b36f203afbe5106c61812832bcd302d16c38fb/edrav2/iprj/build/vs2019/common_libs_and_includes.props)

The upstream Windows snapshot at `30b36f203afbe5106c61812832bcd302d16c38fb` references 569 Git LFS objects, including prebuilt libraries, debug symbols, and build utilities. An upstream fetch of the Windows x64 release zlib library returned an LFS quota error. Recover build inputs from the upstream store when available or rebuild from the corresponding vendor source under its terms. A rebuilt input needs its own provenance and ABI verification. The Linux release-source archive carries the CASL and redistribution notice and excludes the upstream Windows build tree.

## Ubuntu LTS core collector

Install the versioned core `.deb` on Ubuntu 24.04 or 26.04 amd64, then explicitly enable the systemd collector.

```sh
version='<downloaded-version>'
sudo apt install "./all-os-openedr_${version}_all.deb"
sudo systemctl enable --now all-os-openedr.service
sudo systemctl status all-os-openedr.service
```

The collector writes process observations to `/var/log/all-os-openedr/events.jsonl`. The Ubuntu qualification covers clean install, service restart during a package upgrade, logging across a reboot, and evidence retention after purge. [Ubuntu qualification matrix](https://github.com/Cormier-Solutions-LLC/all-os-openedr/issues/18)

To repeat the lifecycle test on a fresh disposable Ubuntu VM, use two versioned core packages. After the prepare phase passes, reboot the VM before running the finish phase, which purges the package.

```sh
state=$(sudo mktemp -d /var/tmp/openedr-ubuntu-test.XXXXXXXX)
sudo sh scripts/qualify-ubuntu-systemd.sh prepare "$state" "$OLD_DEB" "$NEW_DEB"
# Reboot the disposable VM, then set state to the same directory.
sudo sh scripts/qualify-ubuntu-systemd.sh finish "$state"
```

## Debian 13

Use the versioned `all-os-openedr_<version>_all.deb` asset from the [GitHub releases](https://github.com/Cormier-Solutions-LLC/all-os-openedr/releases). From the source checkout, build it with `sh packaging/debian/build.sh "$(cat VERSION)" ./dist` on Debian.

```sh
version='<downloaded-version>'
sudo apt install "./all-os-openedr_${version}_all.deb"
sudo systemctl enable --now all-os-openedr.service
sudo systemctl status all-os-openedr.service
sudo head -n 1 /var/log/all-os-openedr/events.jsonl
```

The service runs as a dynamic, unprivileged user without network access. It emits process observations visible through procfs. Short-lived processes can be missed between polls. A restart may emit observations again with the same event ID for processes that are still running. The preview collects names and PIDs. Command lines, environment values and file content are outside this event contract.

The packaged core collector keeps a 16 MiB active log and three numbered backups. On its first rotation, it preserves an oversized log from an existing installation in `events.jsonl.1`. Later rotations move it through the normal backup sequence. Remove any separate rotation rule for the same log when upgrading. Verify that Wazuh follows the active file after it rotates. For an outage that spans a rotation, export the required original JSON lines from the retained backups and stage them for a separate recovery input. Verify the original event IDs and timestamps before retiring the staged copy. [Wazuh localfile restart behavior](https://documentation.wazuh.com/current/user-manual/reference/ossec-conf/localfile.html#only-future-events)

### Upgrade or remove the Debian packages

Install the newer versioned core package with `apt install`. If you use an optional Bash, Nautilus, Dolphin, or Thunar bundle, upgrade its matching packages with the core package. Check the endpoint's protection and confirm an enrolled account can still launch through the broker after the upgrade.

Before removing a managed endpoint, restore any OpenEDR login shells and site-managed SSH or scheduled workload configuration. Restore the previous Downloads location where enrollment changed it. Unload the [workspace AppArmor profiles](#deny-stock-interpreter-reads-in-enrolled-workspaces) and remove their boot configuration. Withdraw each account with `sudo all-os-openedr-enroll-intake withdraw USER`. Reboot after native IMA withdrawal so the updated rules replace the running ones. The package refuses removal while managed accounts, a pending native IMA reboot, or a workspace profile still require attention.

Remove any installed optional packages and then the core with `apt remove`. If you also purge the packages, operator-created catalogs, enrollment configuration, evidence logs, and intake files remain available for recovery. Handle the IMA boot policy and mounted intake according to the site's retention plan. Fresh endpoints without managed protection can go directly to package removal. [Debian package lifecycle](https://www.debian.org/doc/debian-policy/ch-maintainerscripts.html)

### Kernel process lifecycle

On a Debian host with the Linux process connector enabled, start the optional lifecycle service. It consumes kernel fork, successful exec, and task exit notifications, including processes that finish between polling samples. It runs without capabilities and uses a separate log path. Use the service in the host namespaces. Events from nested PID namespaces use host PID and thread ID values. [Linux process connector interface](https://github.com/torvalds/linux/blob/v6.12/include/uapi/linux/cn_proc.h)

```sh
sudo systemctl enable --now all-os-openedr-lifecycle.service
sudo systemctl status all-os-openedr-lifecycle.service
sudo head -n 1 /var/log/all-os-openedr-lifecycle/events.jsonl
```

Fork and exit events carry the kernel-reported parent PID and thread ID, and link to the parent's process identity when its birth was observed. The collector keeps a process identity while observed members of the thread group remain alive. Task exits record the raw Linux wait status and distinguish leader exits from worker-thread exits. Use the separate Audit collector for executable path evidence.

Each service start emits a new stream ID. Running processes whose births predate the stream can still emit lifecycle events with host PIDs. Their earlier process identities are unavailable in the new stream. Kernel event IDs incorporate boot ID, CPU, kernel sequence, and monotonic time. When the collector detects loss, it emits `process.stream_gap` and discards prior lineage so subsequent records do not inherit uncertain process identities. Review stream gaps before using the events for a complete timeline.

Merge the packaged `lifecycle-localfile.xml` into the Wazuh agent and install the packaged `110100-openedr_rules.xml` in the manager's local rules directory. Confirm rule IDs 110100 through 110103 are available. Rule 110102 covers lifecycle events and rule 110103 reports loss of continuity. The packaged service keeps a 16 MiB active file and three numbered backups. Rotation preserves the stream ID, and an existing oversized active file moves into the backup set on the next event. Remove any separate rotation rule for this path when upgrading and verify that Wazuh follows the active file. If forwarding is offline through a rollover, recent records can remain in the local backups.

The dedicated OpenSearch template indexes process and parent identities, stream IDs, exit wait status, and gap information. Install the updated template before creating new lifecycle indices. For an existing index, apply the additive fields to its mapping. Reindex lifecycle documents already stored before that mapping update if they need to participate in those queries. [OpenSearch explicit mappings](https://docs.opensearch.org/latest/mappings/)

### Investigate TCP connections

Enable the optional sensor on Debian 13 amd64 with the standard BTF-enabled kernel. Run it in the host PID and time namespaces.

~~~sh
sudo apt install bpftrace
sudo systemctl enable --now all-os-openedr-tcp.service
sudo systemctl status all-os-openedr-tcp.service
sudo tail /var/log/all-os-openedr-tcp/events.jsonl
~~~

On Debian 13, the package installs dedicated AppArmor profiles for TCP, DNS, containment activity and removable-copy tracing. On systems with AppArmor enabled, load the corresponding profile before starting a sensor. Each service and its tracing helper share their profile while the systemd capability limits and `NoNewPrivileges` apply.

The sensor records IPv4 and IPv6 TCP connect attempts that reach the kernel transmit path, outbound establishment, inbound acceptance, listening sockets, and TCP closure. It records local and remote addresses and ports where applicable. Direction describes the process's socket operation. Asynchronous events retain the identity of the connecting, accepting, or listening process. An outbound attempt followed by closure without establishment can also occur on connection refusal.

Use the Wazuh agent ID, boot ID, and `openedr_network_socket_id` to reconstruct a socket's timeline. Use `openedr_network_monotonic_ns` for event ordering and `openedr_network_namespace` to distinguish network namespaces. Match `openedr_file_actor_id` within the same agent and boot to join socket activity to file provenance. The process name is the group leader's kernel task name at capture time.

The service tracks socket activity observed after it starts. A listening socket can outlive the process that called listen, and an accepted socket may have lost its peer before acceptance. Early connect failures that never enter TCP transmission are outside this sensor's coverage. The sensor reads endpoint metadata without accessing packet payloads, including during encrypted TCP connections. [Linux TCP state handling](https://raw.githubusercontent.com/torvalds/linux/v6.12/net/ipv4/tcp.c) · [Debian bpftrace](https://manpages.debian.org/trixie/bpftrace/bpftrace.8.en.html)

Add the packaged `tcp-localfile.xml` to the endpoint and update `110100-openedr_rules.xml` on the Wazuh manager. Rule `110135` records TCP activity and rule `110136` reports detected evidence gaps. Apply OpenSearch template version 20 to new dedicated indices or add its TCP fields to active mappings. The local log holds a current 16 MiB file and three backups. Output is capped per process lifetime at 32 records per second, per Linux user at 64, and per endpoint at 128. The service reports detected buffer loss, socket tracking capacity, and output rate limits. Verify that your log collector follows the active file after rotation. [Wazuh localfile reference](https://documentation.wazuh.com/current/user-manual/reference/ossec-conf/localfile.html)

### Investigate outbound DNS questions

Enable the optional DNS sensor on Debian 13 amd64 with a standard BTF-enabled kernel and `bpftrace`. Run it in the host PID and time namespaces.

~~~sh
sudo apt install bpftrace
sudo systemctl enable --now all-os-openedr-dns.service
sudo tail /var/log/all-os-openedr-dns/events.jsonl
~~~

The kernel sensor observes standard single-question A and AAAA requests sent to UDP port 53 on IPv4 and IPv6. It records the question name, type, resolver address, source endpoint, network namespace, and the transmitting process's lifetime ID. The kernel passes only the question name and type to the collector and the event contains no response, DNS transaction ID, or EDNS record. Unusual label bytes are represented with three-digit decimal escapes. Review access to DNS evidence because question names can reveal internal services.

A client sending to a local stub and the stub sending upstream produce separate observations with the identity of the sender on each leg. Use the endpoint, boot, namespace, timestamps, and resolver addresses to reconstruct the observed activity. A cache hit that produces a new client-to-stub datagram still has a client record. Cache hits and resolver APIs that generate no network request have no DNS question record. The optional protocol sensor below observes plaintext TCP fallback. The TCP connection sensor can report connections used by encrypted DNS. Application-owned resolvers are covered when they send supported requests to port 53. [DNS wire format](https://www.rfc-editor.org/rfc/rfc1035.html) · [DNS question count](https://www.rfc-editor.org/rfc/rfc9619.html)

Merge the packaged `dns-localfile.xml` into the Wazuh agent and update `110100-openedr_rules.xml` on the manager. Rule `110137` reports questions and rule `110138` reports detected gaps. Apply OpenSearch template version 21 to new dedicated indices or add its DNS fields to current mappings. The DNS service uses the same retention and output quotas as the TCP service, with a separate log and budget.

### Investigate HTTP, FTP, and DNS over TCP

Enable the optional protocol sensor on Debian 13 amd64 with the standard BTF-enabled kernel and a unified cgroup hierarchy. The service compiles its packaged BPF source locally when it starts and observes the host cgroup hierarchy. Run it in the host PID and time namespaces.

~~~sh
sudo apt install clang-19 libbpf-dev libc6-dev linux-libc-dev
sudo systemctl enable --now all-os-openedr-protocol.service
sudo tail /var/log/all-os-openedr-protocol/events.jsonl
~~~

The sensor uses kernel socket and process lifetime identities. It observes IPv4 and IPv6 HTTP/1.0 and HTTP/1.1 GET and POST requests on outbound TCP port 80 and FTP RETR on outbound TCP port 21. Adjacent segments and retransmissions feed bounded stream parsers. The HTTP sensor follows Content-Length and chunked framing across requests on reused connections. FTP records the requested path and adds observed working-directory context from successful CWD or PWD replies. It preserves dot components because the server can resolve them through symlinks. After a successful CDUP, relative requests stay relative until a later reply provides a directory path.

Request records contain the method, endpoint tuple, and connecting process identity. When the bounded path can be represented, it is included. If only the method can be retained, the path scope is `unavailable`. This covers oversized paths and FTP arguments that resemble URLs. For HTTP, a valid hostname is retained with the represented path when available. The parser discards URL userinfo, queries, fragments, path parameters, credentials headers, and bodies from records. FTP credential commands and file contents are excluded from records. The collector processes bounded TCP bytes in memory and disables core dumps. Access controls on the evidence log also apply to hostnames and paths. [HTTP/1.1 message framing](https://www.rfc-editor.org/rfc/rfc9112.html) · [FTP control protocol](https://www.rfc-editor.org/rfc/rfc959.html)

DNS-over-TCP records cover single-question A and AAAA requests sent to port 53. The collector follows the two-byte message length across segments and reused connections. It retains the same question metadata as UDP and includes the TCP socket and its connecting process. DNS replies, transaction IDs, and trailing resource records are excluded from the evidence. DNS over TLS and DNS over HTTPS produce no DNS question through this parser. [DNS over TCP requirements](https://www.rfc-editor.org/rfc/rfc7766.html)

The application socket ID binds the kernel socket cookie to the observed connection. Match these records to the separate TCP connection stream using the Wazuh agent ID, boot ID, network namespace, process lifetime, endpoint tuple, and monotonic observation window. The actor represents the connecting process when other processes inherit or share its socket.

The sensor starts from an observed TCP handshake and releases tracking when the kernel closes the socket. Gaps, reordered segments beyond the observed sequence, or unsupported framing stop interpretation for the affected connection. IP fragmentation and IPv6 extension headers are outside the current packet parser. HTTP stops plaintext interpretation after a matching upgrade or a successful CONNECT, and FTP stops after the server accepts AUTH TLS. Rejected switches leave plaintext observation active. An invalid HTTP switch produces a stream gap. HTTPS and encrypted FTP payloads remain opaque. The TCP service can still report their connection metadata.

Merge the packaged `protocol-localfile.xml` into the Wazuh agent and update `110100-openedr_rules.xml` on the manager. Rule `110139` reports HTTP and FTP requests, rule `110137` reports DNS questions, and rule `110140` reports detected protocol gaps. Apply OpenSearch template version 22 to new dedicated indices or add its fields to existing mappings. The service applies separate packet quotas per process and account, along with the normal event quotas and log retention. The kernel tracks up to 128 active protocol socket actors per UID. Capacity warnings preserve already tracked connections. The stanza resumes unread events from the active 16 MiB log after the Wazuh collector restarts. A prolonged outage can leave earlier events in rotated files that require separate recovery. [Wazuh log collector configuration](https://documentation.wazuh.com/current/user-manual/reference/ossec-conf/localfile.html#only-future-events)

### Trace file activity on a mounted filesystem

The optional Debian file provenance service monitors an explicitly chosen filesystem recursively. It reports opens, accesses, modifications, metadata changes, closes, creations, deletions, execution opens, and renames. File IDs are derived from the boot, filesystem, and Linux file handle. Renames carry the kernel-reported source and destination names when both directory entries are available. Display paths use directory handles resolved at collection time. Use the file ID to follow a file through path changes. For a resolved path with non-UTF-8 bytes, decode `openedr_file_path_bytes` or `openedr_file_old_path_bytes` from hexadecimal to recover the exact path. These fields are absent for valid UTF-8 paths, including names with a literal backslash.

Choose a mounted filesystem dedicated to the data you want to observe. The service monitors the underlying filesystem instance, including activity through other mounts of that instance. Keep the collector log and forwarding queues on a separate filesystem so the forwarding pipeline cannot generate more events from its own writes. Begin with a dedicated ext4 volume and confirm the expected event volume and permissions before enabling forwarding.

```sh
printf 'OPENEDR_FILE_FILESYSTEM=/srv/openedr-provenance\n' |
  sudo tee /etc/default/all-os-openedr-file-provenance
sudo systemctl enable --now all-os-openedr-file-provenance.service
sudo tail /var/log/all-os-openedr-file-provenance/events.jsonl
```

The service uses `CAP_SYS_ADMIN` to open and mark the fanotify queue, then drops it before reading events. It keeps `CAP_DAC_READ_SEARCH` for path resolution and runs under a dynamic service account. File event details distinguish a kernel PID from a pidfd-verified process snapshot. A snapshot can supply observed real and effective UIDs and an actor ID that matches the polling collector's process event ID. Short-lived actors or unavailable credentials can leave only the kernel PID. These UIDs reflect the observation time.

Add the [file provenance localfile stanza](../integrations/wazuh/file-provenance-localfile.xml) to the enrolled agent and install the [OpenEDR rules](../integrations/wazuh/110100-openedr_rules.xml) on the manager. File activity uses rule `110105`. Rule `110106` reports a stream gap such as queue overflow. The kernel does not provide an exact dropped-record count for this queue. Install the current OpenSearch template before creating dedicated indices to query file IDs, both rename paths, and actor IDs. Template version 30 includes exact-match fields for the hexadecimal paths. Restrict access to the logs and indices because they can contain filenames and account identifiers.

The packaged file provenance service retains one 16 MiB active log and three numbered backups. The first rotation moves an oversized pre-upgrade log to `events.jsonl.1` with its original records intact. Later rotations age it out normally. Remove any separate rotation rule for this log. Replace the existing Wazuh stanza with the packaged version and restart the agent to enable active-file catch-up. When an outage spans rotations, recover any needed original JSON records from the numbered backups before they age out. Verify original event IDs and timestamps before retiring recovered copies. [Wazuh log collector settings](https://documentation.wazuh.com/current/user-manual/reference/ossec-conf/localfile.html#only-future-events)

Fanotify can coalesce operations. Rows with the same notification ID share one kernel report and observation time. Use that ID when counting notifications or interpreting operation order. Full-file read and write hashing, mapped I/O coverage, and remote changes on network shares need additional sensors. [Linux fanotify event semantics](https://man7.org/linux/man-pages/man7/fanotify.7.html)

### Investigate removable storage

On Debian, install `python3-pyudev` and enable the removable storage collector.

```sh
sudo apt install python3-pyudev
sudo systemctl enable --now all-os-openedr-removable-storage.service
```

The collector records USB block disks, other disks Linux flags as removable, and their partitions. USB monitoring requires a kernel with the USB controller and mass-storage drivers. Debian's standard kernel provides those drivers for this workflow. The collector reports attachment, removal, and mounts visible in its mount namespace. Startup snapshots use `device.present` and `device.mount_present`. A hash of the media's reported serial or WWN identifies it across connections. Serial-less media uses an attachment-scoped ID. Treat the identity as reported inventory data when investigating a device. Mount observations reflect the current mount table, so short transitions can coalesce.

Add the [removable storage localfile stanza](../integrations/wazuh/removable-storage-localfile.xml) to the endpoint and reload the [OpenEDR rules](../integrations/wazuh/110100-openedr_rules.xml) on the manager. Rule `110131` records device and mount observations. Rule `110132` records lost monitor continuity. Apply OpenSearch template version 18 to new dedicated indices or add the corresponding mappings to active ones.

Use file provenance on a mounted removable volume to trace its activity. Look for file events from the same Wazuh `agent.id` and `openedr_boot_id` within the mount window, and match `openedr_file_scope` to `openedr_device_mountpoint`. Match `openedr_file_filesystem_uuid` to `openedr_device_filesystem_uuid` when both are available. Use this UUID match on Btrfs because separate systemd mount namespaces can report different device numbers for the same volume. The Btrfs observation follows the source device named by the mount. For filesystems with a shared mount device number, `openedr_file_mount_device` and `openedr_device_mount_number` also provide a match when Linux does not report a UUID. Keep the mount window in either query because Linux can reuse device numbers and copied volumes can share a UUID. Apply the same media identity to follow the device across reconnections. [Debian mount information](https://manpages.debian.org/trixie/manpages/proc_pid_mountinfo.5.en.html) · [Btrfs mount example](https://btrfs.readthedocs.io/en/stable/btrfs-subvolume.html#mount-options)

#### Trace transfers to and from removable storage

The opt-in transfer sensor uses bpftrace and kernel BTF on standard Debian 13 amd64. Mount a designated ext4 filesystem on a fixed disk and one on removable media. Give each filesystem a distinct UUID and use dedicated paths in the host mount namespace. Install `bpftrace` and `python3-pyudev`. Set `OPENEDR_FIXED_VOLUME` and `OPENEDR_REMOVABLE_VOLUME` to those mount paths in `/etc/default/all-os-openedr-removable-copies`, then start `all-os-openedr-removable-copies.service`. The sensor checks both mount identities and discards the tracing state when either mount changes.

The shipped AppArmor profile grants directory access under `/media`, `/mnt`, and `/srv` so the sensor can check mount identities. For other locations, add directory read rules for the two canonical mount paths and their parent directories to `/etc/apparmor.d/local/all-os-openedr-removable-copies-sensor`, then reload `/etc/apparmor.d/all-os-openedr-removable-copies-sensor` before starting the service.

`file.copy_observed` identifies a successful `sendfile` or supported kernel `copy_file_range` transfer between two files. `file.copy_inferred` identifies a successful buffered write that matched a recent read made by the same thread using the same buffer, byte count, and sampled prefix and suffix. The samples stay in the kernel tracer. A match describes a byte range and can be part of a larger copy. Short or all-zero samples, explicit pipes, vectored I/O, memory mapping, and other mount namespaces are outside this sensor's coverage. Protect access to the logs, which contain local paths.

Merge the packaged `removable-copies-localfile.xml` into the Wazuh agent configuration and update `110100-openedr_rules.xml` on the manager. Rule `110133` reports a transfer with source and destination identities, paths and offsets, direction, actor identity and byte count. Rule `110134` reports a gap. In the search index, use the removable UUID, mount path on the removable side, Wazuh agent ID, boot ID, and observation window to link a transfer to the storage lifecycle. When the device reports a stable media identifier, match it as well. [Linux kernel file tracing](https://raw.githubusercontent.com/torvalds/linux/v6.12/fs/read_write.c) · [Debian bpftrace documentation](https://manpages.debian.org/trixie/bpftrace/bpftrace.8.en.html)

The tracer limits the normal event stream to 64 records per second and emits a separate gap when it drops records. It retains the current 16 MiB JSON log and three rotated files. Forward alerts promptly when you need longer retention.

The tracer preserves paths through Linux's 4 KiB pathname buffer. A transfer whose kernel path cannot be resolved produces a path collection gap. The alert includes the original path bytes in hex for filenames outside UTF-8.

### Identify files opened for execution

Enable the optional executable collector for a chosen local filesystem. Select its mount root. For example, use `/` to observe executables on the root filesystem. Separate filesystems such as a separately mounted `/usr` need their own watch. The kernel supplies an open descriptor for each reported object. The collector hashes up to 32 MiB from that descriptor and records SHA-256, size, file format, filesystem device and inode, and a path when available. Actor fields include the kernel PID and, when available, a separate process snapshot from the accompanying pidfd. The service drops all effective capabilities after installing the watch. [Linux fanotify event descriptors](https://man7.org/linux/man-pages/man7/fanotify.7.html)

For offline verdicts, prepare a JSON file in the following format. Replace the example digest with a verified SHA-256 from an executable you have classified. The catalog accepts lowercase 64-character hashes and the values `trusted` and `untrusted`.

```json
{"schema": 1, "verdicts": {"0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef": "trusted"}}
```

```sh
sudo install -o root -g root -m 0644 ./verdicts.json /etc/all-os-openedr-executable-verdicts.json
printf 'OPENEDR_EXECUTABLE_FILESYSTEM=/\n' | sudo tee /etc/default/all-os-openedr-executable
sudo systemctl enable --now all-os-openedr-executable.service
sudo tail /var/log/all-os-openedr-executable/events.jsonl
```

Ubuntu 22.04 ships AppArmor 3.0. Its parser cannot load the executable sensor's packaged AppArmor 4.0 profile with the named fanotify path. On a stock Ubuntu 22.04 system the optional sensor can still collect executable evidence. Check `openedr_health_sensor_executable` for `profile_not_enforced` while the sensor runs without the profile. The packaged Debian 13 sensor profile requires enforce mode for a healthy executable sensor.

The running sensor checks for catalog changes when it processes an execution-open event. Events record the catalog SHA-256 where available. A valid catalog with no matching digest yields `unknown`. A missing or rejected catalog, a missing descriptor, a file over the limit, or a file that changes during measurement yields `unavailable`. Hashes are snapshots of the reported object when the collector reads it. The open can precede a failed launch. Compare with a `process.exec` event when successful execution matters. Interpreter reads, such as opening a script as input to `bash`, are outside the execution-open event. Local verdicts are investigation evidence. Use the separate workload policy for enforcement.

Merge the [executable localfile stanza](../integrations/wazuh/executable-localfile.xml) into Wazuh and update the packaged `110100-openedr_rules.xml` on the manager. Reserve rule IDs `110107` for opens and `110108` for local untrusted matches. Queue overflow uses `110106`. Install template version 5 or add the new executable fields to existing dedicated OpenSearch index mappings before querying by digest or verdict. The collector computes verdicts locally while the Wazuh path is unavailable.

### Apply a signed executable verdict policy

Use a dedicated OpenSSH signing key on the policy administrator's workstation. Install the public key on each endpoint as an allowed signer under `/etc/all-os-openedr/executable-policy-signers`. Use a unique 32-character lowercase hexadecimal target per endpoint. Install `/etc/all-os-openedr/executable-policy.json` with `schema` set to `1` and `target` set to that ID. The directory and both files require root ownership and root-only write access. The broker and executable sensor must use `/etc/all-os-openedr-executable-verdicts.json` as their catalog.

An allowed signers entry uses the principal recorded in the signed document and the executable policy namespace.

```text
fleet-policy namespaces="all-os-openedr-executable-policy-v1" ssh-ed25519 <public-key>
```

Create a JSON document with `schema` set to `2`, the endpoint `target`, an increasing integer `revision`, the `signer` principal, and a `verdicts` object mapping lowercase SHA-256 hashes to `trusted` or `untrusted`. The complete document is limited to 1 MiB. Each revision specifies the full catalog. To restore older verdicts, sign those verdicts with a revision higher than the active revision.

```sh
# On the signing workstation.
ssh-keygen -Y sign -f ~/.ssh/openedr-policy -n all-os-openedr-executable-policy-v1 catalog.json

# On the enrolled endpoint, after transporting the exact document and signature.
sudo all-os-openedr-executable-policy apply catalog.json catalog.json.sig
sudo all-os-openedr-executable-policy status
```

The updater verifies the exact bytes and serializes approved writes. It saves those bytes in `/etc/all-os-openedr/executable-policy-checkpoint.json` before publishing the active catalog. Both files carry their revision through a reboot. Leave both files under the updater's control. The running sensor reloads the catalog when the active file changes. Subsequent broker decisions and executable observations report the same catalog digest. Signed denials also revoke existing native IMA hash approvals when the endpoint enrolls those approvals as described below.

If the active file becomes unavailable or publication is interrupted, run `sudo all-os-openedr-executable-policy recover` to publish the last verified local checkpoint. This operation runs offline and records its revision and digest. Recover a pending checkpoint before applying another catalog. An older or repeated signed revision is still rejected while the active file is missing. Endpoints upgraded from earlier versions create their first checkpoint when they apply their next higher signed revision. If an older installation loses its active file before it has a checkpoint, restore its last verified active catalog from the endpoint's trusted backup before applying a new revision.

#### Block a measured executable from the offline console

Use the SHA-256 from the containment record or `all-os-openedr-response local-launch-info`. Add `--stop-running` to request that the endpoint also stop matching live brokered launches.

```sh
sudo all-os-openedr-executable-policy local-block --sha256 "$digest"
sudo all-os-openedr-executable-policy local-blocks
sudo all-os-openedr-executable-policy local-unblock --sha256 "$digest"
```

Both broker sockets and the standalone launcher enforce the block, including when a catalog trusts that exact digest. It persists across reboots in `/etc/all-os-openedr-local-blocks.sha256`. Removing a local block restores normal catalog evaluation, including any signed denial. The commands require root and record changes in `/var/log/all-os-openedr-policy/changes.jsonl`. The launch audit includes the local block list fingerprint when a list is installed.

Managing an existing or new local block list creates `/etc/all-os-openedr-local-blocks.required` before publishing the list. Once that marker exists, a missing or invalid list produces `local_blocks_unavailable` for managed launches and both broker health checks, including with Wazuh offline. Back up both files and restore the last trusted list before retrying. Use `local-unblock` to clear entries. It leaves an empty list after the last block is removed. Endpoints that have never installed a local list can start without either file. On upgraded endpoints with a pre-existing list, a repeat of `local-block` for an existing digest records the requirement without changing the list.

With `--stop-running`, the endpoint saves the stop request before publishing the block and checks live launches after publication. The response checks the launch digest and the measured members of sealed interpreter projects. Confirmed stops appear in `/var/log/all-os-openedr-response/actions.jsonl`. An unconfirmed stop returns a failure status and keeps the block and stop request active. After restoring the local broker control channel, use `sudo all-os-openedr-executable-policy recover-pending`. The policy recovery service also retries saved requests when enabled. `local-unblock` cancels a saved stop for that digest. These controls work with Wazuh offline and apply to launches managed by either broker. For an enrolled native service process, use the separate process response procedure.

After applying a signed catalog with new denials and configuring the brokers with `all-os-openedr-enroll-intake use-signed-catalog`, run this root-only response to stop matching managed launches. It works with Wazuh offline.

```sh
sudo all-os-openedr-executable-policy stop-denied-running
```

The command uses the fully active signed revision and matches the original measured executable or sealed project member. Matching launches are stopped through their authenticated broker sockets, with per-launch response receipts. The JSON result identifies the revision and lists confirmed and unconfirmed stops. A nonzero status with unconfirmed IDs calls for repeating the check. The signed policy remains in effect for new launches. This response covers live brokered launches. For enrolled native processes, use the process response procedure.

On an endpoint whose brokers already use the signed catalog, apply a new revision and inspect or stop matching launches in one operation.

```sh
sudo all-os-openedr-executable-policy apply catalog.json catalog.json.sig --stop-running
```

The command verifies the catalog and checks the broker configuration before publication. It saves the stop request with the verified catalog digest. After successful activation, it checks running launches under the same policy lock. If any stop is unconfirmed, the command reports failure and leaves the denials active. If the policy recovery service is enabled, it retries the pending stops for that revision. You can also start `all-os-openedr-policy-recovery.service` or run `all-os-openedr-executable-policy recover`. Recovery discards requests for older revisions once a newer catalog is active. A rejected or incomplete policy update stops before acting on running launches.

If the endpoint has registered IMA approval paths on an enrolled execution volume, `local-block` also removes matching OpenEDR hash approvals there. The receipt reports the number removed. An incomplete receipt means the managed block is active and native approval reconciliation needs attention. Restore access to the registered paths and repeat the same `local-block` command. A blocked digest cannot receive a new approval through `all-os-openedr-ima approve`. After `local-unblock`, explicitly reapprove a registered file using the active trusted signed catalog to restore native execution. Other paths and non-OpenEDR IMA signature formats remain under the configured kernel policy.

On Debian, enable `sudo systemctl enable --now all-os-openedr-policy-recovery.service` to recover pending signed checkpoints and reconcile saved local blocks at boot. The service runs after local filesystems, checks local blocks even without a signed checkpoint, and retains a signed revision that is already active with matching metadata. It also checks registered IMA approvals against the active signed denials. After restoring files onto the enrolled volume, run the recovery service before returning workloads to service. Removals from an already active revision carry the reason `active_ima_reconciled`. An incomplete signed update or local block queues the enabled service. If either recovery fails, systemd retries after two minutes. A retry uses the current block list, so a digest removed in the interim stays removed. The service records the number of IMA approvals removed in the policy log. Check `journalctl -u all-os-openedr-policy-recovery.service -b` and the policy receipt for failures. If an interruption left the expected digest pointing to the still-active older signed catalog, boot recovery recognizes the newer verified checkpoint and finishes activation. Other digest conflicts need operator review before explicitly running `recover`.

The command writes applied or rejected receipts to `/var/log/all-os-openedr-policy/changes.jsonl`. Create the log with `sudo all-os-openedr-executable-policy status --record` before enabling the packaged [Wazuh localfile stanza](../integrations/wazuh/policy-localfile.xml). Reload the [Wazuh rules](../integrations/wazuh/110100-openedr_rules.xml) on the manager. Rule `110129` records policy receipts and `110130` alerts on rejected updates. Apply the current OpenSearch template to new dedicated indices or add its policy fields to the active index.

After upgrading an existing Wazuh agent configuration, replace its policy receipt stanza with the packaged version and restart the agent. The collector resumes unread receipts from the active file with a 16 MB catch-up limit. For a longer outage, check the local log for older receipts. Run `sudo all-os-openedr-executable-policy status --record` to emit a fresh receipt for the current policy revision when the original was missed. [Wazuh collector restart behavior](https://documentation.wazuh.com/current/user-manual/reference/ossec-conf/localfile.html#only-future-events)

#### Revoke registered kernel IMA approvals

On an endpoint that uses the IMA execution-volume policy, add an `ima_approvals` object to the existing root-owned `executable-policy.json`. Set `filesystem` to the enrolled ext4 mount root, `uuid` to its UUID, and `paths` to a list of up to 64 relative application paths. For example, use `["bin/managed-tool"]` for the file at `/srv/openedr-exec/bin/managed-tool`. Register root-controlled regular files with one hard link and no symbolic links in their path. Keep the health canaries outside this list.

An explicit `untrusted` verdict removes matching SHA-256 approvals created by `all-os-openedr-ima approve` for the registered files. The updater changes the inode approval without modifying the file contents. Other IMA approval formats, prior processes, and existing mappings have separate controls. The approval command and policy updater share a lock. For an enrolled volume, pass the active signed catalog to `all-os-openedr-ima approve` after any pending update has been recovered. A later `trusted` verdict requires an explicit operator approval before the file can execute natively again.

Apply and recovery use the same local checkpoint and work while Wazuh is offline. The updater saves and syncs the verified revision before switching the expected digest. It finishes the kernel approval changes before publishing the broker catalog. Broker and standalone launches using the shared signed catalog are blocked with `catalog_unavailable` while the active catalog differs from the expected digest. If the mounted volume or a registered file is unavailable, or IMA reconciliation fails, the command returns `2` and records an `incomplete` receipt with reason `ima_reconciliation_failed`. Wazuh rule `110141` alerts on that receipt. Restore access to the enrolled volume and files and run `sudo all-os-openedr-executable-policy recover`. A successful recovery restores new managed launches and records the number of approvals removed as `openedr_policy_ima_revoked`. Zero means the current reconciliation had no matching approvals left to remove. Use OpenSearch template version 26 or add that field to the dedicated active index. [Linux kernel IMA policy](https://github.com/torvalds/linux/blob/master/Documentation/ABI/testing/ima_policy)

### Kernel execution detection with Wazuh

On Debian 13 amd64, Linux Audit can detect a successful launch of a protected executable by a login identity other than the one you approve. Choose a real executable stored under an administrator-controlled path and use the numeric UID of the approved login account. Audit records the original login UID across privilege changes. The policy excludes processes whose login UID is unset, including many system services.

```sh
sudo apt install auditd
all-os-openedr-audit-rules \
    --protected-executable /usr/local/libexec/protected-tool \
    --approved-login-uid 1000 > openedr-execution.rules
cat openedr-execution.rules
sudo install -m 0600 openedr-execution.rules /etc/audit/rules.d/40-openedr-execution.rules
sudo augenrules --load
sudo auditctl -l
sudo auditctl -s
```

Replace the example path and login UID with your policy values. The command only prints rules, so review them before installation. Audit uses the first matching rule. Reconcile these rules with your existing audit configuration, including any earlier suppress rules, broad execution rules, or immutable policy. If the protected executable is replaced or moved, verify the watches against the new executable. To also collect successful executions from logged-in accounts at or above a given UID, pass `--observe-login-execs-from UID`. That option can generate substantial event volume. Monitor the Audit `lost` counter. Audit can record command-line arguments, so restrict access and set retention for both Audit logs and Wazuh data.

On the enrolled endpoint, merge the packaged `/usr/share/all-os-openedr/wazuh/audit-localfile.xml` into the Wazuh agent configuration if the agent does not already collect `/var/log/audit/audit.log` with the `audit` format. On the manager, install the packaged `110110-openedr-execution_rules.xml` in its local rules directory, confirm rule IDs 110110 through 110113 are available, and validate the manager configuration. Restart the agent and manager after changing their respective configurations. An unexpected login UID launching the protected executable raises rule 110110. Optional session execution events use rule 110111. AppArmor execution denials raise rule 110112. Denied file mutations under an OpenEDR AppArmor profile raise rule 110113. Both AppArmor rules retain the original audit record as evidence.

### Monitor changes to Debian configuration

Choose the existing files and directory trees that control services, scheduling, or user startup on the endpoint. For example, this monitors service overrides, system cron entries, and one user's service and shell configuration. Select paths that exist on the target host. The generator resolves symbolic links and emits rules for the resulting paths.

```sh
sudo all-os-openedr-audit-rules \
    --watch-config /etc/systemd/system \
    --watch-config /etc/cron.d \
    --watch-config /home/operator/.config/systemd/user \
    --watch-config /home/operator/.profile > openedr-configuration.rules
cat openedr-configuration.rules
sudo install -o root -g root -m 0600 openedr-configuration.rules /etc/audit/rules.d/41-openedr-configuration.rules
sudo augenrules --load
sudo auditctl -l -k openedr-config-change
sudo ausearch -k openedr-config-change -i
```

These rules report successful write access and attribute-changing operations. A write-capable open can be recorded before any write occurs. Audit records filesystem operations such as rename and unlink within the configured scope and retains the process, effective UID, and login UID when set. Ordinary reads and byte-level changes are outside this rule set. For directory trees, verify coverage after a mount or a watched directory changes. Check for earlier Audit rules that could win the first match and monitor the `lost` counter during normal endpoint activity. [Debian Linux Audit filters](https://manpages.debian.org/trixie/auditd/auditctl.8.en.html)

Reuse the Audit localfile stanza above. Reserve rule ID `110118` and update the manager's `110110-openedr-execution_rules.xml` before generating a benign change. Search the Wazuh alerts for `rule.id:110118`. The alert preserves the grouped Audit record, including additional paths on operations such as rename. Use the alert's executable, PID, user fields, and full Audit record to investigate. File contents are outside the alert. Roll back by removing `41-openedr-configuration.rules` and deleting only those rules with `sudo auditctl -D -k openedr-config-change`. Confirm `auditctl -l -k openedr-config-change` no longer lists the configuration watches. If the endpoint uses immutable Audit rules, schedule a reboot for the change to take effect.

For a systemd unit or drop-in, keep a known-good copy in a directory that only authorized administrators can access. Compare it against the current file after an alert, or run the comparison locally during a Wazuh outage.

```sh
sudo all-os-openedr-systemd-config-diff \
    /root/openedr-baselines/example-override.conf \
    /etc/systemd/system/example.service.d/override.conf
```

The JSON report includes the section, directive name, and whether it was added, removed, or changed. It omits directive values. The comparison keeps the order of repeated assignments, including empty assignments used as resets, and disregards standalone comments. Each input must be a regular UTF-8 file of at most 1 MiB. Use a reviewed baseline and check the Audit records for actor attribution. The comparison describes assignments in one file and does not evaluate the effective unit, resolve drop-in precedence, or link the net difference to an individual process. [Debian systemd configuration syntax](https://manpages.debian.org/trixie/systemd/systemd.syntax.7.en.html)

### Kernel execution approval on a managed volume

On Debian 13, Linux Integrity Measurement Architecture (IMA) can require an approved hash before direct execution or executable file mapping from a dedicated ext4 filesystem. The rules follow that filesystem's UUID. Use a separate volume for managed executable files. Keep the system root and operator tools on their existing filesystems. IMA enforces the policy in the kernel, including while Wazuh is unavailable. [Linux IMA policy](https://ima-doc.readthedocs.io/en/latest/ima-policy.html)

Mount the volume and prepare a root-owned verdict catalog using the schema in [Identify files opened for execution](#identify-files-opened-for-execution). Add `trusted` entries only for independently verified files. Approve the executable after placing its final bytes on the volume. The command checks the exact file against the catalog and records its SHA-256 in the kernel's `security.ima` attribute. Approval and revocation apply to that file object, including any hard links to it.

```sh
sudo all-os-openedr-ima approve --filesystem /srv/openedr-exec \
    --catalog /etc/all-os-openedr-executable-verdicts.json /srv/openedr-exec/approved-program
sudo all-os-openedr-ima policy --filesystem /srv/openedr-exec > openedr-ima-policy
cat openedr-ima-policy
```

On a host with a fresh IMA configuration and appraisal in enforce mode, stage and load the reviewed policy from a root-owned path outside the protected volume. On the standard Debian 13 kernel, loading a custom policy uses the available policy update for the current boot. A custom policy replaces optional built-in rules. If the host already uses IMA, incorporate these rules into its complete policy through the site's approval process. A host in IMA log or fix mode needs an enforce-mode boot for this workflow. Test an approved and an unapproved executable before depending on the volume.

```sh
sudo install -o root -g root -m 0600 openedr-ima-policy /root/openedr-ima-policy
printf '%s\n' /root/openedr-ima-policy | sudo tee /sys/kernel/security/ima/policy >/dev/null
```

To persist a tested custom policy on a fresh Debian host, have systemd load it at boot from `/etc/ima/ima-policy`. Retain the previous configuration. To roll back, restore the previous boot policy or remove the added file if there was no previous policy, then reboot. To withdraw one file's local approval, run `sudo all-os-openedr-ima revoke --filesystem /srv/openedr-exec /srv/openedr-exec/approved-program`. The next appraised operation uses the current file and approval. Approve copies that lack the attribute before execution. Code read as ordinary interpreter input is outside the direct execution and executable mapping hooks.

#### Require integrity approval for native code owned by ordinary users

Add `--appraise-user UID` for each ordinary account that needs native execution protection beyond the managed volume. The kernel requires an IMA signature for non-root-owned code when a direct launch uses or would acquire a selected real or effective UID. The rules also cover initial executable file mappings and deny adding execute permission to an existing file mapping in that scope. They apply to paths such as a user's home and download directories. Administrator-controlled root-owned tools retain their normal behavior outside the enrolled volume. Existing approval rules continue to apply on the enrolled volume. [IMA policy matching](https://github.com/torvalds/linux/blob/v6.12/security/integrity/ima/ima_policy.c) · [IMA execution and mapping hooks](https://github.com/torvalds/linux/blob/v6.12/security/integrity/ima/ima_main.c)

```sh
sudo all-os-openedr-ima policy --filesystem /srv/openedr-exec \
    --launcher-uid "$(id -u openedr-broker)" \
    --appraise-user "$(id -u USER)" > openedr-ima-policy
```

For account-only appraisal on a host without an enrolled volume, omit `--filesystem` and `--launcher-uid`. Use a dedicated broker UID outside the selected accounts when combining the policies. Review existing user software and confirm the IMA keyring and rules before enabling the policy. Verify a benign unsigned program, a file-backed executable mapping, and administrator-installed tools under a selected account. On an enrolled volume, also verify approved native execution and a managed containment launch. A denied direct launch remains denied. Use the enrolled broker entry point for a contained launch. Ordinary interpreter reads outside the managed volume, anonymous executable memory, and other executing accounts require separate coverage. Restore the previous boot policy and reboot to roll back the selected accounts.

When IMA rejects an executable after Linux has started replacing the calling process, the caller may report `SIGSEGV`. Check the matching kernel integrity denial to identify the policy decision. [Linux execve failure behavior](https://manpages.debian.org/trixie/manpages-dev/execve.2.en.html)

On a disposable Debian 13 endpoint, load the tested account policy and stop Wazuh before running the qualification fixture. Provide an enrolled non-root account, a second non-root account outside the policy, and a disposable directory on a mount that allows native execution.

```sh
sudo sh scripts/qualify-debian-account-ima.sh enrolled-user control-user /srv/ima-fixture
```

The fixture checks that the enrolled user can read an unsigned file for submission to containment and run an administrator-owned tool. It checks that the same user is denied direct execution and executable mapping of user-owned unsigned files. The second account runs and maps the same files as a positive control. [Account IMA qualification fixture](../scripts/qualify-debian-account-ima.sh)

For Wazuh alerts, install the packaged Audit dispatcher configuration and the separate JSON input. This keeps each IMA appraisal failure searchable even when the original Audit log groups it with syscall records for another Wazuh rule. The dispatcher records appraisal failures and IMA denials of changes to executable file mappings. It includes the raw record, path, failure cause, process ID, and login UID. Kernel appraisal mode determines whether an appraisal failure denies the operation. [Debian Audit plugins](https://manpages.debian.org/trixie/auditd/auditd-plugins.5.en.html)

```sh
sudo install -d -o root -g root -m 0750 /var/log/all-os-openedr-ima
sudo touch /var/log/all-os-openedr-ima/audit.jsonl
sudo chown root:root /var/log/all-os-openedr-ima/audit.jsonl
sudo chmod 0600 /var/log/all-os-openedr-ima/audit.jsonl
sudo install -o root -g root -m 0640 /usr/share/all-os-openedr/wazuh/ima-dispatch.conf \
    /etc/audit/plugins.d/all-os-openedr-ima.conf
sudo auditctl --signal reload
```

Merge the packaged `ima-localfile.xml` into the enrolled Wazuh agent. Update `110100-openedr_rules.xml` on the manager and verify rule ID `110119` is available. Install the current OpenSearch template to map IMA UID, login UID, Audit serial, and failure cause in new dedicated indices. Configure rotation for the JSON log with root-only file permissions. To stop forwarding, remove the installed Audit plugin configuration and reload Audit before removing the package.

### Pre-execution control for a managed workload

On a Debian 13 endpoint with AppArmor enabled, start a systemd service through `aa-exec --immediate` under a dedicated unprivileged user. The kernel checks the service and its descendants against the loaded allowlist before each executable launch, including while the management backend is unavailable. Enforcement applies within the assigned service context. Profile creation and attachment are explicit administrator actions.

Install `apparmor` and review the profile before loading it. The example uses a statically linked executable. Pass `--allow-library PATH` for each trusted library needed by a dynamically linked workload and `--read-file PATH` for needed input files. Pass `--write-file PATH` for individual existing output files. Use administrator-controlled directories for all approved code and avoid allowing generic interpreters or tools that can execute user-provided code. Use a separate profile and isolated VM for analysis of unknown candidates.

The profile restricts writes to the default journald socket. This example sends workload output to a dedicated file. Replace `workload-user` with the service account and its group in the examples. Linux Audit continues to record kernel denials separately.

```sh
sudo install -d -o root -g workload-user -m 0750 /var/log/all-os-openedr-managed
sudo touch /var/log/all-os-openedr-managed/workload.log
sudo chown root:workload-user /var/log/all-os-openedr-managed/workload.log
sudo chmod 0660 /var/log/all-os-openedr-managed/workload.log
sudo all-os-openedr-apparmor-policy --name workload \
    --allow-executable /usr/local/libexec/workload \
    --write-file /var/log/all-os-openedr-managed/workload.log > all-os-openedr-workload
sudo apparmor_parser -Q -K ./all-os-openedr-workload
sudo install -o root -g root -m 0644 ./all-os-openedr-workload /etc/apparmor.d/
sudo apparmor_parser -a -K /etc/apparmor.d/all-os-openedr-workload
sudo grep -Fx 'all-os-openedr-workload (enforce)' /sys/kernel/security/apparmor/profiles
```

Use canonical paths in the unit and add the following as a drop-in through `systemctl edit`. Preserve your service's approved arguments. Set `PrivateNetwork=yes` for workloads that require no network. The `--immediate` option enters the profile before the first executable is evaluated. A missing profile stops the service from launching the workload.

```ini
[Service]
User=workload-user
Group=workload-user
NoNewPrivileges=yes
StandardOutput=append:/var/log/all-os-openedr-managed/workload.log
StandardError=inherit
ExecStart=
ExecStart=/usr/bin/aa-exec --immediate --profile all-os-openedr-workload -- /usr/local/libexec/workload
```

Restart the service and verify a permitted launch, a denied launch, and graceful shutdown. The profile permits standard lifecycle signals from an unconfined service manager and permits normal signalling between processes in the same profile. Use a separate profile name for each workload. Stage updates outside `/etc/apparmor.d`, validate them with `apparmor_parser -Q -K`, and retain the last working profile outside that directory. To apply an update or roll it back, reload the chosen profile with `apparmor_parser -r -K PATH`, install the same file into its persistent location, and restart and retest the affected service. If loading or persistence fails, restore the last working profile in the kernel and on disk before restarting. The package leaves profile lifecycle under administrator control.

### Automatically contain unknown managed applications

Install `bubblewrap` and `python3-seccomp` on Debian 13 amd64. Configure a dedicated unprivileged service account and use the packaged launcher as the entry point for an administrator-managed service. Set its catalog path to the administrator-owned SHA-256 catalog described above. Each launch reads the current catalog, including when Wazuh is offline. An `untrusted` entry blocks the launch. A `trusted` ELF may run natively when the file and its ancestors are administrator-controlled. An unknown ELF, a trusted ELF from a writable location, or a supported shell script goes through the isolated launch path. An unavailable catalog or failed isolation blocks execution. Before starting a native program, the launcher checks that the catalog still matches the one recorded in its approval. If policy changes or becomes unavailable, the launcher records a block and a new launch must use the current policy.

Keep the service arguments and native environment under administrator control. Approve native execution only for applications that load administrator-controlled code. Keep interpreters and programs that accept user-supplied code out of the native approval catalog for this service.

For a service that requires native execution, add `--require-native` to `all-os-openedr-launch`. The launcher requires a trusted catalog verdict for an administrator-controlled ELF and applies the existing startup checks. If the file is ineligible for native execution, the launch stops before starting a sandbox. An explicit catalog denial still records `catalog_denied`.

On endpoints with stock-interpreter protection, the generated workspace policy assigns `/usr/bin/all-os-openedr-launch` to the enforced standalone profile. That profile keeps the workspace read restrictions and denies profile changes. After upgrading, refresh it with `sudo all-os-openedr-enroll-intake workspace-apparmor-profile --install`.

The standalone launcher sets the kernel's `no_new_privs` bit before loading policy or starting a workload. If the kernel refuses it, the launch is blocked and the decision records `no_new_privileges_unavailable`. Approved native launches and sandbox descendants inherit the bit. Keep `NoNewPrivileges=yes` in the service unit to cover its startup. [Linux no new privileges](https://manpages.debian.org/trixie/manpages-dev/PR_SET_NO_NEW_PRIVS.2const.en.html)

For an endpoint using [signed executable policy](#apply-a-signed-executable-verdict-policy), point the standalone service at `/etc/all-os-openedr-executable-verdicts.json`. The launcher reads the endpoint target and expected digest published by the signed policy installer. An enrolled service blocks launch if the target or digest is unavailable, the catalog fails either check, or the catalog reverts to the unsigned format. A separate administrator-owned local catalog can still use schema 1. Use the signed policy installer and the shared path for signed catalogs.

Use a dedicated service cgroup to bound the resources of the application and its descendants. Send standalone diagnostics to the journal. Customize this example before installing and starting the unit. Stop the managed service before restoring a prior catalog or entry point.

```ini
[Service]
Type=oneshot
User=openedr-workload
NoNewPrivileges=yes
ProtectHome=yes
TasksMax=64
MemoryMax=256M
CPUQuota=100%
ExecStart=/usr/bin/all-os-openedr-launch --catalog /etc/all-os-openedr-executable-verdicts.json --timeout 30 /srv/openedr-workload/program
StandardError=journal
```

The launcher hashes and copies the opened file before handing its sealed bytes to Bubblewrap. The isolated process starts with private file, network, IPC, and PID namespaces and a bounded scratch directory. A syscall filter denies socket creation, cross-process memory operations, and the Linux keyring system calls. The same keyring restrictions apply to contained broker launches and their descendants. [Linux keyring interfaces](https://manpages.debian.org/trixie/manpages/keyrings.7.en.html) The read-only view includes the captured program and three Debian amd64 glibc runtime files for static and basic glibc-linked ELF programs. The launcher discards isolated process I/O and returns its exit status. Desktop sessions, direct execution outside the launcher, and applications requiring other libraries or host data need additional controls and qualification. [Bubblewrap execution options](https://manpages.debian.org/trixie/bubblewrap/bwrap.1.en.html)

On a Debian endpoint with [stock interpreter protection](#deny-stock-interpreter-reads-in-enrolled-workspaces), refresh the generated policy with `sudo all-os-openedr-enroll-intake workspace-apparmor-profile --install`. Add `AppArmorProfile=all-os-openedr-workspace-standalone` under `[Service]` in the administrator-owned standalone unit and retain `NoNewPrivileges=yes`. The service's launcher and its descendants inherit the generated profile, including the workspace read denials. Use a dedicated service account and keep the unit and native application approval under administrator control. [Debian systemd service execution](https://manpages.debian.org/trixie/systemd/systemd.exec.5.en.html#AppArmorProfile=) · [Debian AppArmor execution modes](https://manpages.debian.org/trixie/apparmor/apparmor.d.5.en.html)

Use the offline qualification fixture on a disposable Debian 13 amd64 VM with the package installed. If stock interpreter protection is active, the fixture selects the generated standalone service profile. Provide a dedicated non-root test account, a disposable local directory, and a disposable mounted share directory. Both directories must be writable by the test account. Install `bubblewrap`, `python3-seccomp`, and a C compiler with static glibc support. Stop the VM's Wazuh services before running the fixture.

```sh
sudo sh scripts/qualify-debian-offline-containment.sh workload-user /srv/local-fixture /mnt/smb-fixture
```

The fixture also observes two concurrent contained apps and their children on Debian's default cgroup v2 hierarchy. Each app must independently create the same scratch filename. The fixture correlates both `sandbox_timeout` decisions to distinct launch IDs and PID namespaces, and verifies that all workload processes are gone while the service is still running. The protected files must remain unchanged. [Linux cgroup v2](https://docs.kernel.org/admin-guide/cgroup-v2.html)

The app and its child also try to truncate, rename, and delete a separate disposable file on each filesystem. The fixture checks from outside containment that both files still have their original contents and names. The approved launch successfully performs those operations on the same disposable files under the same account.

The offline launcher fixture also checks an editor-style atomic save. The unknown app and its child must leave both the staged and destination files intact. The approved control must replace the destination and remove the staged name.

When the disposable share server runs inside the same test VM, pass its backing directory as a fourth argument. Use the local directory that corresponds exactly to the mounted share directory. The fixture checks the server's copy after each verdict and verifies that the approved launch's changes reach the backing filesystem.

The share directory can be on a disposable SMB or NFSv4.2 mount. The test uses the same executable in a managed systemd service for each verdict. If per-account IMA appraisal is active, use a dedicated workload UID outside the appraised account list for this standalone launcher test. Test appraised users through the enrolled broker launch path. The unknown executable and its child must fail to open each protected file for reading or writing, create an IPv4 socket, open a process descriptor, or see a separate process started under the same host UID. The test sends no signals and makes no network connections. The unknown executable must complete a private scratch write while both protected files stay unchanged. Neither it nor its child can create a new file in either protected directory. The approved run creates a new file in both directories and the fixture verifies its bytes, including the server backing copy when supplied. An explicit deny, a missing catalog, and an inaccessible sandbox backend must block execution. The approved run verifies the same account can see the host process, open a process descriptor, create an IPv4 socket, and write both files. The unknown executable and its child must also fail to obtain a writable shared memory mapping of either buffered file. The approved control changes one byte through a shared mapping, flushes the change, and verifies the full contents on the client and in the optional server backing directory. The fixture checks the local decisions and requires Wazuh to stay offline. [Offline qualification fixture](../scripts/qualify-debian-offline-containment.sh) · [Debian PID namespace semantics](https://manpages.debian.org/trixie/manpages/pid_namespaces.7.en.html)

The Debian launch and protected intake socket workers and their descendants share `system-openedr.slice`. On cgroup v2, the slice starts reclaiming memory at 20% of installed RAM and caps combined memory at 25%, with swap disabled and up to 192 tasks. It uses CPU weight 50 relative to sibling services during contention. Each request also retains its own limits. Under memory exhaustion, systemd stops the affected request and its descendants. The user can retry after capacity returns. Review the effective limits with `systemctl show system-openedr.slice -p MemoryHigh -p MemoryMax -p MemorySwapMax -p TasksMax -p CPUWeight`. To tune for a site's workload, use a local drop-in for the slice. On a disposable enrolled Debian 13 endpoint, run `sudo sh scripts/qualify-debian-containment-budget.sh USER` with Wazuh offline to verify the shared limit and both brokers' recovery. [Debian systemd resource controls](https://manpages.debian.org/trixie/systemd/systemd.resource-control.5.en.html)

For a managed shell service, pass the script path directly as the launcher program, followed by its arguments. The launcher supports fixed dash and Bash shebangs or `env` aliases for `sh`, `dash`, and `bash`, with one optional `-e`, `-u`, `-eu`, or `-ue` option. Use `env -S` when specifying an option with an `env` shebang. The selected shell reads a non-executable copy inside the sandbox. The runtime supplies the selected shell and the Debian `/bin/sh` alias, with scratch storage for shell built-ins and child shells. Add `--allow-shell-tools` before the program path for a task that needs Debian's `cat`, `sort`, or `wc`. Launch records identify the selected interpreter and whether the shell tool grant was used. Direct interpreter commands outside the launcher remain outside this control.

For a named brokered application, set `"shell_tools": true` in its launch policy. For an enrolled download account, run `sudo all-os-openedr-enroll-intake download-shell-tools USER`. Add `--disable` to withdraw the grant. The same per-account grant covers the ordinary download and protected intake routes. Document input and export output still require their own grants. The sandbox mounts only the three named coreutils executables read-only and uses the existing file and network restrictions. A missing or invalid tool stops the granted shell launch with `shell_tools_unavailable`. [Debian coreutils package](https://packages.debian.org/trixie/coreutils)

On Debian 13 amd64, `all-os-openedr-launch --allow-python --catalog CATALOG /absolute/path/tool.py` enables contained Python 3.13 scripts for a managed service. Use `#!/usr/bin/python3`, `#!/usr/bin/python3.13`, or an equivalent `env` shebang. An optional `-u` is accepted. The launcher fixes the interpreter to the Debian `/usr/bin/python3.13` runtime and passes the sealed script copy as its input. It mounts the interpreter and standard library read-only and uses isolated Python startup with site initialization and bytecode writes disabled. Install the Debian `python3.13` package and keep its runtime administrator-controlled. Python packages installed in a virtual environment or in Debian's separate `dist-packages` directory stay outside the sandbox. Standard-library extensions that require extra native libraries use the administrator-approved shared library grants on the broker route. [Python command-line options](https://docs.python.org/3.13/using/cmdline.html) · [Debian Python package](https://packages.debian.org/trixie/python3.13)

Review the local JSON decisions, including SHA-256, catalog ID, disposition, exit code for isolated launches, and the sandbox supervisor PID when available. On enrolled endpoints, merge `containment-localfile.xml` from `/usr/share/all-os-openedr/wazuh/` into the agent configuration. Install the updated `110100-openedr_rules.xml` on the manager and reserve rule IDs 110120 through 110123. Configure log retention for the service's append file and restart the managed service after rotating it.

Bubblewrap reports the sandbox supervisor as its namespaces are created. The launcher writes an `executable.sandbox_created` record at that point, followed by the terminal decision with the same `openedr_containment_launch_id` and its own timestamp. A creation record can precede an isolation success, a timeout, or a setup failure. Treat a launch with only a creation record as awaiting a terminal decision. A local policy denial can have only a decision record. Each record has its own event ID so the forwarder retains both. Wazuh uses rule 110123 for creation and rules 110121 and 110122 for blocked and isolated decisions. [Bubblewrap status notifications](https://manpages.debian.org/trixie/bubblewrap/bwrap.1.en.html)

Install OpenSearch template version 13 for new dedicated indices. If the current write index already exists, ensure it has the `data.openedr_containment_launch_id` keyword and `data.openedr_containment_pid_namespace` long mappings, or use a new index before exercising the launch lookup. Search by the launch ID printed by `all-os-openedr-run` or shown on the Wazuh alert. The authenticated manager serves up to four matching records at `GET /v1/containment/<launch-id>`. For brokered launches, `openedr_requester_uid` identifies the authenticated caller and `openedr_uid` identifies the broker account. For standalone launches, `openedr_uid` identifies the account running the launcher. The lookup also returns the application alias, digest, outcome, and available sandbox identifiers. It excludes program arguments, paths, and workload I/O. Keep access limited to operators authorized for the dedicated index.

Enable the [kernel process lifecycle collector](#kernel-process-lifecycle) on the same endpoint and forward both logs under the same Wazuh agent. On an existing write index, add `data.openedr_containment_monitor_pid`, `data.openedr_containment_fork_after_ns`, and `data.openedr_containment_fork_before_ns` as long fields before recording new launches.

Use the same bearer token with `GET /v1/containment/<launch-id>/processes`. The manager finds the supervisor's kernel fork using the endpoint, boot, parent PID, and the launcher’s monotonic fork window. It follows parent process lifetime IDs from that fork and includes observed exec and task exit events. The response contains the root process ID, the available fork records, and the observed lifecycle events. Wait for the creation and fork records to arrive if the lookup reports `creation_unavailable` or `root_unavailable`. An ambiguous match is reported without linking unrelated processes. The response is bounded to 128 processes, eight descendant levels, and 256 exec or exit records. Short-lived processes can be visible through kernel events. Collection gaps and indexing latency can leave parts of the tree unavailable. [Linux process connector timestamps](https://github.com/torvalds/linux/blob/v6.12/drivers/connector/cn_proc.c)

#### Inspect file and socket results from a contained application

On Debian 13 amd64 with kernel Audit, BTF, and syscall tracepoints, install `bpftrace` and enable `all-os-openedr-containment-audit.service` before starting new application requests. Use `systemctl edit all-os-openedr-launch@.service` for ordinary launches and `systemctl edit all-os-openedr-intake@.service` for protected intake files and viewers. Add the following opt-in to the broker units you use.

```ini
[Service]
Environment=OPENEDR_CONTAINMENT_AUDIT=1
```

The delegated broker starts a fresh kernel Audit session under its dedicated account. The collector observes selected native amd64 file opens, socket creation, and socket pair creation when the binary or its supported shell, Python, Node.js, or Perl runtime starts inside the sandbox. It scopes capture to that Audit session and the sandbox mount namespace. The Audit session identifies the managed launch, and the launch record preserves the authenticated requester UID. This works alongside the existing sandbox and seccomp filter. If a kernel security setting prevents tracing or Audit session creation, the launch policy still runs. [Debian bpftrace reference](https://manpages.debian.org/trixie/bpftrace/bpftrace.8.en.html)

The service becomes active after Debian's bpftrace reports that it has attached the probes. If readiness is missing after 45 seconds or the tracer exits, systemd treats collection as failed and attempts a restart. Check the service journal and the `openedr_health_sensor_containment_audit` field to distinguish a collection outage from the broker's enforcement status. [bpftrace probe startup](https://github.com/bpftrace/bpftrace/blob/v0.23.2/src/bpftrace.cpp#L917-L985)

Merge the packaged `containment-audit-localfile.xml` into the same Wazuh agent configuration as the launch log. Reserve Wazuh rules 110124 for syscall results 110146 for collector lifecycle events, and 110147 for bpftrace delivery loss. Apply OpenSearch template version 35 or add `openedr_containment_audit_loss_after_ns` as a long to the active write index.

The local activity and timeline lookups and the management activity endpoint report `coverage_interrupted: true` and `partial: true` when a retained collector start or stop falls within the launch window on the same host and boot. Existing syscall records remain available. The local lookup works while Wazuh is offline and can report an interruption during a live launch. The management lookup requires both the launch's monotonic finish and the lifecycle records to reach the index. Older launches without a recorded monotonic finish cannot be checked after they exit. When bpftrace reports dropped events, the collector records a coverage interval from the tracer's start until it receives the notice. It includes the reported count when available. An overlapping launch on the same host, boot, and broker UID is marked partial, including a launch that finished before the notice arrived. The notice identifies a possible evidence gap for those launches. Containment enforcement continues independently of audit collection.

The containment activity collector keeps a 16 MiB active log and three backups with a single writer. An existing oversized log moves to the first backup on the next write and ages out through later rotations. Use the packaged `containment-localfile.xml` and `containment-audit-localfile.xml` stanzas together so Wazuh can recover the launch decision and its activity after the collector restarts. Replace both stanzas in existing agent configurations and restart the agent. Each input resumes unread records from its active file with a 16 MB catch-up limit. After a longer outage or activity log rollover, check the endpoint for earlier records and compare their event IDs against what arrived. [Wazuh collector restart behavior](https://documentation.wazuh.com/current/user-manual/reference/ossec-conf/localfile.html#only-future-events)

Use `GET /v1/containment/<launch-id>/activity` with the management bearer token. Each entry includes the operation, PID, result, and errno for a failure. For native `open`, `openat`, `openat2`, and `creat` calls the record can also include `openedr_containment_activity_file_access` with `read_only`, `write`, or `path_only`. The `write` value includes file creation or truncation requests. It describes access requested by the app, and the result still describes the open itself. For `openat2`, the collector reads the flags from the kernel copy when the function probe is available. Older records and calls with unavailable or unclassified flags can omit the category. Use index template version 27 or add the field as a keyword to existing write indices. [Linux openat2 behavior](https://manpages.debian.org/trixie/manpages-dev/openat2.2.en.html) · [Linux file open flags](https://raw.githubusercontent.com/torvalds/linux/v6.12/include/uapi/asm-generic/fcntl.h)

Socket and socketpair results include `openedr_containment_activity_socket_family` when the family is Unix, IPv4, or IPv6. Match the operation and result to distinguish a private Unix socket pair from a denied IP socket attempt. These records omit addresses, ports, and raw arguments. Older samples and other families can omit the field. Apply OpenSearch template version 29 or add the field as a keyword to the active write index.

On Debian 13 amd64, the collector records hard-link and symbolic-link creation outcomes for `link`, `linkat`, `symlink`, and `symlinkat`. These use the existing file mutation evidence with the operation, process ID, success or failure, and failure errno. The records omit link targets, destination paths, and file descriptors. Inspect a launch locally or replay selected retained event IDs when Wazuh is offline. [Debian hard-link calls](https://manpages.debian.org/trixie/manpages-dev/link.2.en.html) · [Debian symbolic-link calls](https://manpages.debian.org/trixie/manpages-dev/symlinkat.2.en.html)

On Debian 13 amd64, the collector also reports native `chmod`, `fchmod`, `fchmodat`, and `fchmodat2` results and the path, symlink, and descriptor variants of `setxattr` and `removexattr`. These events use the file class and `write` access category. They show whether the syscall succeeded and include the errno on failure. File paths, permission bits, attribute names and values, and file descriptors stay out of the record. A missing path inside the sandbox can produce a denial even when the corresponding host or share path exists.

The lookup returns up to 128 records and reports truncation when the collection limit is reached. At most 96 records can describe read-only or path-only opens, leaving room for writes, mutations, and network activity after interpreter startup. Use the result with the launch disposition and process tree. A failed open can indicate that a path was absent in the sandbox. File paths, raw syscall arguments, and workload data are omitted. An unavailable session or missing events indicate an evidence gap. Stop and disable the collector and remove the service drop-in to stop collection.

The packaged launcher and protected intake brokers share a local audit writer. The writer keeps a 16 MiB active `launches.jsonl` and three backups under `/var/log/all-os-openedr-containment`. A running broker submits each record to the writer, including its final decision after a rollover. The broker requires the writer to acknowledge admission and sandbox creation before permitting work to proceed. Wazuh continues to read the active path. For evidence that rotated during an outage, inspect the numbered files from oldest to newest and compare the original event IDs with the manager's records.

Before upgrading from a package that writes directly to this file, drain active containment sessions and move any custom standalone units that share the file to their own audit destination. The first new record rolls an oversized legacy file into the first backup without truncating it. Archive that backup separately if it must outlive normal retention.

To recover selected records that already rotated, compare the launch ID and the original event IDs with the manager. On the endpoint, look for collector coverage IDs in `coverage_event_ids` in either the local activity or timeline response. Use the launch ID and each missing event ID to stage the original JSON lines. Run the command as root and write to a new root-only file.

```sh
sudo sh -c 'umask 077; set -C; all-os-openedr-containment-evidence "$@" > /root/openedr-case.jsonl' sh \
  "$launch_id" --replay-jsonl --event-id "$missing_decision_id" --event-id "$missing_activity_id"
```

Launch decision and creation IDs contain 32 hexadecimal characters. Audit activity and collector coverage IDs contain 64. The command verifies syscall results against the launch's host, boot, UID, and kernel Audit session. A collector start or stop also requires a completed launch with a recorded monotonic finish. Its timestamp must fall within that launch's same-boot window for the matching host and broker UID. A loss notice can also be replayed for a completed launch in the same scope when its coverage interval overlaps the launch window. It writes complete records in the order requested and preserves their bytes, including IDs and timestamps. A missing ID, ambiguous match, or incomplete scan fails without emitting records. If an older oversized segment is outside the bounded scan or the log rotated during the read, inspect the source segments or retry after rotation.

Configure a separate, initially empty Wazuh recovery input. Wait for logcollector to report that it is monitoring the path, then append the staged records. Confirm delivery by event ID and remove the temporary input. [Wazuh rollover recovery procedure](https://github.com/Cormier-Solutions-LLC/all-os-openedr/wiki/Debian-13-and-Wazuh#recover-launch-decisions-after-log-rollover)

A local administrator can inspect one launch while Wazuh or the manager is offline. Use the 32-character launch ID printed by the broker or recorded in `launches.jsonl`.

```sh
sudo all-os-openedr-containment-evidence LAUNCH_ID
```

The command returns the retained launch decision and up to 128 redacted activity records from the same host, boot, broker UID and kernel Audit session. It reads the active logs and up to three numbered backups, scanning at most the newest 16 MiB of each file. `partial` indicates a read limit, skipped non-JSON or incomplete lines, or a rotation during the lookup. This can include diagnostics in the launch log. `truncated` indicates the activity limit was reached. An unavailable launch or ambiguous session returns exit status 1. Invalid input, insufficient privileges, and unsafe or unreadable logs return status 2. A running launch can have a sandbox creation record before its final decision is available. Older launches can age out of local retention.

The collector also records direct file mutations through `truncate`, `ftruncate`, `rename`, `renameat`, `renameat2`, `unlink`, `unlinkat`, `mkdir`, `mkdirat`, and `rmdir`. These calls report `write` access with the actual syscall result and any errno, using the existing event budget and fields. An isolated scratch-file mutation can succeed while a protected path remains inaccessible. [Linux amd64 syscall table](https://raw.githubusercontent.com/torvalds/linux/v6.12/arch/x86/entry/syscalls/syscall_64.tbl)

File timestamp operations (`utime`, `utimes`, `futimesat`, and `utimensat`) and space allocation (`fallocate`) use the same evidence format. The collector omits paths, file descriptors, requested timestamp values, allocation modes, offsets, and lengths.

An `mmap` record reports whether a file-backed `MAP_SHARED` or `MAP_SHARED_VALIDATE` request with `PROT_WRITE` succeeded. This records creation of a writable mapping. A later store or flush is a separate action. Anonymous, private, and read-only mappings remain outside collection. The record contains the result and any failure errno, with no address, file descriptor, path, or contents. When containment denies the initial file open, that denial remains an open event. [Debian mmap behavior](https://manpages.debian.org/trixie/manpages-dev/mmap.2.en.html)

On a disposable Debian 13 amd64 endpoint, enable collection for both brokers and use an account enrolled in ordinary downloads and protected intake. With Wazuh offline, run the fixture against disposable ext4 and mounted SMB or NFSv4.2 directories writable by that account. Install a C compiler with static glibc support and use a kernel with the `do_sys_openat2` function probe. The fixture checks both broker routes, correlates the app and child through the launch Audit session, and verifies the protected files retain their original names and contents. Each process writes through a shared memory mapping in its private scratch space. The Audit records confirm that the read-write opens needed for the same mapping on both protected files are denied. The same account then persists mapped and ordinary writes to both files and creates and removes directories outside containment.

```sh
sudo sh scripts/qualify-debian-containment-audit.sh workload-user /srv/local-fixture /mnt/smb-fixture
```

If the lab can access the server's local filesystem, pass the server directory that corresponds exactly to the mounted test directory as the fourth argument. For a mounted subdirectory, pass the matching server subdirectory. The fixture compares the mounted canary with its server-side copy before and after the launches and verifies that the control write reaches the server.

```sh
sudo sh scripts/qualify-debian-containment-audit.sh workload-user /srv/local-fixture /mnt/nfs-fixture /srv/nfs-export
```

Enable the packaged lifecycle service before launching a workload to inspect its local process tree. The command reads retained events from the service's private log directory. It matches the launch to its supervisor's kernel fork and follows process lifetime IDs from the same boot and collector stream.

```sh
sudo all-os-openedr-containment-evidence LAUNCH_ID --processes
```

The tree has the same process, depth, and event caps as the manager lookup. It reads at most 65,536 recent matching lifecycle records within the existing per-file byte limits. `partial` also marks a recorded gap in the selected collector stream. Ambiguous or missing roots return exit status 1 with a status in the JSON response.

Containment audit records include `ptrace`, `process_vm_readv`, and `process_vm_writev` under the `process` activity class. They include the originating process, the operation and its result, and the errno for a failure. Target process IDs, addresses, and transferred data are omitted.

With both lifecycle and containment audit collection enabled, use `--timeline` to inspect process starts, execs, exits, and redacted audit activity in kernel timestamp order. The launch decision appears separately with both source statuses. The command assigns a process ID to an audit event only when its PID and timestamp match exactly one observed lifetime. A child's recorded fork can confirm that its identified parent was still running at the time of the fork. Operations past the last observation count under `unattributed_activity`, including some operations from processes that are still running. The existing per-source result caps and evidence gap indicators apply.

The local lifecycle lookup excludes process records with a verified kernel timestamp before the recorded launch window. The collector summarizes newly rotated log files so the lookup can skip closed segments with no matching lifecycle evidence. It scans older segments and segments with missing or outdated summaries normally. Stream gap markers still inform the timeline's `partial` indicator, including gaps that occurred before the launch. The JSON log format and Wazuh input stay the same.

```sh
sudo all-os-openedr-containment-evidence LAUNCH_ID --timeline
```

For a still-running brokered launch, add `--live` to authenticate the local containment broker and recover its acknowledged sandbox creation record. This allows the timeline to use retained lifecycle and Audit events after the creation record rotates out of the local launch log. The response reports `anchor_source: live_broker` and marks the result partial when it recovers a missing anchor. The command refuses conflicting creation records and keeps the normal evidence limits and redaction. It requires root and works while Wazuh is offline.

For an ended launch, use the ordinary timeline without `--live`. If the creation record aged out and the final isolated decision still contains the sandbox identity, fork window, and Audit session, the lookup uses that decision to find retained process and Audit evidence. The result reports `anchor_source: retained_decision` and `partial: true`. The same decision can support selective replay of retained activity by event ID. The lookup cannot return records that have aged out.

#### Use the launcher with a kernel-protected execution volume

Apply the [IMA volume policy](#kernel-execution-approval-on-a-managed-volume) before deploying this service. Read the chosen ext4 volume's UUID with `findmnt -nr -o UUID --mountpoint /srv/openedr-exec`. Put that value in the launcher command and require the mount in the unit. The example replaces the service's previous launch command.

```ini
[Unit]
RequiresMountsFor=/srv/openedr-exec

[Service]
ExecStart=
ExecStart=/usr/bin/all-os-openedr-launch --catalog /etc/all-os-openedr-executable-verdicts.json --execution-volume /srv/openedr-exec REPLACE_WITH_VOLUME_UUID /srv/openedr-exec/program
```

The launcher checks the mount, UUID, and opened file's device before it runs the program. A trusted file must also have the matching approval from `all-os-openedr-ima approve`. Native execution uses the original file descriptor, so the kernel still appraises that file. Unknown files run from a sealed copy in the isolated environment. The UUID is included in the launch decision. Use the [signed denial workflow](#revoke-registered-kernel-ima-approvals) for registered native approvals. To withdraw an approval locally, stop the service, revoke the IMA approval, update the catalog, and restart the service.

Add `--contain-only` before the program path when a managed service must run inside containment on every launch. Use the enrolled ext4 filesystem's mount root for `MOUNT`. The program and its parent directories must be administrator-controlled. To stage a program on a `noexec` mount, make it executable by its root owner. Even an approved digest runs inside the sandbox with this option. The mount's native execution restriction stays in force.

After each deployment or boot-policy change, verify on the endpoint that a benign unsigned file on the volume is denied when launched directly and runs in isolation through the managed service. Verify that the enrolled service blocks execution when the volume is unavailable or replaced. This option validates the volume and its local approval attribute. The boot-time IMA policy supplies the direct-execution enforcement.

#### Protect interpreter reads on the enrolled volume

Use `--launcher-uid` when ordinary file opens should also require IMA approval. Set `User=openedr-workload` in the managed service and reserve that fixed non-root UID for the administrator-managed launcher. Keep interactive logins and delegation to that account disabled. Stage files and apply approvals as root. Ordinary non-root processes need valid IMA approval to open a file for reading, including when passing it to an interpreter. The launcher account can read an unsigned candidate and execute its snapshot inside the sandbox. IMA still appraises direct execution and executable mappings for that account.

```sh
sudo all-os-openedr-ima policy --filesystem /srv/openedr-exec \
    --launcher-uid "$(id -u openedr-workload)" > openedr-ima-policy
```

Review and load the generated policy using the IMA procedure above. This covers file reads throughout the selected filesystem, so keep ordinary data and application state on other volumes. Apply it at boot before user services acquire file descriptors. Verify that an ordinary account can open an approved fixture, that its shell cannot read an unsigned fixture, and that the managed service still isolates the unsigned fixture. The kernel records appraisal failures for the existing Wazuh rule `110119`.

#### Allow ordinary users to request contained launches

On Debian 13 amd64, install Bubblewrap and the Python seccomp bindings. Create a locked, dedicated broker account with a stable UID and a separate group for users allowed to request launches.

Each packaged broker request, including protected intake, has a systemd CPU quota of one logical CPU's worth of time. The broker, app, and its descendants share that quota along with a 256 MiB memory cap and a limit of 48 tasks. These limits apply per request while Wazuh is offline. [Debian systemd resource controls](https://manpages.debian.org/trixie/systemd/systemd.resource-control.5.en.html)

```sh
sudo useradd --system --user-group --no-create-home --shell /usr/sbin/nologin openedr-broker
sudo groupadd --system openedr-launch
sudo usermod -aG openedr-launch USER
sudo install -d -m 0750 -o root -g root /var/log/all-os-openedr-containment
sudo all-os-openedr-ima policy --filesystem /srv/openedr-exec \
    --launcher-uid "$(id -u openedr-broker)" > openedr-ima-policy
```

Apply the policy at boot with the volume enrolled as described above. Keep the staged programs and their parent directories root-owned with group and other writes disabled. Make the root-owned verdict catalog readable by the broker. Install the following policy as `/etc/all-os-openedr-launch.json` with owner `root:openedr-broker` and mode `0640`. Use the volume's actual UUID and the UID from `id -u USER`.

```json
{
  "schema": 1,
  "filesystem": "/srv/openedr-exec",
  "uuid": "REPLACE_WITH_VOLUME_UUID",
  "catalog": "/etc/all-os-openedr-executable-verdicts.json",
  "applications": {
    "my-app": {"program": "my-app", "uids": [1000], "arguments": [], "interactive": true, "document": true, "export": true}
  }
}
```

Enable the listener with `sudo systemctl enable --now all-os-openedr-launch.socket`. After signing in again to pick up group membership, the authorized user can run `all-os-openedr-run my-app`. Local Unix credentials identify the caller. The policy identifies authorized UIDs, paths relative to the enrolled volume, and fixed arguments. The client prints the decision and audit ID and returns the contained program's exit status. Each allowed launch uses the sandbox, including for a catalog-trusted program. Keep the broker UID reserved for this service and update the policy before removing or reassigning a caller UID.

Set `contain_only` to `true` on an enrolled application to allow staging it on a managed `noexec` volume. Use the filesystem's mount root in the policy. The broker reads and measures the staged file from that volume and runs a sealed copy under the existing isolation controls.

The broker stops the contained process tree if the requesting client disconnects, including when the client runs the default noninteractive command. It records `client_disconnected` locally. A client that stays connected receives the application's exit status.

The broker gives private Weston up to 12 seconds to answer its startup probe. If the connection closes, times out, or returns an invalid response during startup, the broker refuses the launch before the application runs. If an attached private Weston or Xwayland server closes during the launch, the broker stops that sandbox and records `graphical_display_disconnected`. Check the host compositor's logs for the underlying display error. The Debian concurrent-window qualification used a host Weston desktop shell. A host Weston kiosk shell can reject nested windows when several are forced to fullscreen at once.

Set `interactive` to `true` for applications that need line-oriented input and output. The user can type input with `all-os-openedr-run --interactive my-app` or select a readable input file with `all-os-openedr-run --interactive my-app < document.txt`. The sandbox sees anonymous pipes. Its filesystem, network, devices, and process namespace use the same isolation policy. Standard output and error are combined as plain UTF-8 text, with terminal controls replaced and a 256 KiB output limit. The launch decision and audit ID go to standard error. Use this mode for line-oriented commands that finish within 30 seconds. Ctrl+C, disconnecting the client, and exceeding its output limit end the session. The default launch keeps input and output disconnected.

For a software-rendered Wayland application, install `weston`. Set `graphical` to `true` on the staged application and run `all-os-openedr-run --graphical my-app` as the enrolled user from a local Wayland session. Add the needed Debian libraries to that application's `libraries` settings. A basic Wayland client needs `libwayland-client.so.0` and `libffi.so.8`. The broker starts a private Weston kiosk window under its dedicated service account. Only Weston receives the connection to the host compositor. The sandbox gets a separate broker-created Wayland connection and retains its private file, device, and network namespaces. Named graphical sessions default to 30 seconds. To grant more time, set `"graphical_session_seconds": 120` in the named application entry. The broker accepts integers from 30 to 600 and stops the sandbox when the deadline expires or the display or client disconnects. The setting applies only to graphical launches. The command also accepts the staged application's configured document and export options. [Debian Weston manual](https://manpages.debian.org/trixie/weston/weston.1.en.html)

Set `document` to `true` for an application that takes a document path as its last argument. An authorized user can run `all-os-openedr-run --interactive --document "./document.txt" my-app`. The client reads a regular file up to 8 MiB with the user's permissions. The sandbox receives a seekable, read-only snapshot at `/run/openedr/document` and the original host path stays outside the sandbox. The broker records its launch decision without the document name or contents. Omit `--interactive` for applications that can run without terminal I/O. [Linux file sealing](https://manpages.debian.org/trixie/manpages-dev/memfd_create.2.en.html) · [Bubblewrap file binding](https://manpages.debian.org/trixie/bubblewrap/bwrap.1.en.html)

For an application that compares two files, pass `--document` twice in the required argument order. The snapshots appear as `/run/openedr/document` and `/run/openedr/reference`. Each has its own 8 MiB limit and both are read-only. If an export is also selected, its path follows both inputs and requires the existing separate export grant. The same two-input option works with `--download` on both brokers for accounts with the document grant. The managed desktop viewer selected by `--intake-document` opens one file. The launch record contains the number of document snapshots, and OpenSearch template version 31 maps that count for queries.

Set `"python": true` on an enrolled application to allow a staged script with a supported Python shebang. For a script that accepts an input path and writes to an output path, enable `document` and `export` on the same entry. An enrolled user can run `all-os-openedr-run --document "./data.json" --export "./result.json" my-app`. The sandbox still uses the existing network, syscall, and namespace controls. The record identifies the interpreter as `python3.13`. Keep the managed volume's IMA read appraisal enabled for the enrolled accounts to protect that script from direct interpreter reads.

An administrator can grant a staged application up to 16 additional Debian amd64 shared libraries using its `libraries` list. Install the required packages from the Debian repositories. Specify each required library, including transitive dependencies, by its installed name under `/usr/lib/x86_64-linux-gnu`. The broker checks the directory, resolved files, and symlinks and mounts each approved file read-only at its named path. Existing base runtime files remain reserved. A missing or unsafe library blocks the launch with `runtime_library_unavailable`. The default exposes only the existing minimal runtime. [Debian dynamic linker](https://manpages.debian.org/trixie/manpages/ld.so.8.en.html) · [Bubblewrap read-only binds](https://manpages.debian.org/trixie/bubblewrap/bwrap.1.en.html)

For example, install Debian's `jq` package and stage `/usr/bin/jq` as a root-owned `jq` binary on the enrolled volume. Add this entry to `applications` and run `all-os-openedr-run --interactive --document "./data.json" jq` as the enrolled user. [Debian libjq1 files](https://packages.debian.org/trixie/amd64/libjq1/filelist) · [Debian libonig5 files](https://packages.debian.org/trixie/amd64/libonig5/filelist)

```json
{
  "jq": {
    "program": "jq",
    "uids": [1000],
    "arguments": ["-c", "."],
    "interactive": true,
    "document": true,
    "libraries": [
      "/usr/lib/x86_64-linux-gnu/libjq.so.1",
      "/usr/lib/x86_64-linux-gnu/libonig.so.5"
    ]
  }
}
```

To offer a contained document action in a desktop file manager, install an application entry such as `~/.local/share/applications/openedr-my-app.desktop`. Use the MIME type supported by the enrolled command. This example opens one local text document in a terminal and leaves the user's default application selection in place. [Desktop Entry file arguments](https://specifications.freedesktop.org/desktop-entry/latest/exec-variables.html)

```ini
[Desktop Entry]
Type=Application
Name=Open text in containment
Exec=/usr/bin/all-os-openedr-run --interactive --document %f my-app
Terminal=true
MimeType=text/plain;
```

Set `export` to `true` for a command that writes an output file. `all-os-openedr-run --document "./document.txt" --export "./edited.txt" my-app` passes `/run/openedr/document` followed by `/run/openedr/export` after any fixed arguments. The application can modify the pre-created export in place or save a temporary sibling and rename it over the export in the private memory-backed directory. The selected document and executable remain read-only. After a successful isolated run, the broker accepts only a regular export with one link and at most 8 MiB. The user chooses a new destination. The client stages the complete result, then publishes it atomically with owner-only permissions and leaves existing files and symlinks untouched. For an NFSv4.2 destination, use a private outbox with mode 0700 owned by the requesting account on the server. The server must enforce per-user access, file modes, and hard links. Verify the server-side permissions and UID mapping before passing that directory as an export destination. The client removes its named staging file after success or a handled failure. A forced termination can leave a private `.openedr-export-*` file that the owner can remove. The client keeps the destination out of the broker request and sandbox. [Linux anonymous temporary files](https://manpages.debian.org/trixie/manpages-dev/open.2.en.html) · [Linux atomic rename](https://manpages.debian.org/trixie/manpages-dev/rename.2.en.html)

#### Read documents from protected intake

After activating a Debian 13 amd64 intake, an administrator can stage a viewer on its managed volume. Keep the executable and its parent directories root-controlled. Add the viewer's SHA-256 as `trusted` in the enrollment's active verdict catalog. For a signed catalog, publish a new signed revision. Stage `/usr/bin/cat` as `viewers/cat` for plain text and add this entry under `applications` in the existing launch policy. Replace `1000` with the enrolled user's UID. Preserve the policy's ownership and read ACL, then run `sudo all-os-openedr-enroll-intake activate USER` to refresh enrollment health and the terminal scope.

```json
"protected-text": {
  "program": "viewers/cat",
  "uids": [1000],
  "arguments": [],
  "interactive": true,
  "contain_only": true,
  "document": true,
  "intake_document": "text"
}
```

Run `all-os-openedr-run --interactive --intake-document "$FILE" protected-text`, using the selected file's path in your intake. Text viewers accept UTF-8 `.txt` files. For PDF text, stage Debian's `/usr/bin/mutool` in a separate viewer entry with `"intake_document": "pdf"` and fixed arguments `["draw", "-q", "-F", "txt", "-o", "-"]`. Use `ldd /usr/bin/mutool` to identify the trusted Debian shared libraries and list them by `/usr/lib/x86_64-linux-gnu/` path in the entry's `libraries`, excluding the loader, libc, and libm already provided by the sandbox. PDF mode displays extractable text. Page layout, images, and scanned pages require a different viewer. [Debian MuPDF tools](https://manpages.debian.org/trixie/mupdf-tools/mutool.1.en.html)

The broker checks the active account, the document's intake and file identity, the viewer's catalog verdict, and an 8 MiB limit. The sandbox sees the selected intake file as a read-only copy at `/run/openedr/document`. The original file and the rest of the intake stay outside the sandbox. Export is disabled for this route. The intake's kernel policy still governs direct reads by stock applications. Account withdrawal removes that account's viewer grants.

With graphical intake enabled and the matching Nautilus package installed, set `"desktop_default": true` on one viewer per format for each enrolled account. A normal Nautilus open sends one `.txt` or `.pdf` file from protected intake to its configured viewer. An interactive viewer displays its text as a read-only dialog. A graphical viewer opens in an isolated Wayland window. To use an X11-only ELF viewer, install `xwayland` and set `"x11": true` alongside `"graphical": true` in its named application entry. The broker uses the private X11 display for graphical launches of that application, including normal Nautilus document opens. When a viewer supports both interaction modes, Nautilus uses the graphical mode. Set up the matching libraries and test the viewer from the terminal before enabling it for desktop use.

With Nautilus `+allosedr9` or later, the opening dialog closes when the viewer starts in containment. Cancel during startup or close the viewer window to stop the session. Exiting Nautilus also stops its viewers. To let a graphical intake viewer run longer than 30 seconds, set `"viewer_session_seconds": 300` in that viewer's policy entry. The broker accepts values from 30 to 600 seconds and closes the viewer and its sandbox at expiry. Text viewers use the 30-second limit.

#### Open a downloaded program in containment

Add `"download_uids": [1000]` to the root-owned launch policy for the ordinary accounts allowed to open selected programs. Keep the same broker account, socket group, catalog ownership, and package dependencies. An installation that only handles downloads can use `schema`, `catalog`, and `download_uids` and omit the staged application settings. Apply the account IMA policy to the same users to restrict direct native execution.

Run `all-os-openedr-run --interactive --download "./selected-program"` or select **Open in All OS OpenEDR Containment** through the desktop application chooser. The packaged entry uses the desktop's terminal and accepts one selected file. If the launch fails, the terminal keeps the result visible until the user presses Enter. The client reads up to 32 MiB with the user's permissions. The broker seals and hashes the exact bytes before making the catalog decision. An untrusted verdict or unavailable catalog prevents launch. Eligible unknown and trusted downloads both start under containment. The enrolled application route remains available for administrator-staged programs.

For an explicit download launch, repeat `--argument=VALUE` to pass literal arguments to the contained program. For example, run `all-os-openedr-run --interactive --download ./converter --argument=--quiet --argument='report title'`. Use the equals sign for values beginning with a dash or for empty values. The client accepts up to 16 arguments of up to 256 UTF-8 bytes each, within the 4 KiB broker request limit. If you also select files with `--document` or `--export`, those sandbox paths follow the literal arguments. An argument that names a host file grants no access to it. This works with either download socket and with Wazuh offline. Named applications continue to use the administrator's fixed arguments.

Set `"download_python": true` in the root-owned launch policy to enable downloaded Python scripts for the enrolled download UIDs. A script with a supported shebang can receive input over the interactive pipe. The packaged desktop action also registers for `text/x-python` files. The generated AppArmor policy blocks supported stock interpreters from reading files in enrolled graphical Downloads folders. New enrollment loads the policy before adding the folder. A live Debian package upgrade refreshes missing coverage for active enrollments when AppArmor is available. If the upgrade reports a failure or was run offline against an image, check endpoint health after boot. Correct the reported condition and apply `sudo all-os-openedr-enroll-intake workspace-apparmor-profile --install` if the folder is still uncovered. Launch selected scripts through the enrolled desktop or terminal entry point.

Set `"download_graphical": true` to authorize graphical downloads for those UIDs. Use `all-os-openedr-run --graphical --download FILE` in the Wayland login. Configure its runtime libraries in `download_libraries`. An explicit deny or unavailable sandbox still blocks execution. `--graphical` and `--interactive` are separate modes. The packaged graphical mode supports native Wayland clients using shared-memory rendering.

Graphical downloads default to 30 seconds. Set `"download_graphical_session_seconds": 300` in the root-owned launch policy to allow a five-minute session. The broker accepts integers from 30 to 600 for graphical downloads from protected intake, ordinary Downloads, and enrolled workspaces. A session ends when the app exits, the display or launch client disconnects, or the configured deadline expires. Interactive downloads and their text output retain the existing limit.

For a software-rendered X11 executable in a local Wayland session, install Debian's `xwayland` package and run `all-os-openedr-run --graphical --x11 --download FILE` for a protected intake file. For an enrolled ordinary download or workspace file, add `--ordinary-download`. Named staged applications with graphical permission also accept `--graphical --x11`. Configure the application's trusted runtime libraries as for Wayland. The broker starts one private Xwayland server inside its nested Weston window. The sandbox receives that server's socket and a per-launch X11 credential. It can create local Unix sockets in its isolated network namespace. The normal catalog decision and file restrictions apply. If upgrading an enrolled endpoint with an existing generated workspace AppArmor profile, refresh it with `sudo all-os-openedr-enroll-intake workspace-apparmor-profile --install` so AppArmor mediates the broker's sealed ELF snapshots. [Debian Xwayland manual](https://manpages.debian.org/trixie/xwayland/Xwayland.1.en.html) · [Debian AppArmor profile flags](https://manpages.debian.org/trixie/apparmor/apparmor.d.5.en.html)

For normal file manager opens in an enrolled Wayland session, choose **Open Graphically in All OS OpenEDR Containment** as the default application for the supported ELF types. Set the defaults from the enrolled user's desktop session after setting up the managed `noexec` Downloads mount and the graphical launch policy. Use the default for downloads that use the configured graphical runtime. Install `zenity` to show policy denials and backend errors in the desktop session.

For an X11 executable in an enrolled ordinary Downloads folder or workspace, select **Open as X11 in All OS OpenEDR Containment** from the file manager's application chooser. For a file in the protected intake, select the action with the same name from the Nautilus context menu provided by `python3-nautilus`. The intake action can select an executable when IMA prevents Nautilus from inspecting its contents.

To make X11 the default for contained graphical downloads on selected accounts, set `"download_graphical": true` and include their enrolled numeric user IDs in `"download_x11_uids"` in the launch policy. The normal graphical open uses a private Xwayland display for those accounts. Choose this setting for accounts that use X11 downloads. Other accounts continue to use native Wayland by default. Remove an ID from the list to restore its Wayland default.

```sh
gio mime application/x-executable all-os-openedr-contain-graphical-download.desktop
gio mime application/x-pie-executable all-os-openedr-contain-graphical-download.desktop
```

On a GIO-based desktop, set the containment entry as the default for eligible file types for the enrolled account. For example, use `gio mime application/x-pie-executable all-os-openedr-contain-download.desktop` for PIE binaries. Thunar can launch a file with execute permission directly on an executable mount. For a managed Downloads directory, use a `noexec` mount together with the MIME association. On Debian 13, Thunar routed an ELF with execute permission from a `noexec` Downloads mount through containment. Apply the account IMA policy to cover direct native launches from other locations. [GIO application associations](https://manpages.debian.org/trixie/libglib2.0-bin/gio.1.en.html)

#### Exchange selected files with a contained download

On a managed endpoint, grant document input, file export, or both to an active local account. Each grant applies to the account's explicitly requested launches through either download socket.

```bash
sudo all-os-openedr-enroll-intake download-files alex --document --export
all-os-openedr-run --interactive --download ./converter --document ./report.txt --export ./converted.txt
```

The program receives a read-only snapshot at `/run/openedr/document` followed by the writable path `/run/openedr/export` when both options are requested. It can write that file directly or create a temporary sibling in the private directory and rename it over the export path. The input and output each have an 8 MiB limit. The client publishes the export under the requesting account after a successful contained exit. Use a new destination on a local filesystem such as ext4 or in a server-enforced, user-owned private NFSv4.2 outbox. The client rejects an existing destination, including a symlink, and publishes the output with owner-only permissions. Kernel isolation and the active executable verdict still apply with Wazuh offline.

`download-files USER` replaces that account's grants with the flags supplied. Run it with neither flag to clear both. Withdrawing the account also removes its grants. Automatic desktop opens continue without file grants unless the caller supplies explicit input or output options.

On a disposable Debian 13 amd64 endpoint, use an enrolled test account with both file grants and directories writable by that account on ext4 and an NFSv4.2 or encrypted SMB mount. Install a C compiler with static glibc support and keep both Wazuh services offline during the test.

```bash
sudo sh scripts/qualify-debian-contained-export.sh alex /srv/test-local /mnt/test-smb
```

The fixture checks in-place and rename-based saves through the ordinary launch and protected intake brokers. It checks that each contained app and its child receive permission errors from the keyring system calls, using invalid arguments so the native control touches no keys. Pass `--share-outbox` before the account name to test publication to a private directory on a disposable NFSv4.2 share. With an encrypted SMB mount, the fixture uses a local export destination and checks that the app cannot write the SMB canary. On a disposable endpoint, add `--backend-recovery` to hide Bubblewrap from both broker services temporarily, verify refusal and degraded health, and confirm that the brokers recover before rechecking the protected files. Add `--catalog-recovery` to perform the same check with the configured verdict catalog inaccessible to both services. This option requires a regular catalog under `/etc` and checks that its checksum matches after recovery. It also checks refusal of a FIFO export and an occupied destination, and verifies that both protected canaries and the selected input retain their original contents.

#### Enroll a Debian 13 endpoint for offline containment

On a fresh Debian 13 amd64 endpoint with the standard IMA-enabled kernel, install the All OS OpenEDR package, `acl`, `bubblewrap`, and `python3-seccomp`. Choose an existing local account and keep its normal data on other filesystems. The packaged workflow uses Debian's `e2fsprogs`, `util-linux`, and systemd to mount an ext4 image at `/srv/openedr/intake`. It reserves 1024 MiB by default. At initial creation, pass `--size-mib` to set a size from 64 through 65536 MiB. Repeat `prepare-volume` to verify and mount the existing image. The image, identity, and boot mount are retained across package removal. Keep the image in your endpoint backup and retention plan. [Debian ext4 creation](https://manpages.debian.org/trixie/e2fsprogs/mke2fs.8.en.html) · [Debian mount units](https://manpages.debian.org/trixie/systemd/systemd.mount.5.en.html)

An existing operator-provisioned dedicated ext4 filesystem is also supported. Give it a unique UUID, mount its filesystem root persistently at a root-owned path with `noexec,nodev,nosuid`, and supply that path to `stage`.

If an interruption leaves an unfinished `.openedr-intake-*` directory in `/var/lib`, the next creation attempt identifies its path. Verify that it belongs to the interrupted provisioning attempt and that its image is unmounted. Move it to another filesystem for inspection before retrying so the reserved space becomes available again.

For a local Wayland desktop, also install `weston` and `zenity`. Use `--graphical` and grant only the shared libraries needed by the contained applications. The following libraries are for a basic Wayland client. For command-line use, omit `--graphical` and its library arguments.

```sh
sudo all-os-openedr-enroll-intake prepare-volume
sudo all-os-openedr-enroll-intake stage alex --graphical \
    --library /usr/lib/x86_64-linux-gnu/libwayland-client.so.0 \
    --library /usr/lib/x86_64-linux-gnu/libffi.so.8
sudo reboot
# After the endpoint comes back up
sudo all-os-openedr-enroll-intake activate alex
sudo all-os-openedr-health --check-intake alex
```

Staging prints the new private directory `intake-UID` on the volume. The command also prepares the locked broker account, adds the selected account to `openedr-launch`, creates a local verdict catalog and fixed canaries, and writes the boot policy. Activation tests kernel reads and runs a sandbox canary through each broker before enabling both launch sockets at future boots and admitting pending accounts. A failed probe identifies the broker and restores the previous socket states. Managed login assignment also requires both brokers to pass. Sign in again after staging to pick up the account's launch group. Save applications to the intake after activation succeeds. Wazuh can be offline throughout this procedure.

Use `--additional-user sam` on `stage` to enroll another local account. Repeat the option for each additional account. Each user gets a separate private intake on the same volume. Keep every existing enrolled account in the list when extending a managed enrollment. Repeat the same mount, graphical options, and libraries, and keep `--protect-native` if it was already set. Staging preserves the catalog, existing intake files, and ordinary Downloads settings. Reboot and run `activate` with any enrolled account. New accounts stay pending while the existing accounts can use containment. Activation checks every enrolled intake and any staged native protection before admitting pending accounts to the broker.

Keep existing site-managed IMA and broker policies under operator control and use the manual procedures below. To withdraw the enrollment, stop and disable both launch sockets. Restore the previous IMA policy or remove the enrollment's `/etc/ima/ima-policy`, then reboot. Keep the volume, local catalog, and launch policy for inspection or reuse. Direct use of the intake through Nautilus requires the matching package described below. For another location, apply the separate account IMA policy as appropriate.

#### Withdraw an account from a managed enrollment

Withdraw the account before deleting it from Debian or reassigning its UID.

```sh
sudo all-os-openedr-enroll-intake withdraw sam
```

The command blocks new requests for the account and stops its active contained workloads through both brokers. It reports the stopped launch IDs in `stopped_launches`. Other accounts retain their sessions. If a stop cannot be confirmed, the command leaves the account blocked and prints the launch IDs to investigate. Check those launches locally and repeat the withdrawal. The command works with Wazuh offline.

After confirming the stops, the command removes the account's launch grants, Downloads mapping, and supplementary launch-group membership. The intake directory and shared catalog remain on disk. Preserve or transfer the intake data before assigning its UID to a different person.

Reboot to remove the withdrawn account's native IMA execution rules if they were enabled. That reboot retains the other enrolled accounts' rules. Withdrawing the last account also disables the two launch sockets and leaves the dedicated volume's read protection in place. Repeat the same withdrawal to recover from an interrupted update. The withdrawn UID stays blocked while the command finishes updating the boot policy.

#### Use signed verdicts for managed containment

Apply a revision for this endpoint using the signed executable policy procedure above. Include any verdicts from `/etc/all-os-openedr-intake-verdicts.json` that the endpoint still needs. After staging intake enrollment, switch both broker sockets to the same catalog used by the executable sensor.

```bash
sudo all-os-openedr-enroll-intake use-signed-catalog
```

New broker requests use the signed catalog as soon as the command succeeds. The broker keeps the enrolled accounts, Downloads folders, and boot policy. The earlier local catalog stays on disk. A missing catalog, an unsigned catalog, or a catalog with a different endpoint target blocks new launches through either socket. The executable sensor reports unavailable verdicts in these cases and when the public target file is missing. If reading a catalog fails, the sensor reports the verdict as unavailable and retries on the first executable event at least one second later. A replacement catalog or a changed endpoint target is checked on the next event. Run `sudo all-os-openedr-executable-policy prepare-sensor` to recover that file from the local enrollment and applied catalog. The last applied revision is available across reboots and while Wazuh is offline. To restore earlier verdicts, sign and apply them as a higher revision for the same target.

#### Block unsigned native launches outside the intake

Add `--protect-native` when staging an account to require IMA signatures for user-owned native code. Survey existing user-installed applications and file-backed executable mappings before turning this on. Administrator-owned tools and ordinary file reads outside the intake retain their normal behavior. The dedicated intake policy continues to govern files saved inside the intake. See the [kernel policy scope](#require-integrity-approval-for-native-code-owned-by-ordinary-users) for interpreter and mapping boundaries.

On an existing endpoint enrolled by this command, repeat `stage` with the same user, mount, graphical settings, and libraries, and add `--protect-native`. The command upgrades the matching enrollment boot policy and preserves the catalog. Keep a copy of `/etc/ima/ima-policy` before staging so you can restore the prior behavior and reboot if needed. Site-managed boot policies require a separate operator review. Activation checks both sets of rules after reboot and reports the native probe results in `native_execution`.

```sh
sudo all-os-openedr-enroll-intake activate alex
sudo all-os-openedr-health --check-native alex
```

Check native protection locally even while the sockets or Wazuh are offline. The command places temporary probes under `/var/lib`, which needs to allow execution. The report exercises an administrator-owned executable, ordinary reading, direct execution, and an executable file mapping of an unsigned file. It also checks that the broker account can still run and map the same unsigned fixture. To open an unknown application from an ordinary Downloads folder inside containment, use `all-os-openedr-run --interactive --download ./PROGRAM` or move the application to the dedicated intake for normal Nautilus activation.

#### Automatically contain ELF apps opened from Downloads

Activate an enrollment staged with both `--graphical` and `--protect-native`. Install the matching patched Nautilus bundle described below, then restart Nautilus. Use an existing directory owned by the enrolled account below its home. Save a copy of `/etc/all-os-openedr-launch.json` before configuring the folder so you can restore your earlier desktop policy.

```sh
sudo all-os-openedr-enroll-intake desktop-downloads alex /home/alex/Downloads
```

The command checks native and intake kernel protection before adding the folder. From a local Nautilus Wayland session, open a single regular ELF app from the folder or a subdirectory on the same mount. The selector uses the file header and works for an extensionless executable. Nautilus sends the application to the containment broker. The broker checks the actual file bytes against its local catalog and runs eligible apps inside containment. Broker or policy errors show a launch error. Ordinary documents use their existing handlers. The dedicated read-protected intake keeps its existing path through the separate intake socket.

This desktop route covers local ELF executables and executable shebang scripts. The account's kernel policy also covers direct unsigned user-owned native launches. The matching Nautilus bundle checks both the original selection and any substituted activation path. A desktop launcher, symbolic link, or redirected activation in a managed folder stops the selection with a local message. To open an app there, select the executable or script itself. Direct ordinary documents in Downloads keep their registered applications. Other desktop environments require separate qualification. Restore the saved launch policy before withdrawing the native execution boot policy.

In the matching Nautilus bundle, OpenEDR checks each eligible file in a selection before any selected item opens. Matching applications enter containment and ordinary documents keep their registered applications. The existing confirmation dialog includes the contained applications when Nautilus asks whether to open a large selection. A policy check failure stops the selection and shows an error.

#### Use Thunar for managed application launches

On Debian 13 amd64 with Xfce, install the core package and the matching
all-os-openedr-thunar-debian13-amd64-VERSION.tar.gz optional bundle. Verify
the bundle with the release checksum, extract it to an empty directory,
and verify its SHA256SUMS before installing the three matching packages
from the packages directory. The archive also includes corresponding
Debian source and license notices.

Enroll the account and its application workspace through the offline
containment setup. Restart Thunar after installation. Open a supported
ELF or executable shebang script from the enrolled workspace. The local
selector checks the selection and the launch broker verifies its identity.
The application runs in an Xfce terminal. Ordinary documents keep their
registered handlers. Thunar applies its usual Open or Execute preference
for managed executable scripts. Open shows a bounded read-only text
preview. Choose **Inspect with All OS OpenEDR** to view managed ELF files
as hexadecimal bytes. Other Open With handlers are refused for managed
executables. For the protected intake, the broker
checks the file type without giving Thunar access to the contents.
Thunar honors the script preference there as well. Use an approved
protected-intake viewer to inspect files the endpoint protects from
ordinary readers. A broker connection failure appears in the
containment terminal and leaves the application unopened. This route
supports terminal applications and works while Wazuh is offline.

To remove the integration, restore Debian's matching Thunar, Thunar data,
and libthunarx packages together. Keep the endpoint kernel policy in place
during the file manager upgrade or rollback.

#### Use Dolphin for managed application launches

On Debian 13 amd64, install the core package and the optional `all-os-openedr-dolphin-debian13-amd64-VERSION.tar.gz` archive from the same release. Verify the archive against the release checksum. Extract it to a dedicated directory, then verify and install its matching packages from that directory.

```sh
sha256sum --check --strict SHA256SUMS &&
    sudo apt install ./packages/*.deb
```

Follow the [endpoint enrollment steps](#enroll-a-debian-13-endpoint-for-offline-containment). Stage a fresh enrollment with both `--graphical` and `--protect-native`, then activate it after reboot. Keep existing site-managed policies under operator control. Enroll the account's Downloads folder with `desktop-downloads` or an existing project folder with `workspace`. Restart Dolphin in the account's local Wayland session after installation.

Open the application itself from the enrolled folder. Keyboard activation, middle-click, and multi-selection route managed ELF executables, supported executable scripts, and supported AppImages through the local launch broker. A local policy denial stops activation. Ordinary files use Dolphin's registered applications when the selector determines they fall outside managed activation. Wazuh can be offline during local enforcement.

To roll back the file manager, restore Debian's Dolphin, Dolphin data, and Dolphin VCS library packages together. Follow the [enrollment withdrawal procedure](#withdraw-an-account-from-a-managed-enrollment) if you are also removing endpoint protection for the account.

To allow a managed Dolphin selection to start natively, install a verified ELF in an administrator-controlled location and trust its SHA-256 in the active executable catalog. Register that installed file for the enrolled account. Refresh the workspace AppArmor policy after upgrading.

```sh
sudo all-os-openedr-enroll-intake workspace-apparmor-profile --install
sudo all-os-openedr-enroll-intake desktop-native alex --program /usr/local/bin/example
```

When the selected file has the same SHA-256, the broker checks the account's registration, installed file, active catalog, and local deny list. The native launcher starts the installed ELF under the enforced standalone AppArmor profile. A changed registration, file, or catalog stops startup. An unknown selection follows the ordinary containment path. To withdraw the native registration, call `desktop-native` for the account with `--remove SHA256`.

#### Automatically contain executable scripts opened from Downloads

Use the same enrolled folder and the matching Nautilus bundle. A local file with a shebang and execute permission opens through the broker. Dash and Bash use the existing sandboxed runtime. Scripts without execute permission use their existing document handlers. Nautilus displays the script filename, bounded plain-text output, and the broker's decision after the script finishes. The broker denies unsupported shebang interpreters. [Debian interpreter scripts](https://manpages.debian.org/trixie/manpages-dev/execve.2.en.html#Interpreter_scripts)

With the matching Nautilus bundle, choose **Cancel** when Nautilus shows the waiting dialog for a running script. The local broker stops the script and its sandbox processes when the client disconnects. This works with Wazuh offline, and the broker records the reason as `client_disconnected`.

For a script that needs input, select **Run as a Program**. The `+allosedr7` bundle checks the selection against the local policy and opens a terminal running the OpenEDR client for eligible scripts in managed Downloads and the protected intake. The script receives input and returns plain-text output through the broker. Protected host paths and mounted shares remain outside the sandbox. A denied verdict, changed file, or unavailable broker stops the launch and leaves the reason visible in the terminal. The client checks outside selections again before native execution. Native launches for unenrolled accounts and native launches on administrator-controlled paths retain the script pathname. For an enrolled account launching from a user-writable path, Linux executes the open file descriptor and the script can see a `/dev/fd/` script name. [Debian descriptor-based execution](https://manpages.debian.org/trixie/manpages-dev/execveat.2.en.html)

Managed enrollment also publishes a root-owned file that lists the enrolled UIDs and identifies the private launch policy version. This lets an account with no enrollment keep its native terminal launches without being granted read access to the private policy. After upgrading an earlier managed enrollment, run `sudo all-os-openedr-enroll-intake activate USER` to publish the matching scope for the current policy. An unverified scope stops native fallback when the private policy is unreadable.

An administrator can grant an enrolled account the isolated Debian Python 3.13 runtime. The grant applies to that account's ordinary Downloads launches and explicit broker download requests. Each other account needs its own grant. Manual policies can list granted UIDs in `download_python_uids`. Older policies using `download_python: true` keep their existing grants when an enrollment expands, and new accounts start without a grant.

```sh
sudo all-os-openedr-enroll-intake desktop-downloads alex /home/alex/Downloads --allow-python
```

The desktop action covers a script selected from the enrolled folder. Explicit reads by host interpreters from ordinary filesystems require separate protection. Use the read-protected intake when the kernel must deny ordinary users access to unsigned script contents.

#### Contain launches from home workspaces

With an active protected intake, native execution protection, and AppArmor enabled at boot, enroll ordinary project and application directories below the account's home. Use enrolled All OS OpenEDR Bash on headless systems. If you also enable graphical integration, use the matching Nautilus `+allosedr10` bundle for desktop launches. The existing Downloads setting remains available.

```sh
sudo all-os-openedr-enroll-intake workspace alex /home/alex/Projects/example
sudo all-os-openedr-enroll-intake workspace alex /home/alex/Applications/unpacked
```

Open a regular ELF or executable shebang script in Nautilus, or run it from the enrolled shell. The broker checks the enrolled account, the directory and file descriptors, and the selected file identity before sealing the bytes and applying the local verdict. Ordinary documents keep their registered handlers. Symlinks, indirect desktop launchers, and nested mounts are refused in these directories. Add `--allow-python` when enabling the account's isolated Python runtime.

Run the same workspace command with `--remove` to remove that directory from routing. The directory contents, other grants, and native IMA protection stay in place. Refresh the generated stock-interpreter policy after removal to retire that directory's read restrictions. The read-protected intake applies kernel read protection to ordinary users. [Debian path resolution](https://manpages.debian.org/trixie/manpages-dev/openat2.2.en.html)

#### Run a managed Type 2 AppImage

On Debian 13 amd64, a managed executable Type 2 AppImage can run from the enrolled Bash or the existing compatible ELF launch routes. The broker seals the whole image and applies its SHA-256 verdict before any embedded runtime code runs. The sandbox requests extract-and-run using the sealed in-sandbox file and private temporary storage. Use a Type 2 runtime that supports this mode and an explicit target image path. The host FUSE device and host process information remain unavailable to the app.

The existing 32 MiB archive and 64 MiB private temporary filesystem limits apply. The extracted application and its child processes stay under the existing file, network, and resource controls while Wazuh is offline. For images that require a different runtime, use an administrator-reviewed installation. Use `sha256sum FILE.AppImage` to identify the complete archive for the local catalog or a digest block. [AppImage extract-and-run](https://docs.appimage.org/user-guide/troubleshooting/fuse.html#extract-and-run-type-2-appimages)

For larger images from an enrolled workspace, managed Downloads, or protected intake, set a root-owned systemd drop-in for each of `all-os-openedr-launch@.service` and `all-os-openedr-intake@.service`. For example:

```ini
[Service]
Environment=OPENEDR_APPIMAGE_ARCHIVE_MIB=64
Environment=OPENEDR_APPIMAGE_TMP_MIB=128
```

The archive setting accepts 32 to 256 MiB. The private scratch setting accepts 64 to 512 MiB. These settings apply to Type 2 images opened through the managed file routes. Ordinary ELF programs, interpreter inputs, and documents keep their existing limits. New broker instances use the settings after `systemctl daemon-reload`. Restore the defaults by removing the two settings and reloading systemd.

The compressed snapshot, extracted files, and running process share the per-launch memory cgroup. The default broker limit is 256 MiB. Before choosing higher AppImage limits, allow for their combined size and the application's working memory within the broker and aggregate OpenEDR slice limits. An image over the configured archive limit reports `appimage_size_limit`. An extraction that exhausts private scratch or the memory budget ends inside the sandbox.

#### Contain standalone Node.js scripts

On Debian 13 amd64, install Debian's `nodejs` package and grant the enrolled account access to the isolated runtime.

```sh
sudo all-os-openedr-enroll-intake workspace alex /home/alex/Projects/example --allow-node
```

Launch an executable standalone CommonJS script from the enrolled shell or the managed Nautilus file action. Use `#!/usr/bin/node` or `#!/usr/bin/env node` without interpreter options. The broker checks the exact script bytes against the local catalog before launching the packaged runtime with a sealed copy. Arguments after the script are passed as data. The sandbox uses private scratch storage and the existing namespace and syscall restrictions. It disables the JIT, WebAssembly, native add-ons, and global module paths. Bundled Node modules such as `node:fs` are available. [Debian Node.js package](https://packages.debian.org/trixie/nodejs)

With the matching Debian Bash and core packages installed, `node FILE [ARG ...]` and `node -- FILE [ARG ...]` from the enrolled shell select an exact standalone CommonJS file in an enrolled workspace or protected intake. The stock `nodejs` alias follows the same route. A shebang and an execute bit are optional. The broker preserves arguments, standard input as application data, separate output streams, and the script's exit status. The enclosed runtime uses the sealed script path as `process.argv[1]`.

The enrolled shell also contains standalone CommonJS source supplied with `node -e SOURCE`, `node --eval SOURCE`, `node --eval=SOURCE`, `node -p EXPRESSION`, or `node --print EXPRESSION`. Add `--` before application arguments that begin with a dash. Inline evaluation uses Node's normal argument layout and keeps stdin available to the application. Where stdin carries the source, use `node - [ARG ...]` or bare `node` with a pipe, redirection, or here-document. Node reads the sealed copy through stdin, so it sees EOF when the source ends. [Node.js command-line behavior](https://nodejs.org/docs/latest-v20.x/api/cli.html)

Use `node FILE.mjs` for a standalone ES module in an enrolled workspace or protected download intake. The broker mounts the sealed module as `/run/openedr/program.mjs`, preserving ES module loading and `import.meta.url` for that sandbox path. Use `node --input-type=module --eval SOURCE` or feed source into `node --input-type=module - [ARG ...]` for standalone inline or piped ES modules. Static imports of Node built-ins and top-level `await` are available. [Node.js ES module behavior](https://nodejs.org/docs/latest-v20.x/api/esm.html)

With the matching Bash and core packages and the Node.js grant, run `node` or `node -i` from the enrolled terminal. Input and output must use the same foreground terminal. The broker checks local policy and starts Debian's Node console on a private pseudoterminal. Node has private scratch space and persistent history is disabled. Ctrl-C cancels an unfinished line and Ctrl-D exits. In a job-control shell, Ctrl-Z returns the terminal to Bash and `fg` resumes the relay. The 120-second sandbox deadline continues while the relay is stopped. Output allows same-line editing and selected text styles. It filters full-screen cursor movement and unsupported terminal controls.

Run `all-os-openedr-run --node-console-digest` for the versioned console identity used by the local signed catalog. That verdict applies to opening the console before the first prompt. Expressions entered after launch execute inside the same sandbox for the life of the session. File, eval and piped source use their own source digests.

To run a project, enroll the exact project root with `all-os-openedr-enroll-intake workspace USER DIRECTORY --allow-node-project`, change to that directory in the enrolled shell, and run `node path/to/entry.js`. The root must have `package.json`. The client snapshots up to 128 `.js`, `.cjs`, `.mjs`, and `.json` files within 8 MiB, including ordinary `node_modules` directories. Files must belong to the enrolled account and reside on the same filesystem. Hidden paths are skipped. Symlinks, linked source files, native add-ons, and dependencies outside the project are unsupported. Use a dedicated workspace containing only the source and data intended for the application. `--deny-node-project` withdraws snapshot permission for a workspace and keeps the account's standalone Node.js grant.

The broker verifies the project root and compares the snapshot bytes with open workspace file descriptors. Node runs in the read-only copy at `/run/openedr/project` and can write to its private `/tmp`. It resolves relative imports, `package.json` settings, and package exports from the snapshot. Standard input and arguments remain available to the application. Use `all-os-openedr-run --node-project-digest path/to/entry.js` from the enrolled project root to get the digest for that entry and project copy. The local catalog can deny the complete snapshot or the digest of any member file. [Node.js package resolution](https://nodejs.org/docs/latest-v20.x/api/packages.html)

The account's Node.js grant and signed catalog apply to both forms. Inline source accepts up to 131,071 UTF-8 bytes. Stdin source must reach EOF within ten seconds after broker authorization and accepts up to 1 MiB of UTF-8. The catalog decision uses the SHA-256 of the exact source bytes. The local verdict records the digest and source type. The enrolled shell refuses file paths outside managed folders, the interactive console, and unsupported runtime flags. Standalone `--help` and `--version` use the installed interpreter with a fixed environment. Direct use of another shell or a different Node runtime has separate coverage.

The grant applies to the account's enrolled download and workspace routes. Run the same workspace command with `--deny-node` to revoke it. For an administrator-managed staged application use `"node": true` in the application policy or `all-os-openedr-launch --allow-node` on the standalone launcher.

The sandbox mounts the Debian interpreter, its shared libraries, and the six package files Debian uses for externalized built-ins. It refuses the launch when one of those runtime files is missing or fails the ownership checks. [Debian Node.js built-ins](https://sources.debian.org/src/nodejs/20.19.2%2Bdfsg-1%2Bdeb13u3/src/node_builtins.cc)

#### Run executable Perl scripts in containment

On Debian 13 amd64, grant sandboxed base Perl for an already enrolled account and workspace. Granting Perl for an ordinary workspace installs the stock Perl read restrictions before the broker grant is saved. Run the executable script itself from the enrolled shell. The grant also applies to that account's managed download launches. Use `--deny-perl` with the same workspace command to withdraw the grant while keeping the workspace enrolled.

```sh
sudo all-os-openedr-enroll-intake workspace USER /home/USER/Apps --allow-perl
./example.pl --literal-argument
```

Use a `#!/usr/bin/perl` or `#!/bin/perl` shebang, optionally with `-w`. Portable forms include `#!/usr/bin/env perl` and `#!/usr/bin/env -S perl -w`. The broker measures the sealed script, checks the local verdict before execution, and passes its arguments literally. Perl reads a read-only copy inside the sandbox. The runtime supplies the distro `perl-base` files, private scratch space, and a cleared environment. Perl's site startup customization is disabled. Script dependencies must be available in the base runtime or the selected input. [Debian Perl base files](https://packages.debian.org/trixie/amd64/perl-base/filelist) · [Perl startup options](https://perldoc.perl.org/perlrun)

With the matching Debian core and Bash packages, `perl FILE ARG` and `perl -- FILE ARG` in the enrolled shell also send a selected workspace or intake file through the broker. The file may be non-executable and may omit its shebang. If present, the shebang must use one of the supported Perl forms above. The broker verifies the selected file's identity before taking the snapshot. `perl -v` and `perl -h` remain available for standalone version and help queries.

The enrolled shell can also contain a single `perl -e PROGRAM` or `perl -E PROGRAM` expression and noninteractive `perl` or `perl - ARG` program input. Use `--` after an inline program when its first argument starts with `-`. Inline programs accept up to 131,071 UTF-8 bytes and can still read application stdin. Program input from stdin must reach EOF within ten seconds and is limited to 1 MiB of UTF-8. The broker applies the Perl grant and signed catalog to the exact source bytes before starting the interpreter. The release covers Debian base Perl. Additional interpreter switches, interactive input as program source, and third-party dependency trees have separate launch requirements. [Perl command modes](https://perldoc.perl.org/5.40.1/perlrun)

For a managed service, pass the executable script's absolute path to `all-os-openedr-launch --allow-perl` along with its existing catalog option. A named broker application can grant the same runtime with `"perl": true`.

#### Contain executable Ruby scripts

On Debian 13 amd64, install Debian's `ruby3.3` runtime and grant it to the enrolled account. Use `workspace` to configure a project directory or `desktop-downloads` to configure an ordinary Downloads folder managed by Nautilus.

```sh
sudo all-os-openedr-enroll-intake workspace alex /home/alex/Apps --allow-ruby
```

Run an executable script directly from enrolled Bash or open it through the managed Nautilus action. Supported shebangs include `#!/usr/bin/ruby`, `#!/usr/bin/ruby3.3` and `#!/usr/bin/env ruby`. The broker accepts these forms without interpreter options, checks the sealed script against the local executable catalog, and starts Ruby in the sandbox. Script arguments, standard input and output remain available. The runtime mounts Debian's standard library with RubyGems discovery and `RUBYOPT` disabled. It has private scratch storage and uses the same restrictions on host files, mounted shares and networking as other contained downloads. Gemfile-based projects require separate qualification. [Debian Ruby runtime](https://packages.debian.org/trixie/ruby3.3)

With matching Debian core and Bash packages, `ruby FILE ARG` and `ruby -- FILE ARG` also select a source file in an enrolled workspace, managed Downloads, or protected intake. Debian's `ruby3.3` binary follows the same route. The source file can omit its shebang and execute permission. A shebang, if present, must name Ruby without extra interpreter options. The broker checks the selected file's identity and applies the offline catalog to the sealed bytes. The script receives its arguments literally and can read standard input as data. `ruby --version` and `ruby --help` remain available from enrolled Bash. Script operands outside managed locations and unsupported execution options are refused for enrolled accounts.

Enrolled Bash also contains a single `ruby -e SOURCE` invocation. Use `--` before arguments that start with a dash. Ruby receives the original UTF-8 source as one command argument and can still use standard input as application data. The broker measures the source before launch and limits it to 131,071 bytes.

For Ruby source supplied by a pipe, redirect, or here-document, use `ruby - [ARG ...]` or bare `ruby` with no arguments. After local authorization, the broker collects up to 1 MiB of UTF-8 source, which must reach EOF within ten seconds. Ruby receives the sealed copy on stdin. The same account grant and local verdicts apply while Wazuh is offline. Audit records include the source digest and omit source and arguments. [Debian Ruby command-line options](https://manpages.debian.org/trixie/ruby3.3/ruby3.3.1.en.html)

For an app with local Ruby dependencies, grant an exact existing workspace root with `sudo all-os-openedr-enroll-intake workspace USER DIRECTORY --allow-ruby-project`. In enrolled Bash, use `ruby /path/to/main.rb` from any working directory. For a `.rb` entry with execute permission and a supported Ruby shebang, run the file directly in enrolled Bash or open it through the managed Nautilus script action. The Nautilus result dialog closes standard input and limits output to 256 KiB. The nearest managed folder containing the entry must have a Ruby project grant.

The contained interpreter can load sibling and nested Ruby files with `require_relative`. The broker verifies a snapshot of up to 128 ordinary `.rb` files within 8 MiB and exposes it read-only under `/run/openedr/project`. The snapshot omits hidden paths. Source symlinks, hardlinks, native extensions, RubyGems, and other project data are outside this workflow. Use a dedicated directory for files the app is allowed to read. [Ruby local dependency loading](https://docs.ruby-lang.org/en/3.3/Kernel.html#method-i-require_relative)

The broker compares the snapshot to open workspace file descriptors before applying the local catalog to the whole snapshot and each member. Run `all-os-openedr-run --ruby-project-digest /path/to/main.rb` to get its digest. In Bash, the runtime keeps application arguments and stdin available. Contained applications can write to private scratch space. Use `--deny-ruby-project` to withdraw snapshot authorization for the root, or `--deny-ruby` to withdraw the account's Ruby permission.

In an enrolled foreground terminal, run `irb` or bare `ruby` without options to open a contained IRB session. Input and output must share the terminal. The broker checks the installed console bootstrap against the local catalog before starting IRB. Use `all-os-openedr-run --ruby-console-digest` to get the bootstrap's digest for a signed verdict. Typed expressions execute inside the same sandbox and are excluded from the verdict log. The session has basic terminal line input and private scratch storage. User IRB configuration, persistent history, full-screen editing, and the pager are disabled. Ctrl-C interrupts the current expression. Use `exit` or Ctrl-D at an empty prompt to close the console. The sandbox deadline is 120 seconds. [IRB documentation](https://docs.ruby-lang.org/en/3.3/IRB.html)

Use `--deny-ruby` with the same enrollment command to withdraw the account's runtime permission. For a named broker application, set `"ruby": true`. For a standalone administered service, pass `--allow-ruby` to `all-os-openedr-launch`.

#### Contain executable Zsh scripts

Install Debian's `zsh` package on Debian 13 amd64. An administrator can grant an enrolled account permission to launch executable Zsh scripts in containment.

```sh
sudo all-os-openedr-enroll-intake workspace alex /home/alex/Projects --allow-zsh
all-os-openedr-run --interactive --download /home/alex/Projects/tool.zsh --argument='literal argument'
```

The grant also covers executable Zsh scripts in the account's protected intake. Use `--intake-only` to select that route. Supported shebangs include `#!/bin/zsh`, `#!/usr/bin/zsh`, `#!/usr/bin/env zsh`, and `#!/usr/bin/env -S zsh -eu`. The broker verifies the local verdict for the sealed script, starts Debian Zsh with `-f`, and supplies a private scratch directory. The host's startup files, modules, and function directories stay outside the sandbox. Use Zsh builtins for standalone script operations. The enrolled workspace profile denies reads by stock Zsh. [Debian Zsh package](https://packages.debian.org/trixie/amd64/zsh) · [Zsh startup and options](https://manpages.debian.org/trixie/zsh/zsh.1.en.html)

Use `--deny-zsh` with the same enrollment command to withdraw the runtime permission. For an administrator-staged broker application, set `"zsh": true`. For a standalone managed service, pass `--allow-zsh` to `all-os-openedr-launch`. The verdict and isolation checks work with Wazuh offline.

#### Contain explicit Zsh file launches

Install the matching Debian core and Bash packages. From enrolled OpenEDR Bash, run `zsh FILE ARG` or `zsh -- FILE ARG` with the Zsh grant enabled. Select a file in an enrolled workspace, managed Downloads, or the protected intake. The file can be ordinary source without a shebang or execute bit. The broker checks the sealed bytes against the local catalog, passes arguments literally, and delivers standard input to the script.

An explicit file launch treats a supported Zsh shebang as a comment. The enrolled Bash route refuses other shebang interpreters and files outside managed locations. `zsh --version` remains available from enrolled Bash. Unenrolled accounts retain their normal Zsh invocation.

#### Contain inline and piped Zsh source

With the matching core and Bash packages and the Zsh grant, run `zsh -c 'COMMAND' NAME ARG` or pipe source into `zsh -s -- ARG` from enrolled OpenEDR Bash. Bare `zsh` also accepts piped source outside a terminal. Inline commands preserve the requested `$0`, arguments, and standard input. Piped source uses stdin for the program and must reach EOF within ten seconds.

The broker measures the exact UTF-8 source bytes before execution and applies the local catalog and emergency block list even with Wazuh offline. Inline source is limited to 131,071 bytes and piped source to 1 MiB. [Zsh invocation reference](https://zsh.sourceforge.io/Doc/Release/Invocation.html)

#### Contain managed PHP CLI scripts

Install Debian's `php8.4-cli` and `tzdata` packages and the matching OpenEDR core and Bash packages on Debian 13 amd64. Grant PHP to an enrolled account and refresh its workspace protections with the existing enrollment command.

```sh
sudo all-os-openedr-enroll-intake workspace USER /home/USER/Apps --allow-php
```

From enrolled Bash, use `php FILE ARG` or `php -f FILE -- ARG`. A managed executable can also use a `#!/usr/bin/php`, `#!/usr/bin/php8.4`, or `#!/usr/bin/env php` shebang. The broker checks the selected file and its verdict before it seals the script and runs it with Debian PHP's built-in modules, UTC timezone data, and configuration loading disabled. The script receives arguments and has private scratch storage. Use `--deny-php` to withdraw the grant. Explicit CLI file launches require an enrolled workspace, managed Downloads, or protected intake file.

Run inline code with `php -r 'echo $argv[1], PHP_EOL;' -- hello` or use `--run` with the source as a separate argument. PHP receives inline code without opening tags and retains stdin for application data. To supply tagged PHP source by pipe, redirection, or here-document, use bare `php` or `php -- ARG`. PHP reads the sealed source through stdin and sees EOF when it ends. Both modes preserve PHP's `Standard input code` argument zero. The broker checks the exact source bytes against the local verdict. Inline commands accept up to 131,071 UTF-8 bytes. Source on stdin must reach EOF within ten seconds and fit within 1 MiB. The source is omitted from the launch record. [PHP CLI usage](https://www.php.net/manual/en/features.commandline.usage.php)

PHP's interactive shell, server mode, FPM, Composer, and application dependencies beyond the selected file need separate support. The managed PHP command rejects unsupported modes. Use the normal Debian PHP CLI with its usual configuration on unenrolled accounts. [PHP command-line options](https://www.php.net/commandline.options)

#### Contain managed Fish scripts and terminal sessions

On Debian 13 amd64, install Debian's Fish package and the matching OpenEDR core and Bash packages. Grant Fish to the enrolled account with the `workspace` or `desktop-downloads` command.

```sh
sudo all-os-openedr-enroll-intake workspace alex /home/alex/Projects/example --allow-fish
```

Use `fish FILE ARG`, `fish -- FILE ARG`, or a direct launch of an executable Fish shebang script from the enrolled shell. The broker checks the selected file and its local verdict, seals its bytes, and runs Debian Fish with configuration loading disabled. The script receives literal arguments, standard input, and separate output streams, and has private scratch storage. The per-account grant also works in the protected intake. For inline commands use `fish -c COMMAND [ARG ...]` or `fish --command=COMMAND`. Pipe a script into bare `fish` to seal the source before execution. Inline commands keep standard input available for application data. From an enrolled foreground terminal, run `fish` or `fish -i` for an interactive session in the existing private terminal relay. The broker checks its packaged bootstrap against the local catalog before the prompt and keeps history private. Use `all-os-openedr-run --fish-console-digest` to identify the bootstrap for policy. Use `--deny-fish` to withdraw that grant. [Debian Fish invocation](https://manpages.debian.org/trixie/fish-common/fish.1.en.html)

#### Contain Java 21 archives

On Debian 13 amd64 install `openjdk-21-jre-headless` and the matching OpenEDR core and Bash packages. Use `all-os-openedr-enroll-intake workspace USER DIRECTORY --allow-java` to grant archive launches for the account. Inside enrolled Bash, run `java -jar /path/to/managed/app.jar ARG`. The archive must be a single managed file in an enrolled workspace, Downloads folder, or protected intake. Use `sha256sum /path/to/managed/app.jar` to prepare a signed verdict or local digest block.

The broker seals the archive before launching Debian's headless runtime inside the sandbox. The application receives literal arguments and standard input. The broker does not honor inherited JVM options, host class paths, or additional JVM flags. The runtime uses an interpreted JVM with a 128 MiB Java heap. Only the headless JVM and its Debian configuration are available, with a private working directory and no access to host files or network shares. The generated AppArmor policy also denies stock Debian Java reads of enrolled directories, including indirect launches and explicit invocations of Debian’s amd64 ELF loader. Custom JVM installations and files outside managed directories require separate coverage. Use `--deny-java` on the enrollment command to withdraw the account's grant. [Debian Java launcher](https://manpages.debian.org/trixie/openjdk-21-jre-headless/java.1.en.html)

#### Contain interactive Zsh consoles

With the matching core and Bash packages and the Zsh grant, run `zsh` or `zsh -i` in an enrolled foreground terminal. Input and output must use that terminal. The broker verifies the installed console bootstrap before starting Zsh on a private terminal. Use `all-os-openedr-run --zsh-console-digest` to get the bootstrap digest for a signed verdict or local block. The endpoint audits the console launch. Typed commands execute inside the sandbox.

The console has basic line input, private scratch space, and a 120-second session limit. Zsh starts without host startup files, persistent history, full-screen line editing, or shell job control. Use `exit` or Ctrl-D at an empty prompt to close it. The grant, verdict, and sandbox work with Wazuh offline. [Zsh startup files](https://zsh.sourceforge.io/Doc/Release/Files.html)

#### Deny stock interpreter reads in enrolled workspaces

On Debian 13 amd64 with AppArmor enabled at boot, workspace enrollment installs a generated profile before the broker registers an added path, including the first. Before enrolling, check for site profiles that already attach to the Debian Bash, Dash, Python 3.13, or optional interpreter binaries. The profile denies these interpreters file reads under enrolled paths, including data or configuration opened by a script running from another directory. Run scripts in those folders through All OS OpenEDR Bash or Nautilus to use the local catalog and containment. AppArmor suppresses routine read denial messages to bound log traffic. Broker verdicts remain in the local event log.

Adding or refreshing a workspace policy includes the stock Node.js, Perl and Ruby binaries when an active workspace account has a corresponding broker grant. The restrictions apply across the enrolled paths in the generated profile. Use `--include-node`, `--include-perl` or `--include-ruby` to add coverage without a broker runtime grant. Refresh preserves existing coverage, including after a runtime grant is withdrawn. Run without `--install` to print the policy for inspection.

```sh
sudo all-os-openedr-enroll-intake workspace-apparmor-profile --install
```

After loading, start new interpreter processes and check the denials with harmless files. If AppArmor cannot load the profile in enforce mode, the enrollment does not publish the new path. If broker publication fails, the kernel restriction stays in place. Repeat the same workspace command to finish enrollment. After removing a workspace from the broker, run the install command again to retire its AppArmor rule. The install command compiles the candidate, replaces the active profiles in place, verifies enforce mode, and saves the result for the next boot. A site-edited profile, a disable or force-complain marker, or unexpected loaded profile state requires operator review. Different binaries, existing unconfined processes, command strings, and input read from elsewhere fall outside this policy. [Debian AppArmor policy syntax](https://manpages.debian.org/trixie/apparmor/apparmor.d.5.en.html) · [Debian profile loader](https://manpages.debian.org/trixie/apparmor/apparmor_parser.8.en.html)

Use the following commands when retiring the workspace policy, removing the final enrolled workspace, or changing which optional interpreters it covers. Stop affected launches during this change.

```sh
installed=/etc/apparmor.d/all-os-openedr-workspace
sudo apparmor_parser -R -K "$installed" && sudo rm -- "$installed"
```

Verify that `sudo aa-status` no longer lists profiles named `all-os-openedr-workspace-*` before removing the workspace enrollment.

#### Contain direct Bash launches

On Debian 13 amd64, install the optional Bash bundle for direct commands such as `./program` and `./script.sh`. Activate enrollment with native execution protection and configure the managed Downloads folder and protected intake as described above. Download the core `.deb`, the Bash bundle, and the `SHA256SUMS` manifest from one release into an empty directory. Use that release's full version in the commands below.

```sh
version=RELEASE_VERSION
sha256sum --check --ignore-missing "SHA256SUMS-$version.txt"
mkdir bash-bundle
tar -xzf "all-os-openedr-bash-debian13-amd64-$version.tar.gz" -C bash-bundle
(cd bash-bundle && sha256sum --check SHA256SUMS)
sudo apt install "./all-os-openedr_${version}_all.deb" \
    "./bash-bundle/packages/all-os-openedr-bash_${version}_amd64.deb"
all-os-openedr-bash --noprofile --norc
```

To use this shell automatically at login, activate the account's managed intake with native execution protection and install the matching Bash bundle. Keep a separate administrator session open while changing the account. The command accepts an active non-root local account whose current shell is Debian Bash, saves its exact previous shell, and assigns the registered package executable.

```sh
sudo all-os-openedr-enroll-intake login-shell alex
getent passwd alex
```

Start a new login session to use the assigned shell. Its administrator-controlled startup and sourced files can still run. The managed shell refuses user-controlled startup and sourced files. Existing sessions keep their running shell. [Debian shell registration](https://sources.debian.org/src/debianutils/5.23.2/debian/README.shells)

OpenSSH can run `~/.ssh/rc` before the assigned login shell starts. Create the dedicated `openedr-ssh-login` local group once and add only accounts with assigned OpenEDR login shells. The policy matches group membership, which Debian preserves when an administrator renames a local user with `usermod`. [OpenSSH login process](https://manpages.debian.org/trixie/openssh-server/sshd.8.en.html#LOGIN_PROCESS) · [Debian usermod](https://manpages.debian.org/trixie/passwd/usermod.8.en.html)

```sh
sudo groupadd --system openedr-ssh-login
sudo gpasswd --add alex openedr-ssh-login
policy=$(mktemp)
sudo all-os-openedr-enroll-intake ssh-login-policy alex > "$policy" &&
    sudo install -o root -g root -m 0644 "$policy" /etc/ssh/openedr-managed-login.conf
rm -- "$policy"
```

Keep an administrator session open. Copy `/etc/ssh/sshd_config` to a root-owned candidate file such as `/etc/ssh/sshd_config.openedr-candidate`. In the candidate, insert `Include /etc/ssh/openedr-managed-login.conf` after the global directives and before any existing `Match` blocks. Debian's default drop-in directory is included near the start of the file. Use `PermitUserEnvironment no` in the global configuration and limit `AcceptEnv` to Debian's default entries (`LANG LC_* COLORTERM NO_COLOR`) and `TERM`. Keep any PAM session environment sources administrator-controlled too. Validate the full candidate with the expected client hostname, client and server addresses, and listener port for each deployed connection path. Supply `rdomain` if the listener uses a routing domain. The example uses loopback. [Debian OpenSSH configuration](https://manpages.debian.org/trixie/openssh-server/sshd_config.5.en.html) · [OpenSSH Match precedence](https://manpages.debian.org/trixie/openssh-server/sshd_config.5.en.html#Match)

```sh
sudo all-os-openedr-enroll-intake ssh-login-policy alex \
    --config /etc/ssh/sshd_config.openedr-candidate \
    --check host=localhost,addr=127.0.0.1,laddr=127.0.0.1,lport=22
```

After every intended check succeeds, save the previous daemon configuration, put the validated candidate in its place, reload `ssh.service`, and test a fresh connection. The check reports the effective setting for each connection, including earlier matching rules. The snippet keeps administrator hooks and other accounts' startup policy in place. Remove an account from the group with `sudo gpasswd --delete alex openedr-ssh-login` when withdrawing SSH protection. To roll back the entire configuration change, put back the saved daemon configuration, run `sudo /usr/sbin/sshd -t`, and reload the service after validation succeeds.

For a remote command request such as `ssh -T alex@debian 'printf "ready\\n"'`, the assigned Bash shell sends the exact command text to the local broker before reading Bash startup files. Use the validated OpenSSH configuration above. The command runs in the existing isolated Bash environment with bounded text input and output, separate stdout and stderr, and the command's exit status. Unknown commands and commands approved by the local catalog use the same isolation. A denied catalog verdict or unavailable broker prevents execution. OpenSSH still chooses the effective command for keys and daemon rules that force a shell command. [OpenSSH command dispatch](https://raw.githubusercontent.com/openssh/openssh-portable/V_10_0_P1/session.c)

Use this mode for text-based jobs that can work with the sandbox's runtime and private scratch space. External subsystems run through the shell and encounter the same text and filesystem restrictions. An interactive SSH login starts the assigned Bash shell normally.

#### Protect systemd user services and timers

On Debian 13 amd64, an administrator can attach an AppArmor execution allowlist to the system unit that starts a selected account's user manager. Ordinary user services and timer jobs inherit that profile. It permits the Debian manager and available session bus executables, plus the root-controlled ELF programs you select. Any other executable is denied before it starts. For the declared directory trees, the profile also denies writes, appends, and hard links from approved services and their descendants. Enforcement uses the kernel and keeps working when Wazuh and the local OpenEDR brokers are offline. [Debian user manager](https://manpages.debian.org/trixie/systemd/user@.service.5.en.html) · [AppArmor execution policy](https://manpages.debian.org/trixie/apparmor/apparmor.d.5.en.html)

Select the programs required by the account's services and list each protected local or mounted directory. The profile permits executable library mappings from Debian's amd64 runtime directory. For approved jobs that use a root-controlled library elsewhere, identify it explicitly with `--allow-library`. Use a privileged administrator session to install the two rendered files. Restarting the user manager stops its current services, so schedule that change with the user.

```sh
(
    set -eu
    uid=$(id -u alex)
    name="all-os-openedr-user-manager-$uid"
    work=$(mktemp -d)
    trap 'rm -f -- "$work/profile" "$work/drop-in"; rmdir -- "$work"' EXIT
    sudo all-os-openedr-enroll-intake user-service-policy alex \
        --allow-executable /usr/bin/tee \
        --protect-tree /srv/protected-records \
        --protect-tree /mnt/protected-share > "$work/profile"
    sudo all-os-openedr-enroll-intake user-service-policy alex --drop-in > "$work/drop-in"
    sudo apparmor_parser -a "$work/profile"
    sudo install -o root -g root -m 0644 "$work/profile" "/etc/apparmor.d/$name"
    sudo install -d -m 0755 "/etc/systemd/system/user@$uid.service.d"
    sudo install -o root -g root -m 0644 "$work/drop-in" "/etc/systemd/system/user@$uid.service.d/71-openedr.conf"
    sudo systemctl daemon-reload
    sudo systemctl restart "user@$uid.service"
    pid=$(systemctl show -p MainPID --value "user@$uid.service")
    test "$pid" -gt 0
    sudo grep -Fx "$name (enforce)" "/proc/$pid/attr/current"
)
```

The drop-in requires the profile to be loaded in enforce mode at manager startup. The installation prints the running manager's profile label. Test a normal approved service, a refused unapproved executable, and a denied write before relying on the policy. Inspect the AppArmor denials in `journalctl -k`. Approving an interpreter allows it to run interpreter source with the same profile. Keep alternate paths to protected data within your policy. Login processes launched separately by sshd or a display manager and requests processed by other service managers have their own controls. [systemd execution settings](https://manpages.debian.org/trixie/systemd/systemd.exec.5.en.html#AppArmorProfile=)

To roll back, remove the installed `71-openedr.conf`, reload systemd, and restart the same user manager. Remove the AppArmor profile after the affected services have stopped or restarted without it.

#### Protect cron jobs

On Debian 13 amd64, the stock `cron` service starts jobs through PAM. An administrator can require jobs for selected local accounts to enter an enforcing AppArmor profile before the job shell starts. This covers personal crontabs and `/etc/cron.d` jobs that name a selected account. Other accounts, including system jobs that run as root, retain their normal behavior. This procedure assumes the packaged cron unit and no existing AppArmor profile for the cron daemon. [Debian cron source](https://sources.debian.org/src/cron/3.0pl1-197/do_command.c)

Install Debian's `cron`, `apparmor`, and `libpam-apparmor` packages. Pick the protected directory trees and the approved commands required by each selected account's schedule. Debian's default cron shell, Dash, runs inside the policy so its built-ins and redirections face the same write restrictions. Other executables must be explicitly approved. Each approved command must be a root-controlled executable ELF file that grants no additional privileges. Add `--allow-library` for a root-controlled library outside Debian's amd64 runtime directory. [Debian AppArmor PAM module](https://packages.debian.org/trixie/libpam-apparmor)

The following example prepares the policy for `alex`. Repeat `--additional-user NAME` in both the profile and PAM commands to give additional accounts the same policy.

```sh
(
    set -eu
    work=$(mktemp -d)
    trap 'rm -f -- "$work/profile" "$work/pam" "$work/drop-in"; rmdir -- "$work"' EXIT
    sudo all-os-openedr-enroll-intake cron-policy alex \
        --allow-executable /usr/bin/tee \
        --protect-tree /srv/protected-records \
        --protect-tree /mnt/protected-share > "$work/profile"
    sudo all-os-openedr-enroll-intake cron-policy alex --format pam > "$work/pam"
    sudo all-os-openedr-enroll-intake cron-policy alex --format systemd > "$work/drop-in"
    sudo apparmor_parser -r "$work/profile"
    sudo install -o root -g root -m 0644 "$work/profile" /etc/apparmor.d/all-os-openedr-cron
    sudo install -o root -g root -m 0644 "$work/pam" /etc/pam.d/all-os-openedr-cron
    sudo install -d -o root -g root -m 0755 /etc/systemd/system/cron.service.d
    sudo install -o root -g root -m 0644 "$work/drop-in" /etc/systemd/system/cron.service.d/71-openedr.conf
)
```

Add `session include all-os-openedr-cron` after the stock session rules in `/etc/pam.d/cron`. Keep the existing account and session rules. Run `sudo systemctl daemon-reload` and `sudo systemctl restart cron.service`. Test a new approved job, a denied command, and a denied write with a harmless test file before relying on the policy. Inspect execution and file denials in `journalctl -k`. The PAM gate refuses selected jobs if their enforcing profile is unavailable and still permits unrelated schedules. Match every mounted path that exposes the protected data. [AppArmor profile rules](https://manpages.debian.org/trixie/apparmor/apparmor.d.5.en.html)

To roll back, remove the `session include all-os-openedr-cron` line and `71-openedr.conf`, reload systemd, and restart `cron.service`. Remove the generated PAM file and unload the AppArmor policy after the confined jobs have exited.

#### Protect at and batch jobs

On Debian 13 amd64, `atd` opens a PAM session for the job owner and runs the saved `at` or `batch` script through Dash. For selected accounts, the PAM rules require the account's enforcing AppArmor policy. Dash then enters a separate job profile before reading the queued script. The kernel denies writes in protected directories and restricts executable launches even while Wazuh is offline. The daemon uses the installed system mail transport to deliver ordinary job output. [Debian atd source](https://sources.debian.org/src/at/3.2.5-2.2/atd.c) · [Debian at manual](https://manpages.debian.org/trixie/at/at.1.en.html)

Install Debian's `at`, `apparmor`, and `libpam-apparmor` packages. The following procedure assumes the packaged `atd` unit and no separate AppArmor profile for that daemon. The generator detects the installed root-controlled `/usr/sbin/sendmail` target if available. Re-render and reload the policy if you change that target. For a shared policy, add `--additional-user NAME` to both the profile and PAM generator calls.

```sh
(
    set -eu
    work=$(mktemp -d)
    trap 'rm -f -- "$work/profile" "$work/pam" "$work/drop-in"; rmdir -- "$work"' EXIT
    sudo all-os-openedr-enroll-intake atd-policy alex \
        --allow-executable /usr/bin/tee \
        --protect-tree /srv/protected-records \
        --protect-tree /mnt/protected-share > "$work/profile"
    sudo all-os-openedr-enroll-intake atd-policy alex --format pam > "$work/pam"
    sudo all-os-openedr-enroll-intake atd-policy alex --format systemd > "$work/drop-in"
    sudo apparmor_parser -r "$work/profile"
    sudo install -o root -g root -m 0644 "$work/profile" /etc/apparmor.d/all-os-openedr-atd
    sudo install -o root -g root -m 0644 "$work/pam" /etc/pam.d/all-os-openedr-atd
    sudo install -d -o root -g root -m 0755 /etc/systemd/system/atd.service.d
    sudo install -o root -g root -m 0644 "$work/drop-in" /etc/systemd/system/atd.service.d/71-openedr.conf
)
```

Add `session include all-os-openedr-atd` after the existing session rules in `/etc/pam.d/atd`. Reload systemd and restart `atd.service`. The policy applies when a job starts, including jobs already in the queue. Verify an approved job and its mail output, a denied command, and a denied write. Inspect the kernel journal for denials. If the enforcing profile is unavailable, jobs for selected accounts cannot start and unrelated accounts continue to use the ordinary queue.

To roll back, remove the PAM include and `71-openedr.conf`, reload systemd, and restart `atd.service`. Remove the generated PAM file and unload its AppArmor profiles when the affected jobs have exited.

#### Protected SFTP transfers

Use a dedicated SFTP listener for accounts that need file transfer and the managed shell. The listener runs `internal-sftp` inside a root-owned jail, with the account's `transfer` directory as its writable area. Mount a dedicated ext4 filesystem at `/var/lib/all-os-openedr-sftp`. OpenSSH requires root ownership and root-only write access on each component of the jail path. Keep protected files on other filesystems so no hard link can share an inode with a transfer file. The checker rejects nested mounts and other mounts of the transfer filesystem. Provision a separate public key for transfer. The example binds a loopback listener on port 2222. Select the address and port intended for your transfer clients. [OpenSSH chroot configuration](https://manpages.debian.org/trixie/openssh-server/sshd_config.5.en.html#ChrootDirectory) · [SFTP-server options](https://manpages.debian.org/trixie/openssh-sftp-server/sftp-server.8.en.html)

```sh
uid=$(id -u alex)
sudo install -d -o root -g root -m 0755 /etc/ssh/all-os-openedr-sftp.keys
sudo install -o root -g root -m 0644 transfer-key.pub "/etc/ssh/all-os-openedr-sftp.keys/$uid-alex"
cfg=$(mktemp)
sudo all-os-openedr-enroll-intake ssh-sftp-policy alex --bind 127.0.0.1 --port 2222 --prepare > "$cfg" &&
    sudo install -o root -g root -m 0600 "$cfg" /etc/ssh/all-os-openedr-sftp.conf
rm -- "$cfg"
sudo all-os-openedr-enroll-intake ssh-sftp-policy alex --bind 127.0.0.1 --port 2222 \
    --config /etc/ssh/all-os-openedr-sftp.conf
```

Before enabling the transfer listener, remove all `Subsystem` declarations and any `internal-sftp` forced commands from the listener used by the enrolled account for normal SSH. OpenSSH permits forced commands from keys as well as daemon configuration, so an external subsystem declaration can still open an in-process SFTP session. Run `ssh-login-policy --check` with `--separate-sftp` against the shell listener for each intended connection. Other users who need an existing subsystem can use a separate listener where the enrolled account is denied access. [OpenSSH forced command dispatch](https://raw.githubusercontent.com/openssh/openssh-portable/V_10_0_P1/session.c)

Run the dedicated configuration from the site's service manager. The following systemd unit uses the settings from the example and verifies the mount and listener each time it starts. Use a separate configuration and service name for each account.

```ini
[Unit]
Description=Protected OpenEDR SFTP listener for alex
After=network.target ssh.service
RequiresMountsFor=/var/lib/all-os-openedr-sftp

[Service]
ExecStartPre=/usr/bin/all-os-openedr-enroll-intake ssh-sftp-policy alex --bind 127.0.0.1 --port 2222 --config /etc/ssh/all-os-openedr-sftp.conf
ExecStart=/usr/sbin/sshd -D -e -f /etc/ssh/all-os-openedr-sftp.conf

[Install]
WantedBy=multi-user.target
```

Connect with `sftp -P 2222 alex@127.0.0.1` using the provisioned key. Verify an upload and download, a refused write outside `/transfer`, and a fresh normal SSH login. OpenSSH records authentication and session details in its local service log. The generated listener leaves transaction diagnostics to the SFTP client. To roll back, stop the dedicated listener, restore the previous validated shell-listener configuration if desired, and retain the transfer data and keys until the operator decides how to handle them. The jail and key paths include the UID and username. Reprovision these paths after an account rename, and retire them before reusing both identifiers.

Restore the saved shell before withdrawing the account or removing the Bash package. The restore record follows the local UID across username, home, and group changes, and restoration works with the local broker down. The package refuses removal while a local account still uses its registered executable.

```sh
sudo all-os-openedr-enroll-intake login-shell alex --remove
```

In that shell, run a supported executable owned by the enrolled account with its owner execute bit set. A direct launch from either managed location checks the file identity before sending the exact program to the broker. The broker receives up to 16 literal arguments of up to 256 UTF-8 bytes each and connects standard input to the contained process. Standard output and standard error carry separate filtered text streams. Bash redirections open destinations as the user. The sandbox receives only the broker's anonymous pipes. The shell returns the contained program's exit status, 141 if an output reader closes while the command is running, or 125 if the combined output exceeds 256 KiB.

Native system binaries keep Bash's normal command execution path. For a user-owned executable outside the managed folders, the enrolled account launches the checked descriptor under the kernel policy. A native script on this path can see a `/dev/fd/` script name. In an enrolled ordinary workspace or the IMA-protected intake, direct script launches use the contained interpreter selected by a supported shebang. Python, Node.js, and Perl still require their respective grants. Executable UTF-8 text without a shebang runs through contained Bash. A headless endpoint can use the native-protected intake through enrolled Bash with graphical integration disabled. For protected intake the broker checks the sealed file. Text scripts can be up to 1 MiB, and binary input requires a supported executable format. The broker seals the file, checks its verdict, and returns the contained script's output and exit status. Keep the booted IMA policy active for direct launches from other shells and programs.

Use the released core and Bash bundle on a disposable Debian 13 endpoint to qualify direct text and Bash shebang containment. The same fixture also works with graphical integration disabled. Activate one account's IMA-protected intake, enroll an ordinary workspace for it, and provide writable disposable directories on ext4 and either NFSv4.2 or encrypted SMB 3.1.1. Both Wazuh services must be inactive.

Add `--socket-recovery` on the disposable VM to stop each OpenEDR launch socket separately. The affected Bash launch reports which broker is unavailable and refuses to start the script. The other route continues to contain scripts. The fixture starts each socket again and checks the recovered route and protected files. The packaged launch client checks kernel peer credentials before sending launch requests, source bytes, or file descriptors. The root-owned launch or intake socket must present a root peer for the request to proceed.

```sh
sudo python3 -I -B scripts/qualify-debian-shell-text.py alex /home/alex/Apps /srv/test-local /mnt/test-share
```

The fixture starts a loopback listener and a same-account control process, creates temporary scripts and canaries, and verifies that the enrolled shell contains both launch routes. The parent and child must be unable to read or write the canaries, connect to the host listener, or address the host process. The control account proves those resources are available outside containment. Both protected files must retain their contents. The fixture removes its temporary files and stops its control process.

`all-os-openedr-bash -- ./script.sh ARG` checks a script-file operand before running startup files. The packaged Bash accepts a plain managed file operand with or without `--`, and allows `--noprofile` and `--norc`. The file can be readable without executable permissions or a shebang. The broker verifies the file identity and enrolled location, checks the sealed script against the offline catalog, runs it with the contained Bash runtime, and returns its output and exit status. Managed operands supplied with unsupported Bash options are refused. Verified files outside the managed folders use Bash's native script reader if the file identity and native eligibility still match after startup. Bash exits before startup if the named file is missing. Stock interpreters, Bash's `source` builtin, stdin scripts, and `-c` input have separate execution paths.

The opt-in shell checks the file selected by `source` and `.` before reading it. It refuses to source files in either managed location, including files with a trusted catalog verdict, because sourcing gives the file access to the caller's shell and permissions. Use `all-os-openedr-bash -- FILE` for a standalone managed script. If a verified script must define variables or functions in the parent shell, install it outside the managed folders through the normal administrator-controlled software process. Verified outside files retain Bash's sourcing behavior, including descriptor aliases that resolve to those files. A stream without an identifiable file path is refused. The local journal records source refusals under `all-os-openedr-bash`, including the checked file identity for a managed file. Inspect them with `journalctl -t all-os-openedr-bash`.

The opt-in shell also checks startup files selected through `BASH_ENV`, POSIX `ENV`, `--rcfile`, or `--init-file`, plus the usual login and interactive profiles. Verified files outside the managed folders run as startup files. The shell skips managed files and files it cannot verify, and reports the refusal. `BASH_ENV` and `ENV` accept filename literals, tilde expansion, and simple references such as `$HOME` and `${HOME}`. The shell refuses command substitution, arithmetic, and other parameter expressions before expanding the value. The journal tags startup refusals with `all-os-openedr-bash`.

From the enrolled shell, `bash -c COMMAND [NAME [ARG ...]]`, `dash -c COMMAND [NAME [ARG ...]]`, and `sh -c COMMAND [NAME [ARG ...]]` use offline containment when they resolve to the Debian stock interpreters. Bash also accepts `--noprofile` and `--norc` before `-c`. Use `-c --` when the command begins with a dash or plus sign. Other recognized command option combinations are refused. The broker checks up to 131,071 bytes of UTF-8 source against the local catalog. It preserves `$0`, positional arguments, stdin as data, separate stdout and stderr, and the command's exit status. The verdict records the source digest and interpreter. To obtain that digest, pass the exact command string to `printf '%s' "$command" | sha256sum`. The command starts in private scratch with only the packaged shell runtime. [Debian Bash options](https://manpages.debian.org/trixie/bash/bash.1.en.html#OPTIONS) · [Debian Dash options](https://manpages.debian.org/trixie/dash/dash.1.en.html#Argument_List_Processing)

The same enrolled route covers `bash`, `dash`, and `sh` with noninteractive stdin, including `-s [--] [ARG ...]`. Passing a pipe, redirect, or here-document directly to `all-os-openedr-bash` uses the same check before its startup files run. The broker authorizes the account before the client collects up to 1 MiB of UTF-8 source. Input must reach EOF within 10 seconds. The broker seals the complete input, records its digest and interpreter, then applies the local verdict before the first command. Use `sha256sum < script` to measure identical redirected source. The contained shell preserves `$0`, positional arguments, split output, and exit status. Other recognized stdin options are refused, and terminal sessions keep their existing interactive behavior.

From the enrolled shell, `bash [--] FILE [ARG ...]`, `dash [--] FILE [ARG ...]`, and `sh [--] FILE [ARG ...]` contain readable files in managed Downloads, protected intake, or enrolled workspaces. Bash also accepts `--noprofile` and `--norc` before the operand. The broker verifies the selected file identity, seals its bytes, and applies the offline verdict before running the requested interpreter. A shebang and executable bit are optional. The file appears as `/run/openedr/program` inside the sandbox. The script receives literal arguments, stdin as data, split output, and its normal exit status. For a file outside the managed folders, the native path requires a regular file and an administrator-controlled, symlink-free path. This path uses the stock interpreter with `PATH=/usr/bin:/bin` and `LANG=C.UTF-8`, so inherited startup settings cannot run additional host code. Other recognized file-operand options are refused for enrolled accounts. Unenrolled accounts keep the stock shell behavior. Stock interpreter invocations outside the enrolled launch path have separate coverage. [Debian Bash script arguments](https://manpages.debian.org/trixie/bash/bash.1.en.html#ARGUMENTS) · [Debian Dash invocation](https://manpages.debian.org/trixie/dash/dash.1.en.html#Invocation)

The enrolled shell can also contain `python3 [-u] [--] FILE [ARG ...]` when the command resolves to Debian's `/usr/bin/python3.13` and the file is in either managed location. The account needs the existing Python download grant. The broker verifies and seals the selected file, applies its offline verdict, and uses the contained Python runtime with isolated startup and unbuffered output. It forwards script arguments, standard input, split output, and exit status. Managed explicit files with other interpreter flags are refused. Outside the managed locations, the enrolled shell allows native Python for regular script files whose supplied path is fully administrator-controlled and has no symbolic links. Use a managed location for other scripts. Protected IMA intake continues to apply its own file-read policy.

For enrolled accounts, `python3 [-u] -c COMMAND [ARG ...]` uses the local broker from any working directory. Recognized command forms with other interpreter flags are refused. The Python grant is required. The broker seals up to 131,071 bytes of UTF-8 source, applies the verdict to its exact SHA-256 digest, and logs the decision without the source or arguments. Python still receives `-c` in `sys.argv[0]` and can read standard input as data. It runs with the isolated standard library and a private working directory.

With the same grant, `python3 [-u] - [ARG ...]` and `python3 [-u]` with noninteractive standard input use the broker for piped, redirected, or here-document source. The launcher requires EOF within 10 seconds of broker authorization and accepts up to 1 MiB. The broker hashes and seals the complete input before starting Python. Python reads the sealed copy with its usual source encoding and retains the normal `sys.argv[0]`, stdout, stderr, and exit status for each form. Recognized noninteractive stdin forms with other flags are refused.

With a terminal on standard input, `python3` and `python3 - [ARG ...]` from the enrolled shell start an isolated console. These forms accept `-i`, `-q`, and `-u`. The prompt displays `[OpenEDR] >>>` after the sandbox starts. The console has basic terminal line input without Readline or persistent history. Use Ctrl-D or `exit()` to close it. Ctrl-C ends the contained session. Sessions last at most 120 seconds and use the existing output limit. Use `all-os-openedr-run --python-console-digest` to obtain the installed bootstrap digest for a signed console policy. The catalog applies to that bootstrap before the prompt. Typed commands use the same sandbox and are excluded from the verdict record.

For `python3 [-u] -m MODULE [ARG ...]` in an enrolled workspace or ordinary Downloads folder, the broker checks a sealed archive of the selected top-level `.py` file or regular package. A launchable package provides `__init__.py` and `__main__.py`. Dotted submodules, package-relative imports, and resources read through Python's package resource API use the same measured archive. The archive accepts up to 8 MiB and 256 source entries and directories. User-owned single-link regular files are supported. Namespace packages, compiled modules, links, and modules that replace standard-library names are refused. Imports can use the bundled standard library and the selected package. Use `all-os-openedr-run --python-module-digest MODULE` as the enrolled account from the same directory to obtain the current digest for a signed verdict. The verdict record includes the module name and archive digest and omits source and arguments.

The broker also checks the SHA-256 of each sealed member against the local executable verdict catalog. An explicit `untrusted` verdict on a member blocks the package before Python runs, even when the archive itself is approved and Wazuh is offline. Use `sha256sum` on the member file to prepare its verdict. The denial record includes the member's archive path and digest. Package resources are included because the application can interpret them as code.

In enrolled Bash, run a managed Python zip application with `python3 /path/to/tool.pyz ARG`. A zipapp with a supported Python shebang and its executable bit set can also launch directly. Both the ordinary workspace and the protected intake use the account's existing Python grant. The archive must have a root `__main__.py` and fit within 8 MiB compressed and expanded, with at most 256 entries. Stored and deflated files are supported. Duplicate entries, links, native extensions, and bytecode are refused. [Python zip applications](https://docs.python.org/3.13/library/zipapp.html)

The broker seals the archive and checks its digest and each bundled file against the signed verdict catalog and local blocks before Python starts. Only verified zipapps use Python's archive entry point. Ordinary managed Python scripts use the source-code entry point. The app sees its sealed input, arguments, standard input, and private scratch storage. Protected local files and mounted shares remain unavailable with Wazuh offline. A member denial records its path within the archive and its digest.

For an enrolled invocation without a selected workspace module, Python uses its standard library and the Debian system package directory with user import paths and site startup disabled. The loader verifies root ownership and root-only write permissions for the resolved modules and their directories, and loads source without using a separate bytecode cache. Keep the matching core and Bash bundles installed. Interpreters outside the enrolled shell have separate coverage. [CPython command-line behavior](https://docs.python.org/3.13/using/cmdline.html) · [Python ZIP imports](https://docs.python.org/3.13/library/zipimport.html)

Remove `all-os-openedr-bash` to withdraw the optional shell. To rebuild the binary, run `sh build-local.sh bash_5.2.37-2.dsc build` from the bundle's `source` directory on a Debian 13 build host with `build-essential`, `dpkg-dev`, `bison`, and `libncurses-dev`. The bundle also carries the packaging script and GNU and Debian notices.

#### Configure a protected Downloads directory manually

For a Downloads directory on an IMA read-protected volume, add a `download_intakes` object to the managed volume launch policy. Map each enrolled UID to its relative intake directory. Keep the account in `download_uids` and configure the existing `filesystem`, `uuid`, and `applications` settings. Enable `all-os-openedr-intake.socket` after setting up the root-owned volume and the broker's existing IMA read exemption. The ordinary `--download` command and desktop action use the intake socket when the client encounters a permission error opening a file.

On Nautilus in a local Wayland session, install `python3-nautilus` and start a new Nautilus process to load the packaged extension. Enable `download_graphical` and keep the standard launch socket available for enrollment lookup. Right-click one local file in the account's enrolled intake directory and choose **Open in All OS OpenEDR Containment**. This action also works when IMA prevents the desktop from identifying an extensionless ELF. It uses the protected intake directly and preserves the existing MIME associations. [Nautilus menu extensions](https://gnome.pages.gitlab.gnome.org/nautilus/iface.MenuProvider.html)

Normal double-click or Enter activation uses the optional patched Nautilus packages for Debian 13 amd64. They target Debian's `nautilus` source version `48.3-2`. A member of `openedr-launch` needs read access to the root-owned policy so Nautilus can scope a selected regular file to that user's intake even while the broker is down. On a policy already installed as `root:openedr-broker`, use `sudo setfacl -m g:openedr-launch:r /etc/all-os-openedr-launch.json` with the Debian `acl` package. Preserve root-only write access and retain the existing group permission for the broker.

When the path matches the enrolled intake, Nautilus submits it to the protected socket and the broker revalidates the caller and file. A denied launch, an unavailable socket, or a missing or unreadable launch policy for a launch group member gives a graphical error. A definite non-match uses the existing Nautilus activation rules and MIME defaults. [Debian Nautilus source](https://sources.debian.org/src/nautilus/48.3-2/)

On an endpoint using Debian Nautilus `48.3-2`, install the matching All OS OpenEDR package and download `all-os-openedr-nautilus-debian13-amd64-VERSION.tar.gz` from the same release. Check its hash against the versioned release manifest. Extract it to an empty directory and run the following from that directory, then restart Nautilus.

```sh
sha256sum --check SHA256SUMS
sudo apt install ./packages/*.deb
```

The bundle includes corresponding Debian source and license notices. Publication omits the bundle if the build fails or Debian offers a newer Nautilus version than the one this patch targets. The `+allosedr10` revision sorts before Debian's `+deb13u` security revisions. Allow Debian updates normally. Keep the root-owned IMA volume and broker configuration in place while switching Nautilus packages.

To build from the All OS OpenEDR source archive, run these commands on a Debian 13 build host with authenticated `deb-src` entries for trixie.

```sh
sudo apt-get install build-essential dpkg-dev
sudo apt-get build-dep nautilus=48.3-2
mkdir nautilus-build
sh packaging/debian/nautilus-intake/build-local.sh nautilus-build
```

The build prints the directory containing the local binaries and corresponding source. Install the matching local `nautilus`, `nautilus-data` and `libnautilus-extension4` packages together after the All OS OpenEDR package from the same release.

```json
{"download_uids": [1000], "download_intakes": {"1000": "downloads/alex"}}
```

The intake worker opens a regular file owned by the authenticated user under that account's configured directory. It uses the user's filesystem UID for file access and snapshots the selected bytes before classification. Private owner-readable files retain their permissions, including mode `0600`. The worker rejects symbolic links, paths outside the intake, nested mounts, hard-linked files, and files above 32 MiB. Stop and disable the intake socket to turn off this path. [Linux filesystem UID](https://manpages.debian.org/trixie/manpages-dev/setfsuid.2.en.html)

The downloaded program receives the same minimal runtime, private scratch space, and syscall restrictions as other contained programs. The optional top-level `download_libraries` list grants individual read-only shared libraries to all contained downloads for the enrolled accounts, using the same file and ownership checks as staged applications. Keep the list specific to the runtime needed by those accounts. The user can connect plain-text terminal input and output. The broker records the authenticated UID and digest under `downloaded file`. The original pathname stays out of the broker request. Normal shell execution follows the kernel policy. Use the containment action to open a denied download. [Linux file sealing](https://manpages.debian.org/trixie/manpages-dev/memfd_create.2.en.html) · [Desktop file arguments](https://specifications.freedesktop.org/desktop-entry/latest/exec-variables.html)

Test the direct IMA denial, authorized request, and unauthorized request as ordinary users before enrollment. The JSON launch record includes the authenticated caller UID and the enrolled application name for authorized requests. Wazuh uses the existing isolated and blocked launch rules. Apply the updated OpenSearch template for new indices. Stop and disable the socket to withdraw delegated launch access.

### Verify that endpoint protection is active

On a Debian endpoint with the broker and an IMA-managed execution volume, prepare the two fixed probe scripts on that volume. Use the mount path from the broker's policy.

```sh
sudo all-os-openedr-health --prepare-ima /srv/openedr-exec
sudo all-os-openedr-health
sudo systemctl enable --now all-os-openedr-health.timer
```

For a protected `noexec` intake, prepare the same probes and run `sudo all-os-openedr-health --check-intake USER` after boot. Use an account enrolled in `download_intakes`. The check verifies the actual intake directory on the enrolled volume, the mount flag, the approved read for the selected account, the unsigned read denial for that account, and the dedicated broker account's read exception. Keep the probe files at their prepared Unix modes without file ACLs. The check reports the individual results as JSON and exits with status 1 if they show degraded protection. It runs locally without relying on the broker sockets or Wazuh.

The root-only check asks each configured unprivileged broker to run a probe in its actual sandbox using Debian's Python 3.13 runtime. The probe verifies that the sandbox root and the sealed program mount are read-only. It checks that the host's `/etc/passwd` and an empty temporary directory created by the broker are absent, then writes to its private scratch directory. If the read-only mount or hidden path check fails, the corresponding broker field reports `filesystem_isolation_failed` and local protection is degraded. [Bubblewrap filesystem options](https://manpages.debian.org/trixie/bubblewrap/bwrap.1.en.html) It expects `EPERM` when opening an IPv4 or IPv6 socket or requesting a descriptor for its own process. It opens no connections and sends no signals. A failed check reports `network_isolation_failed` or `process_isolation_failed` in the corresponding broker health field and degrades local health, including with Wazuh offline. The IMA check runs the approved and unsigned scripts on a configured execution volume. For a managed `noexec` intake, the health check verifies the mount and uses the approved and unsigned read canaries for every enrolled account, with a read control under the dedicated broker account. Successful intake read checks report `intake_read_enforcing` in `openedr_health_ima`. An account-only download policy reports `execution_volume_unconfigured`.

The command prints one JSON record and returns `0` when protection, forwarding, and sensor checks are ready. A `1` indicates degradation. Read `openedr_health_local` for local protection and sensor readiness, independently of Wazuh forwarding. A local value of `ready` alongside a forwarding failure identifies a reporting outage. On a systemd endpoint, a connected state requires an active Wazuh agent service and a state file refreshed during its current activation. An older connected file reports `state_stale`, including immediately after a restart. A stopped, stopping, or failed service reports `service_inactive`. An unavailable service status or activation time reports `service_unavailable`. The aggregate `openedr_health_status` and command exit code still cover both. Check `openedr_health_ima`, `openedr_health_native`, `openedr_health_broker`, `openedr_health_intake`, `openedr_health_forwarder`, and `openedr_health_sensors` to locate the failure. The `openedr_health_sensor_*` fields show the systemd state of each packaged sensor. Enabled sensors that stop, fail, or restart degrade the check, as do missing or unreadable sensor units. An intentionally disabled or masked optional sensor is reported separately. An active sensor can be healthy with no recent events. For the executable, containment Audit, removable-copy, TCP, and DNS sensors, health checks that the running process uses its packaged AppArmor profile in enforce mode. An unconfined process or a profile in complain mode reports `profile_not_enforced`. An unavailable process label reports `profile_unverified`. Both degrade local health. Join these records to endpoint evidence using the Wazuh agent ID and boot ID.

For the generated workspace AppArmor policy, check `openedr_health_workspace` in the service output. If a live upgrade could not refresh protection, resolve the reported error and run `sudo all-os-openedr-enroll-intake workspace-apparmor-profile --install`. Run `sudo systemctl start all-os-openedr-health.service` to check immediately and read the new record in `/var/log/all-os-openedr-health/checks.jsonl`. `enforcing` means the saved file matches a supported generated policy, covers all active enrolled Downloads folders and workspaces, and its expected profile names are loaded in enforce mode. `workspace_not_covered` means an active enrolled folder is missing from the saved rules or the saved policy and its loaded profiles are both absent. `interpreter_not_covered` means an active workspace account has a Node.js, Perl or Ruby grant that the saved AppArmor policy does not cover. Refresh the generated profile and run the health service again. A protected parent covers nested workspaces. The check includes enrolled graphical Downloads folders and excludes pending accounts. Extra denials from removed workspaces can remain until the next refresh. An unloaded profile, complain mode, or AppArmor disable marker reports `profile_not_enforced`. An unreadable profile list reports `profile_unverified`. A changed policy file, an unreadable launch policy, or profiles loaded without a saved policy reports `policy_unverified`. Each of these failures degrades local health even while Wazuh is offline. Endpoints without an active Downloads or workspace enrollment or a saved or loaded workspace policy report `not_configured` once the launch policy has been verified. The health check asks AppArmor whether its loaded stock interpreter and standalone profiles deny reads at a synthetic path in each enrolled folder. It creates no file and reads no user data. An allowed read returns `kernel_rule_mismatch` and an unavailable kernel query returns `profile_unverified`. Check which policy the kernel loaded, then use the documented refresh command to restore the generated rules. Use a harmless workspace file to check an individual read restriction after changing the policy. [Debian AppArmor profile loader](https://manpages.debian.org/trixie/apparmor/apparmor_parser.8.en.html)

The Debian health service runs workspace policy recovery before checking enrollment. Recovery loads missing AppArmor profiles from the verified current-format saved policy when that policy covers the active enrollment. It preserves the profiles already loaded in enforce mode and honors explicit disable and complain states. Changed policy files and unexpected profile states require operator review. The journal for `all-os-openedr-workspace-recovery.service` reports the result. This runs on the configured health timer and when you start the health service manually, including with Wazuh offline.

The installer saves a root-only recovery copy at `/var/lib/all-os-openedr-workspace/policy`. The health service also saves a copy for an existing verified current-format installation. If the generated file is missing, recovery verifies the copy against the active enrollment before restoring it and loading any missing profiles. For intentional deactivation, use AppArmor's disable or force-complain setting. Removing the generated file alone can trigger recovery.

The recovery service uses a separate package-owned AppArmor profile. It can restore the standalone workspace profile while the stock interpreter profile stays loaded and enforcing. If AppArmor has disabled or removed the package recovery profile, resolve that condition before retrying the workspace health check. [Debian systemd AppArmor profile selection](https://manpages.debian.org/trixie/systemd/systemd.exec.5.en.html#AppArmorProfile=)

The native health check tests execution and executable mappings under each enrolled UID when the enrollment requests native protection. It verifies allowed controls under the user's and broker's UIDs. It recognizes existing managed native IMA boot policies. Restaging an existing native enrollment with its current options and `--protect-native` records the requirement in the launch policy for future boots. A matching running policy reports `enforcing`. Missing enforcement reports `not_enforced`, a change limited to the on-disk rules reports `boot_policy_mismatch`, and a time limit reports `checks_incomplete`. Managed accounts waiting for activation report `pending_activation`. Use `sudo all-os-openedr-health --check-native USER` to inspect the individual control results. The timer keeps temporary executable probes in a systemd-managed directory on executable storage and checks local enforcement while forwarding is offline. [Debian systemd service directories](https://manpages.debian.org/trixie/systemd/systemd.exec.5.en.html)

The `openedr_health_ima_approvals` field checks registered approvals against the active signed catalog and saved local blocks. `denied_approval_present` means a registered SHA-256 approval still matches a denied digest, such as after a file restore. `policy_unverified` means the active catalog identity or registered approvals could not be checked. Both states degrade local health independently of Wazuh connectivity. The check reads approval metadata without executing or changing the registered files. Run the executable policy recovery service to reconcile the approvals, then rerun the health check. OpenSearch template version 32 maps the field for queries in new dedicated indices.

The `openedr_health_signed_stops` field reports `pending` when recovery still needs to stop a launch under the active signed catalog. `policy_unverified` means the endpoint could not confirm which revision owns the pending request. Both states degrade local protection even while Wazuh is offline. New launches remain subject to the signed catalog. `clear` means there is no saved request, and `superseded` means the active policy replaced the request. Inspect the policy recovery service journal for individual stop results. Fleet and single-agent summaries expose the same state as `signedStops`, without launch IDs or digests. Apply OpenSearch template version 33 for new dedicated indices, or add the keyword mapping to the current index.

The `openedr_health_local_stops` field reports the separate emergency local-block stop state. `pending` means at least one still-blocked digest has a saved stop, and `policy_unverified` means that the saved requests or block list could not be verified. Both states degrade local protection while Wazuh is offline. `clear` means there is no saved request, and `superseded` means the saved requests apply only to digests that are no longer blocked. Fleet health, agent summaries, and portable CLI exports show this state as `localStops`. Reports from older endpoints show `unknown`. The summary uses the sample's observation time so a replayed older pending report leaves a newer recovery report current. OpenSearch template version 34 maps this field for new dedicated indices.


For configured download intake, a separate root-only request checks the actual intake service. The service verifies the enrolled `noexec` directories and runs its own sandbox canary. A stopped socket, unavailable directory, executable mount, or failed sandbox degrades the sample even when the ordinary launch broker is ready. `not_configured` indicates that the policy declares no protected intake. Use `--check-intake USER` for the per-account kernel read tests.

Each broker writes an audit record before accepting an authorized launch. If its local audit destination rejects the write, the broker returns `audit_unavailable` before starting the application. Health checks write a separate probe record through the same service and report local degradation if the write fails. Check the storage and the systemd standard-error destination for the affected broker. Decisions and health checks work while Wazuh is offline. On a disposable endpoint, add `--audit-recovery` to the [protected-file qualification fixture](../scripts/qualify-debian-contained-export.sh) to verify refusal and recovery.

Each broker also tests that it can bind a private socket for local inspection and emergency stops. Health reports `control_unavailable` and new contained launches stop before application code runs if the socket cannot be created or its permissions are unsafe. Check the broker service's access to its runtime directory and keep that directory private to `openedr-broker`. On a disposable endpoint with Wazuh offline, run the protected-file qualification fixture with `--control-recovery` to check the refusal, recovery, and protected files.

The writer flushes each record and its directory to local storage before acknowledging it. This also covers the active filename and backup renames when the log rotates. A flush failure is treated as an unavailable audit destination, even if the record is still readable from cache. [Debian fsync documentation](https://manpages.debian.org/trixie/manpages-dev/fsync.2.en.html)

The sandbox holds the application before execution until the local audit writer acknowledges its creation record. If that write fails, the broker stops the sandbox and returns `audit_unavailable`. If the sandbox monitor exits while the broker is waiting for that acknowledgement, the broker ends the waiting child and does not publish an export. An unacknowledged final decision also prevents publication of an export. On a disposable endpoint with the health timer stopped, add `--audit-startup-recovery` to verify that the application never starts when the creation write fails after a successful admission. The fixture restores normal audit storage and rechecks protected files before it exits.

Both broker probes validate the configured verdict catalog using the same path ownership, file permissions, and endpoint target checks as a launch. A failed catalog check reports `catalog_invalid` and skips the sandbox canary.

After the local creation record is acknowledged, the broker checks the verdict catalog again before releasing the application. A different digest returns `catalog_changed`. A missing, invalid, or unavailable catalog returns `catalog_unavailable`. Both results end the waiting sandbox and withhold its export. The ordinary and protected intake brokers also recheck the launch policy. An updated policy returns `launch_policy_changed`, and a missing or invalid policy returns `launch_policy_unavailable`. This covers grants withdrawn while a launch is waiting. Start a new request under the current launch policy and catalog. Before offering a completed export, both brokers recheck the launch policy, verdict catalog, and local blocks against the snapshots that authorized the launch. If any changed or became unavailable, the broker withholds the output and records an export denial under the same launch ID, while keeping the original application result. The offline activity lookup shows both records. Wazuh rule 110145 matches the export denial when forwarding is available. On a disposable endpoint, add `--catalog-startup-recovery` to the protected-file fixture to verify a catalog replacement before application code runs, or `--catalog-export-recovery` to verify a replacement after the application finishes but before the client receives its output.

Forwarding status reflects the fresh local Wazuh agent connection. Confirm end-to-end delivery by checking for the event ID on the manager.

The opt-in timer samples every five minutes and appends to `/var/log/all-os-openedr-health/checks.jsonl` even while Wazuh is offline. Create the log with `sudo systemctl start all-os-openedr-health.service`, then add the packaged Wazuh localfile stanza to the endpoint and reload the rules on the manager. Rule `110127` records health samples. Rule `110142` identifies forwarding degradation with local checks ready. Rule `110143` identifies local protection or sensor degradation, including when forwarding is also unavailable. Rule `110144` identifies degraded local protection with a loaded AppArmor read-rule mismatch. Older degraded samples use rule `110128`. During a forwarding outage, inspect the local log for current status. Forwarded records describe the endpoint at their sample timestamp. Apply OpenSearch template version 28 to new dedicated indices or add the `data.openedr_health_local` keyword mapping to the active index. Include the local file in your site's log retention policy. [Wazuh localfile](../integrations/wazuh/health-localfile.xml) · [Wazuh rules](../integrations/wazuh/110100-openedr_rules.xml)

The health service rotates the active log at 1 MiB and keeps three backups. The packaged Wazuh input resumes unread records from the active file after a collector restart. Its 2 MB catch-up limit also bounds reads of older, oversized active files. Rotation during an outage can leave records in a backup, and a long outage can outlast local retention. [Wazuh collector restart behavior](https://documentation.wazuh.com/current/user-manual/reference/ossec-conf/localfile.html#only-future-events)

Use `sudo all-os-openedr-health --export-retained` to copy the retained JSON lines in chronological segment order. Compare their `openedr_event_id` values with those received for the affected endpoint and outage window. The export preserves IDs and timestamps for operator-directed replay of missing records. The packaged OpenSearch pipeline uses each event ID as its document ID. The export returns `2` and identifies affected segments on standard error if it skips damaged records or trims the beginning of an oversized segment created by an earlier release. Preserve the original logs when you need records outside the export bound. [OpenSearch pipeline](../integrations/wazuh/openedr-opensearch.conf)

### Protect local directories and mounted SMB shares

Pass `--protect-tree DIR` to grant recursive reads and have AppArmor block and audit writes, appends, and hard links through the protected paths. Pass `--write-directory DIR` to allow creation, updates, and renames of files directly under a separate existing directory. The writable rule leaves subdirectories outside its scope. AppArmor matches canonical paths and applies the profile to the managed workload and its descendants. [Debian AppArmor policy syntax](https://manpages.debian.org/trixie/apparmor/apparmor.d.5.en.html)

Add these arguments to the profile generation command for a workload that reads an archive and writes an outbox on the same mounted share.

```sh
    --protect-tree /srv/smb/archive \
    --write-directory /srv/smb/outbox
```

In the systemd drop-in, require the share before starting the workload.

```ini
[Unit]
RequiresMountsFor=/srv/smb
AssertPathIsMountPoint=/srv/smb
```

Keep writable directories and files distinct from protected data at the storage layer. Check for alternate exports, bind mounts, and hard links that expose the same data through write-approved paths. Enforce server-side access controls for clients and processes outside the OpenEDR profile. Verify the workload's allowed outputs and blocked mutations against a disposable share before applying the policy to live data.

After loading a generated profile, check its currently loaded write and append rules for specific files. Use the exact paths as seen by the workload and repeat the option for each existing file. The command checks the kernel locally while Wazuh is offline and leaves the file contents untouched.

```sh
sudo all-os-openedr-apparmor-policy --name workload \
  --verify-write-denial /srv/local/archive/canary \
  --verify-write-denial /srv/smb/archive/canary
```

Exit status `0` confirms denial of both permissions for all listed paths. Status `1` means the loaded policy allows at least one of those permissions. Status `2` means the check could not run, including when the profile is missing or in complain mode. Check the real service's AppArmor attachment and run the separate workload test on disposable files for evidence of actual I/O and mount access. [AppArmor file permission query](https://manpages.debian.org/trixie/libapparmor-dev/aa_query_label.2.en.html)

The same client-side AppArmor rules worked on a Debian 13 NFSv4.2 mount over TCP with `sec=sys`. The profile blocked appends to protected paths and allowed a write to a separate outbox on the export. Use the actual NFS mount path for the profile and service dependencies. Confirm the workload account can edit the chosen test files before applying the profile. [NFSv4.2 qualification evidence](https://github.com/Cormier-Solutions-LLC/all-os-openedr/issues/221#issuecomment-7305007277)

### Freeze writes on a protected NFS export

On a Debian 13 NFS server, mount the protected filesystem at its dedicated export path. The policy requires that path to remain a mountpoint. List every permitted client address or CIDR network. The generated entry uses synchronous writes, root squashing, and Kerberos privacy by default. Configure Kerberos before applying it, or specify `--security sys` for a trusted network that uses UID and GID authentication.

```sh
all-os-openedr-nfs-policy --directory /srv/protected-archive \
    --allow-client 192.0.2.12 --allow-client 2001:db8::12 > protected-archive.exports
```

Install the reviewed entry under `/etc/exports.d/` with a `.exports` suffix. Keep other exports of the same backing filesystem consistent with the protection policy. To freeze writes, save the current fragment, generate a replacement with `--freeze-writes` using the same active client selectors and authentication flavor, and install the replacement as the reviewed fragment.

```sh
sudo all-os-openedr-nfs-policy --directory /srv/protected-archive \
    --activate-freeze /etc/exports.d/protected-archive.exports
```

The command checks the installed fragment against the selected live export, updates only those client entries, and confirms that unrelated entries stayed the same. Verify that mounted clients can still read while their writes fail.

To restore writes for one export, reinstall its previous reviewed fragment and run:

```sh
sudo all-os-openedr-nfs-policy --directory /srv/protected-archive \
    --restore-writes /etc/exports.d/protected-archive.exports
```

The restore requires the same client selectors and authentication flavor. It restores writes only to the approved writers in the fragment, retaining read-only access for the other clients and preserving writer precedence across overlapping networks. Both operations work on the NFS server while Wazuh is offline. [Debian NFS export options](https://manpages.debian.org/trixie/nfs-kernel-server/exports.5.en.html) · [Debian export table administration](https://manpages.debian.org/trixie/nfs-kernel-server/exportfs.8.en.html)

The Debian 13 lab verified the default with NFSv4.2 and `sec=krb5p`. Its server exported an explicit read-only NFSv4 pseudoroot and separately mounted the protected and control filesystems beneath it. Configure the server principal for the server's canonical hostname, provision client machine and user credentials, and mount the protected path using that hostname. The Kerberos export rejected a client that requested `sec=sys`. During the freeze the existing handle and fresh mount both returned `EROFS` on writes, reads worked, and an unrelated export stayed writable. Restoring the saved fragment restored writes. Both Wazuh services were stopped in the test VM. [Debian client Kerberos credentials](https://manpages.debian.org/trixie/nfs-common/rpc.gssd.8.en.html) · [Debian server Kerberos credentials](https://manpages.debian.org/trixie/nfs-common/rpc.svcgssd.8.en.html)

To keep selected NFS clients writable, pass `--write-client ADDRESS_OR_CIDR` for each writer. The writer networks must be entirely covered by the `--allow-client` addresses and ranges. All other approved clients are read-only. Review the generated rules and apply the same export-table procedure above. Verify reads and denied writes from an unselected client on an existing mount, and a successful write from an approved client. The address list identifies clients, and the configured authentication flavor and backing file permissions still apply.

To revoke selected clients' write access on an active export, save its existing fragment. Generate and install a reviewed fragment with the same client selectors, authentication flavor, and export options, using `--write-client` for each retained writer. Apply it on the NFS server even if Wazuh is offline.

```sh
sudo all-os-openedr-nfs-policy --directory /srv/protected-archive \
    --revoke-writes /etc/exports.d/protected-archive.exports
```

The command applies read-only changes and verifies the selected export and the other entries in the live table. It rejects a fragment that adds a writer or places a read-only network entirely within a retained writer network. Where a broader reader overlaps a narrower writer, the writer may briefly see read-only access while the server restores rule precedence. Verify reads and failed writes from a revoked client on both its existing mount and a fresh mount. Also verify an approved client can still write. If needed, reinstall the saved fragment and run `--restore-writes`.

NFS policy activation checks the live export table against the server's mount layout before changing access and again before reporting success. A writable export with an overlapping backing path, including a bind mount or a child mount reached from a writable `crossmnt` export, must be removed or made read-only before activation. On a host with Samba installed, NFS activation also validates the configured writable Samba paths in the same mount namespace. Overlapping writable Samba shares must be removed or made read-only. Keep writable and protected data on separate filesystems when possible. The OpenEDR Samba and NFS commands share a local activation lock. Review hard links and serialize manual export, share, and mount changes with policy activation. [Linux mount identity](https://docs.kernel.org/7.0/filesystems/proc.html) · [Debian NFS export options](https://manpages.debian.org/trixie/nfs-kernel-server/exports.5.en.html)

### Enforce writer authorization on a Samba server

On a standalone Samba server running Debian 13, configure separate Unix reader and writer groups and give authenticated Samba accounts only the membership they need. Samba checks writer-group membership on the server, so onboarding the SMB client to OpenEDR is optional for this control. The backing filesystem must also grant writes to approved identities. Keep the protected data out of any other export that grants broader writes.

Install `samba`, `samba-vfs-modules`, and `rsyslog` on the server. Render a new dedicated share using an existing directory and groups.

```sh
all-os-openedr-samba-policy \
    --share protected-archive --directory /srv/samba/protected-archive \
    --readers-group archive-readers --writers-group archive-writers > protected-archive.conf
```

Review the section, install it as a root-owned fragment under `/etc/samba/`, and add `include = /etc/samba/protected-archive.conf` to the base Samba configuration. Use an unused share name and review the full effective configuration with `testparm -s` before loading it. This share requires SMB encryption and uses the `full_audit` VFS module. For updates or rollback, validate the replacement configuration and ensure clients reconnect to the share. Existing SMB connections can retain the permissions in effect when they connected. [Samba share configuration](https://www.samba.org/samba/docs/current/man-html/smb.conf.5.html)

Add `--allow-client IP_OR_CIDR` once for each approved IPv4 or IPv6 address or IPv4 CIDR network. List IPv6 clients as individual addresses. Samba restricts new share connections from both readers and writers to those sources. Existing Unix group and SMB encryption requirements still apply. Use the source address Samba sees after any network address translation. Check the full configuration because server-wide host rules can take precedence over the generated share rules. Use `testparm -s /etc/samba/smb.conf client-name client-address` and test a real encrypted connection from both an allowed and a disallowed address. After installing the validated fragment, activate the source restrictions on the server.

```sh
sudo all-os-openedr-samba-policy --share protected-archive --activate-client-restrictions
```

The command requires a share-specific list of literal addresses or rendered IPv4 networks and `hosts deny = ALL`. It refuses server-wide host rules. It reloads the server configuration, disconnects clients from this share, and checks that the previous connections are gone. The reload reads other pending Samba configuration changes too. Approved clients reconnect; existing connections to other shares stay open. Verify that a removed source cannot reconnect even with a valid writer account. If necessary, reinstall the previous validated allowlist and activate it again. Samba enforces the restrictions with Wazuh offline. Check Samba's connection log for a host denial. The VFS mutation audit starts after the share connection succeeds. [Samba host access controls](https://www.samba.org/samba/docs/current/man-html/smb.conf.5.html#HOSTSALLOW)

To retain read access for the writer group while limiting writes to selected accounts, render the share with `--allow-writer ACCOUNT` for each selected writer. The renderer checks that each named account is a non-root local member of the existing writer group. Samba then uses the saved account list. If a selected account leaves the writer group, regenerate the list without that account and reconnect the share. Other authorized members remain readers. File-system permissions and explicit Samba account denials still apply. After updating the validated fragment, run `sudo all-os-openedr-samba-policy --share SHARE --restore-writes` to activate the installed writer policy and confirm that the affected share's previous connections close. Verify that the previously writable handles are closed and both the allowed and restricted writers can reconnect with the intended access. Samba enforces the change with Wazuh offline. [Samba write list](https://www.samba.org/samba/docs/current/man-html/smb.conf.5.html#WRITELIST)

Samba activation checks the backing directories of the configured writable shares before reloading and again before reporting success. Another writable share on the same directory, a parent or child of it, or an overlapping bind mount or nested filesystem must be removed or made read-only first. A write list can override read-only mode. The check also treats printable shares and shares with administrative users as potentially writable. Keep application and storage changes serialized with policy activation and run the command in the Samba server's mount namespace. This check covers static shares reported by Samba configuration validation. Samba activation also checks the current kernel NFS export table on the same server, including writable child filesystems reached through crossmnt. A read-only alias on either protocol can remain. Apply changes to the running peer protocol before retrying activation, and review dynamically provisioned shares, hard links, and services in separate mount namespaces separately. [Samba share paths and write permissions](https://www.samba.org/samba/docs/current/man-html/smb.conf.5.html)

To revoke both read and write access for a local Samba account, regenerate the fragment with `--deny-user account-name`. Repeat the option for each account. Samba's share-level `invalid users` overrides membership in the writer group and replaces any inherited `invalid users` value. Preserve existing exclusions in the replacement and check the effective list. Use the Unix account name Samba sees on the standalone server. Review before replacing the root-owned fragment, then run these commands on that server. [Samba share access controls](https://www.samba.org/samba/docs/current/man-html/smb.conf.5.html#INVALIDUSERS)

```sh
sudo testparm -s
sudo all-os-openedr-samba-policy --share protected-archive --activate-denials
```

The command requires a share-specific list of literal accounts. It reloads the installed configuration and asks Samba to close newly denied connections to the named share. It checks Samba's connection table until no account on that list remains connected to the share. The reload also reads any other pending Samba configuration changes. Verify that a denied account cannot reconnect and that an approved writer and an unrelated share keep working. Roll back by restoring the previous validated fragment, reloading, and having the reinstated account reconnect. The policy takes effect on the SMB server with Wazuh offline. This control uses account identity. Unenrolled clients do not provide OpenEDR with the executable identity behind a write. [Debian Samba control commands](https://manpages.debian.org/trixie/samba-common-bin/smbcontrol.1.en.html) · [Offline revocation qualification](https://github.com/Cormier-Solutions-LLC/all-os-openedr/issues/223)

For a temporary write freeze, render the same share with `--freeze-writes` and retain its existing account and client restrictions. The new fragment clears the effective `write list` and keeps the authorized readers and writers eligible for read-only connections. Save the prior fragment, validate the replacement with `testparm -s`, and check that the named share shows `read only = Yes` and an empty write list.

```sh
sudo all-os-openedr-samba-policy --share protected-archive --activate-freeze
```

This command uses the standalone server's installed `/etc/samba/smb.conf`. It checks the effective share settings and the running Samba service, reloads the configuration, and closes connections to the named share. It reports success after Samba's connection table confirms that the previous connections are gone. Only the named share receives the disconnect request. Verify that an authorized account can reconnect and read, that new writes are denied, and that protected data is intact. To restore approved writes, reinstall the reviewed writer fragment and run `sudo all-os-openedr-samba-policy --share protected-archive --restore-writes`. The command requires an explicit writer list from the share's configured writer group. It checks that the previous connections to the named share close before reporting success. Verify that approved clients can reconnect and write and that readers remain read-only. Samba reloads its installed configuration for the server, so review other pending configuration changes before either operation. Both operations work with Wazuh offline. [Samba control commands](https://www.samba.org/samba/docs/current/man-html/smbcontrol.1.html) · [Samba connection status](https://www.samba.org/samba/docs/current/man-html/smbstatus.1.html)

Install `/usr/share/all-os-openedr/samba/rsyslog.conf` as a root-owned file under `/etc/rsyslog.d/`, validate with `rsyslogd -N1`, and reload the service. Merge the packaged `samba-localfile.xml` into the Wazuh agent on the Samba server. On the Wazuh manager, install `openedr-samba_decoders.xml` in the local decoders directory and `110114-openedr-samba_rules.xml` in the local rules directory. These files are under `/usr/share/all-os-openedr/wazuh/`. Confirm rule IDs 110114 through 110117 are available, validate the configuration, and restart the affected Wazuh components.

Rsyslog routes the share's original VFS audit payloads under the dedicated `openedr_smb_audit` tag. Wazuh alerts on failed file mutation calls and failed opens that requested mutation access. It retains the captured operation, share, account, client address, and audit line. The VFS log reports operation failures and their intent. It can differ from the SMB status returned to the client, so use client or server protocol evidence when an exact denial reason matters. Protect access to these logs and apply the retention policy for your environment. [Samba full-audit format](https://manpages.debian.org/trixie/samba/vfs_full_audit.8.en.html)

### Isolate a Debian endpoint through Wazuh

Enable this response only on enrolled Debian 13 endpoints with an out-of-band recovery console. The endpoint's kernel blocks IPv4 and IPv6 input, output, and routed forwarding while the lease is active. It keeps loopback, IPv6 neighbor discovery, and outbound TCP connections to the configured Wazuh manager address and port pairs. Existing endpoint firewall rules still apply. Use stable addresses and routes, and check management and console access before enabling the response. Layer 2 forwarding, separately attached network namespaces, and a privileged process that can alter firewall rules require their own controls.

1. Install `nftables` and `openssh-client` on the endpoint. Create `/etc/all-os-openedr/` owned by root. Give each endpoint a unique 32-character lowercase hexadecimal ID, set its enrolled Wazuh agent ID, and specify its manager's literal address and TCP port in root-owned `response.json` with mode `0600`. For example, `{"endpoint":"e24d48c344944aa9a902cbc5ed56b749","agent":"001","manager":{"ip":"192.0.2.10","port":1514}}`.
2. Put each approved operator's public signing key in root-owned `response-signers` with mode `0600`. An allowed-signers entry starts with the operator identity, then `namespaces="all-os-openedr-response-v1"` and the public key. Keep the private keys on operator workstations. Give the dispatch account the Wazuh `active-response:command` permission only for the intended `agent:id` or group. [OpenSSH allowed signers](https://man.openbsd.org/ssh-keygen#ALLOWED_SIGNERS) · [Wazuh RBAC](https://documentation.wazuh.com/current/user-manual/api/rbac/reference.html)
3. Install the packaged Wazuh launcher and prepare its audit log as shown below. Enable Active Response and add [the response localfile stanza](../integrations/wazuh/response-localfile.xml) on the endpoint. Reload the [OpenEDR rules](../integrations/wazuh/110100-openedr_rules.xml) on the manager. Use the current dedicated OpenSearch template if using that forwarding route. Keep automatic alert triggers disabled for this launcher.

```sh
sudo install -o root -g wazuh -m 0750 \
  /usr/share/all-os-openedr/wazuh/all-os-openedr-response \
  /var/ossec/active-response/bin/all-os-openedr-response
sudo install -d -m 0700 /var/log/all-os-openedr-response
sudo touch /var/log/all-os-openedr-response/actions.jsonl
sudo chmod 0600 /var/log/all-os-openedr-response/actions.jsonl
```

Replace the existing response localfile stanza when upgrading and restart the endpoint's Wazuh agent. Confirm that the manager receives a fresh response receipt. The collector can then resume from a saved read position in the active file after an outage, with a 2 MB catch-up limit. Inspect the local audit log if the outage exceeds that limit or the required record predates enrollment of the feed. [Wazuh collector restart behavior](https://documentation.wazuh.com/current/user-manual/reference/ossec-conf/localfile.html#only-future-events)

If the Wazuh agent already has a primary and standby manager configured, replace the single `manager` entry in `response.json` with a list of up to four distinct address and port pairs. Keep the endpoint ID and enrolled agent ID in the same file. For example, use `"manager": {"peers": [{"ip": "192.0.2.10", "port": 1514}, {"ip": "2001:db8::10", "port": 1514}]}`. The firewall allows outbound connections to the listed pairs during a lease, along with replies to those connections. Use IP literals, since DNS traffic stays blocked while isolated. Configure and verify agent failover independently before using isolation. A signed response uses the allowlist on the selected endpoint.

For Wazuh 4.14 failover during isolation, enroll the endpoint first and verify that both managers accept the same agent key. After enrollment, set `<enrollment><enabled>no</enabled></enrollment>` inside the agent's `<client>` configuration for this setup. Restart the agent and verify both manager connections before issuing an isolation lease. With automatic enrollment enabled, the agent can try the failed manager's enrollment port before moving to standby. That attempt can wait until the lease expires when the firewall drops enrollment traffic. Perform enrollment and key recovery outside an isolation lease. [Wazuh 4.14 agent enrollment settings](https://documentation.wazuh.com/4.14/user-manual/reference/ossec-conf/client.html#enrollment)

Select the alert and verify its endpoint in Wazuh. Use a synchronized signer workstation and endpoint clock. The endpoint accepts an approval for up to 60 seconds after signing. The example signs a 120-second lease and sends it to agent `001`. Set `ENDPOINT_ID`, `ALERT_ID`, and `SIGNING_KEY` from your environment. `WAZUH_AUTH_HEADER` is a private file containing the API authorization header, and `WAZUH_CA` is the API's trusted CA certificate.

```sh
umask 077
work=$(mktemp -d)
all-os-openedr-response sign isolate --endpoint "$ENDPOINT_ID" --agent 001 \
  --alert "$ALERT_ID" --signer incident-operator --key "$SIGNING_KEY" \
  --seconds 120 > "$work/isolate.json"
curl --fail-with-body --cacert "$WAZUH_CA" --header "@$WAZUH_AUTH_HEADER" \
  --header 'Content-Type: application/json' --request PUT \
  --data-binary "@$work/isolate.json" "$WAZUH_API/active-response?agents_list=001"
```

Save the lease ID printed by the signer. The Wazuh API reports delivery to the active response queue. Look for `openedr_response_result: isolated` in rule `110104` before treating isolation as applied. Audit records include the signed operator, agent, alert, and lease IDs. An `authorized` record shows the endpoint accepted the approval. `isolated` and `released` record firewall changes. The deadline remains searchable even if the endpoint cannot report when the kernel lease ends.

To extend a lease that is still active, repeat the signing command with `sign renew --lease LEASE_ID` and set `--seconds` to a duration that moves the deadline later. The new deadline is measured from the renewal approval's issue time and is limited to 900 seconds from that time. A renewal requires the same active lease for both IPv4 and IPv6. The endpoint updates both kernel timers in one transaction and preserves the existing firewall rules and manager allowlist. Confirm the `renewed` receipt under rule `110104`. A stale lease, replay, or request that would shorten the remaining interval is refused. [nftables element timeouts](https://wiki.nftables.org/wiki-nftables/index.php/Element_timeouts)

To restore access early, repeat the sample with `sign release --lease LEASE_ID` in place of `sign isolate`, omit `--seconds`, and send the resulting body to the same agent. If the management path is unavailable, run `sudo all-os-openedr-response local-release --lease LEASE_ID` from the endpoint console. The command refuses a different current lease and records the attempted lease in the local audit log. Omit `--lease` for emergency console recovery of whichever OpenEDR lease is current. An older approval cannot change a later lease. The in-kernel timeout restores filtering behavior if the manager or Wazuh agent stops, and reboot clears the temporary rules. Avoid saving the response table into persistent firewall configuration. If local release is unavailable, an administrator can inspect `nft list table inet all_os_openedr_response` and delete that table after verifying the lease comment. [Wazuh Active Response API](https://documentation.wazuh.com/current/user-manual/api/reference.html) · [nftables element timeouts](https://netfilter.org/projects/nftables/manpage.html)

#### Start a network isolation lease from the endpoint console

Use a root session on the endpoint's out-of-band console. The command reads the prepared `response.json` configuration and uses its manager peers. Wazuh and its agent can be offline, and the console does not need a signing key.

```sh
lease_id=$(sudo all-os-openedr-response local-isolate --seconds 120)
```

Save the printed lease ID. The kernel applies the same timed IPv4 and IPv6 restrictions as signed isolation. Choose a duration from 1 to 900 seconds. An active lease is refused, and expired rules can be replaced. The local log records `local_authorized` before the firewall changes and `local_isolated` after success. To restore access early, use `sudo all-os-openedr-response local-release --lease "$lease_id"`. A signed release for the same lease also works once the manager path is available again. [nftables timed elements](https://netfilter.org/projects/nftables/manpage.html)

From the root console, use `sudo all-os-openedr-response local-isolation-status` to read the current kernel lease ID and remaining IPv4 and IPv6 timers. The JSON reports `active` when both timed elements are present, `inactive` when both have expired or no lease exists, or `degraded` when only one remains. A partial lease returns exit status 1.

Extend a matching active lease with `sudo all-os-openedr-response local-renew --lease "$lease_id" --seconds 240`. The duration is measured from the current request. The command refuses a shorter deadline, an incorrect ID, or an expired or partial lease. Both timers update together, preserving the manager exceptions. The log records `local_authorized` and `local_renewed`. Status and renewal read the existing kernel lease and work without Wazuh or its configuration file. [Debian nftables element timeouts](https://manpages.debian.org/trixie/nftables/nft.8.en.html#ELEMENTS)

### Quarantine a managed executable from a Wazuh alert

To enable file quarantine, add `"quarantine": {"filesystem": "/srv/openedr-exec", "uuid": "VOLUME_UUID"}` to the endpoint's root-owned response configuration. Use the same dedicated ext4 execution volume and UUID as the managed launcher. On this volume the response accepts a root-owned ELF executable or shebang script up to 32 MiB with a single link, an administrator-controlled path, and ordinary execution permissions. The signed approval identifies the agent, endpoint, alert, volume, path relative to the mount, and expected SHA-256. Match the digest and relative path to the alert before signing.

```sh
all-os-openedr-response sign quarantine --endpoint "$ENDPOINT_ID" --agent 001 \
  --alert "$ALERT_ID" --signer incident-operator --key "$SIGNING_KEY" \
  --volume "$VOLUME_UUID" --path "$RELATIVE_EXECUTABLE" --sha256 "$FILE_SHA256" \
  > "$work/quarantine.json"
curl --fail-with-body --cacert "$WAZUH_CA" --header "@$WAZUH_AUTH_HEADER" \
  --header 'Content-Type: application/json' --request PUT \
  --data-binary "@$work/quarantine.json" "$WAZUH_API/active-response?agents_list=001"
```

Save the quarantine ID printed by the signer. The endpoint moves the verified inode into the root-only `.openedr-quarantine` directory on the same volume. The move preserves its ownership, permissions, and extended attributes. Look for `openedr_response_result: quarantined` under Wazuh rule `110125`. The action disables new launches through the original path and retains the file for investigation. Existing processes, open file descriptors, and other copies require their own response.

To restore after review, repeat the signing command with `sign restore --lease QUARANTINE_ID` and the original volume, relative path, and digest. A restore requires the matching receipt and refuses to overwrite an occupied destination, including a symlink. The file stays quarantined across a reboot and remains available to a root operator. If Wazuh is unavailable, use `sudo all-os-openedr-response local-restore --lease QUARANTINE_ID` from the endpoint console. The console command reads the original path and digest from the private receipt. Retain the receipts and the audit log according to site policy. [Linux atomic rename](https://manpages.debian.org/trixie/manpages-dev/renameat.2.en.html)

Use the current OpenSearch template for new indices, or add the keyword mappings for `data.openedr_response_file_sha256` and `data.openedr_response_volume_uuid` to the current dedicated index. The response audit records the digest, volume, quarantine ID, and Wazuh authorization fields. Restrict the signed dispatch body and local receipt to authorized operators because both include the original relative path.

#### Quarantine a managed executable from the endpoint console

With the same quarantine volume configured, a root operator can quarantine an executable from the endpoint console while Wazuh is offline. Use the reviewed volume UUID, the relative path on that volume, and the SHA-256 from the alert or independently verified evidence.

```sh
quarantine_id=$(sudo all-os-openedr-response local-quarantine \
  --volume "$VOLUME_UUID" --path "$RELATIVE_EXECUTABLE" --sha256 "$FILE_SHA256")
```

The command checks the same file identity, ownership, and executable restrictions as signed quarantine. It refuses a changed digest and moves the verified file into the same private vault. The local `authorized` and `quarantined` records include the `local_console` reason. To restore the file after review, run `sudo all-os-openedr-response local-restore --lease "$quarantine_id"`. A restore preserves any file that already occupies the original path. [Linux atomic rename](https://manpages.debian.org/trixie/manpages-dev/renameat.2.en.html)

Use `sudo all-os-openedr-response local-quarantine-list` to recover a quarantine ID while Wazuh is offline. The read-only vault report includes the configured volume, the original relative path and expected SHA-256 from each valid receipt, and the current status. A `held` entry passed the same file and digest verification used at restore. Use its `id` with `local-restore --lease` after review.

A `receipt_only` entry has a valid receipt and no held file. It can remain after a restore or an interrupted quarantine. Entries with `receipt_missing`, `receipt_unverified`, or `payload_unverified` need operator review. The command inspects up to 16 entries per page. Pass the returned `next_after` value to `--after` to continue until the cursor is null.

### Stop an enrolled Debian process from a Wazuh alert

Add a `process_targets` map to the root-owned response configuration. Each key is an explicitly enrolled systemd service in `system.slice`. Its value is the numeric UID of the service's dedicated non-root account. For example, use `"process_targets": {"workload.service": 1200}` to enroll one service. Use cgroup v2, keep the service cgroup under administrator control, and set `NoNewPrivileges=yes` and an empty `CapabilityBoundingSet=` on the workload. The endpoint checks the target's real, effective, saved, and filesystem UIDs, capability sets, and live cgroup membership.

Use an alert with `openedr_file_attribution: pidfd_snapshot` from the file or executable collector. Take the PID, boot ID, and actor ID from `openedr_pid`, `openedr_boot_id`, and `openedr_file_actor_id`. Match the observed UID and the workload's service unit to the approved configuration before signing. The actor ID identifies a process lifetime across PID reuse and exec. Sign only after verifying the endpoint in Wazuh.

```sh
all-os-openedr-response sign terminate --endpoint "$ENDPOINT_ID" --agent 001 \
  --alert "$ALERT_ID" --signer incident-operator --key "$SIGNING_KEY" \
  --pid "$TARGET_PID" --uid "$TARGET_UID" --boot-id "$BOOT_ID" \
  --actor-id "$ACTOR_ID" --unit "$TARGET_UNIT" > "$work/terminate.json"
curl --fail-with-body --cacert "$WAZUH_CA" --header "@$WAZUH_AUTH_HEADER" \
  --header 'Content-Type: application/json' --request PUT \
  --data-binary "@$work/terminate.json" "$WAZUH_API/active-response?agents_list=001"
```

The endpoint rechecks the actor and enrollment, sends `SIGKILL` through the Linux process descriptor, and checks for exit. Check rule `110126` for `terminated`. A `termination_pending` receipt means the signal was sent and exit was still unconfirmed when the five-second check ended. The response sends one signal to the selected process. Systemd can stop remaining processes or start a replacement according to the service's policy. Use the normal service start procedure after reviewing the workload. [Linux process descriptors](https://manpages.debian.org/trixie/manpages-dev/pidfd_open.2.en.html) · [Linux no new privileges](https://docs.kernel.org/userspace-api/no_new_privs.html)

Use the current OpenSearch template for new indices or add the process response mappings to the current dedicated index. The receipts record the PID, UID, boot ID, actor ID, unit, source alert, and response ID.

#### Inspect and stop an enrolled process from the endpoint console

With the same service enrollment configured, a root operator can verify the live process identity while Wazuh is offline. Use the PID selected from local endpoint evidence or the service's current processes.

```sh
sudo all-os-openedr-response local-process-target --pid "$TARGET_PID" --unit "$TARGET_UNIT"
```

Review the returned PID, UID, unit, boot ID, and actor ID. Use those values to authorize the exact target:

```sh
sudo all-os-openedr-response local-terminate --pid "$TARGET_PID" --uid "$TARGET_UID" \
  --unit "$TARGET_UNIT" --boot-id "$BOOT_ID" --actor-id "$ACTOR_ID"
```

The response rechecks the enrolled service, credentials, boot, and process identity before signaling through the process descriptor. It prints a response ID and result. A `termination_pending` result means the signal was sent and exit has yet to be confirmed. Console receipts use the `local_console` reason in the existing process response audit. [Debian process descriptors](https://manpages.debian.org/trixie/manpages-dev/pidfd_send_signal.2.en.html)

### Stop a contained launch from the Debian console

As a local administrator, list live launch IDs from the endpoint console or use the ID from a sandbox creation record. Use the live broker's details to identify the workload before stopping it. All three commands work with Wazuh offline and after the creation record has rotated out of the retained logs.

```sh
sudo all-os-openedr-response local-list
sudo all-os-openedr-response local-launch-info --launch-id LAUNCH_ID
sudo all-os-openedr-response local-stop --launch-id LAUNCH_ID
```

The details include the requesting UID, application label, measured digest, verdict, interpreter and Python module when applicable, and sandbox PID once the backend reports it. They omit arguments, source bytes, and input and output paths. Use the launch ID for the stop request. A launch can finish between inspection and stop, or show unavailable details until an older running broker exits.

The broker tears down the selected sandbox and records `operator_stopped` in the terminal launch decision. The command reports success after it sees that decision. Other requests keep their own brokers and sandboxes. The local response log records the launch ID and confirmation under rule `110126` when forwarded. Unknown, completed, and previous-boot launches are rejected. If the broker does not acknowledge the stop within five seconds, inspect the launch evidence before retrying.

To authorize the same response through Wazuh, add `"containment_stop": true` to the endpoint's root-owned response configuration. Use a sandbox creation alert under rule `110123` and confirm the target agent, launch ID, and boot ID. The signer needs the existing response signing key.

```sh
all-os-openedr-response sign stop-launch --endpoint "$ENDPOINT_ID" --agent 001 \
  --alert "$ALERT_ID" --signer incident-operator --key "$SIGNING_KEY" \
  --boot-id "$BOOT_ID" --launch-id "$LAUNCH_ID" > "$work/stop-launch.json"
curl --fail-with-body --cacert "$WAZUH_CA" --header "@$WAZUH_AUTH_HEADER" \
  --header 'Content-Type: application/json' --request PUT \
  --data-binary "@$work/stop-launch.json" "$WAZUH_API/active-response?agents_list=001"
```

The endpoint checks the signed agent, endpoint, boot, and delivery window before connecting to the selected launch. It advances the replay watermark only after authenticating the live broker, then sends the stop. The response receipt under rule `110126` includes the operator principal, originating alert, and launch ID. Use the `terminated` receipt to confirm the stop. [Wazuh Active Response API](https://documentation.wazuh.com/current/user-manual/api/reference.html)

On a disposable enrolled Debian 13 amd64 endpoint, run the qualification with writable ext4 and SMB or NFSv4.2 directories and the server directory backing the mounted fixture.

```sh
sudo sh scripts/qualify-debian-local-stop.sh workload-user /srv/local-fixture /mnt/share-fixture /srv/share-export
```

The [Debian EDR milestone](https://github.com/Cormier-Solutions-LLC/all-os-openedr/milestone/14) tracks Windows feature parity, including process lifetime and lineage, prevention, containment, and recovery.

## Enterprise Linux and Fedora RPM preview

Build the RPM inside a target release using a checkout or the versioned preview source archive. Install the build requirements and create a versioned RPM for that host.

```sh
sudo dnf install rpm-build systemd-rpm-macros tar gzip
sh packaging/rpm/build.sh "$(cat VERSION)" ./dist
sudo dnf install ./dist/all-os-openedr-*.rpm
sudo systemctl enable --now all-os-openedr.service
```

Build into an empty directory for each target so the install command selects one RPM. The build uses Python 3.11 on Enterprise Linux 9 and the system Python on Enterprise Linux 10 and Fedora. The systemd preset keeps the service disabled until an operator enables it. The RPM installs the CASL license and redistribution notice under `/usr/share/licenses/all-os-openedr`.

Run `scripts/check-rpm.sh` as root in a disposable target container to check build, install, upgrade, one-shot event generation, and removal. The `RPM compatibility` workflow runs that fixture on Rocky Linux 9 and 10 and Fedora 44 and 45 each week and when relevant files change on `main`. The workflow signs test packages with a disposable key and requires DNF to verify their signatures. It also supports maintainer dispatch.

For a Fedora build that will be installed with package signature verification, sign the RPM with an authorized OpenPGP signing key. Keep the private key on the signing host and verify the public key fingerprint on the endpoint. With RPM 6 and GnuPG, use `rpmsign --define '_openpgp_sign gpg' --addsign --key-id "$FINGERPRINT" ./dist/all-os-openedr-*.rpm`. On the endpoint, import the verified public certificate with `sudo rpmkeys --import ./operator-rpm-key.asc`, then install with `sudo dnf --setopt=localpkg_gpgcheck=1 install ./dist/all-os-openedr-*.rpm`. [RPM package signing](https://rpm.org/docs/6.1.x/man/rpmsign.1) Host systemd startup, SELinux enforcing behavior, Wazuh alert delivery, and the wider distribution matrix remain qualification items.

## Arch Linux package

Download the versioned `all-os-openedr-<version>-1-any.pkg.tar.zst` and corresponding `SHA256SUMS-<version>.txt` from [GitHub Releases](https://github.com/Cormier-Solutions-LLC/all-os-openedr/releases). In the download directory, set `version` to the download's full release version and verify the package before installing it.

```sh
version=0.5.0
package="all-os-openedr-$version-1-any.pkg.tar.zst"
awk -v name="./$package" '$2 == name' "SHA256SUMS-$version.txt" | sha256sum --check &&
    sudo pacman -U "./$package"
```

Enable the service once the package installs.

```sh
sudo systemctl enable --now all-os-openedr.service
```

On a build host with `base-devel`, `python`, and `systemd` installed, run `sh packaging/arch/build.sh "$(cat VERSION)" ./dist` as a regular user. The nightly filename contains the complete release identifier. Pacman uses a normalized metadata version so that the corresponding stable release sorts after it.

Run `sudo systemctl restart all-os-openedr.service` after an upgrade to load the new code. `sudo pacman -R all-os-openedr` stops the service and clears its enablement while retaining the event log. The package installs `LICENSE.md` and `NOTICE.md` under `/usr/share/licenses/all-os-openedr/`.

## Alpine APK and OpenRC

Install `alpine-sdk`, `openrc`, and `python3` on the Alpine build host. Configure `abuild` as an unprivileged builder with an operator-controlled package signing key. For a new local builder, `abuild-keygen -a -n` creates a key and configures `abuild` to use it. Install only the corresponding public key in `/etc/apk/keys/` on the trusted builder and target. Verify the public key with its owner before importing it.

```sh
sh packaging/alpine/build.sh "$(cat VERSION)" ./dist
```

Copy the signed APK to the target and install it as root. For a stable build, replace `VERSION` in the filename with its numeric version. For a nightly built from the preview source, pass the full release version to `build.sh` and install the emitted file. The nightly uses the UTC date as a prerelease suffix and the workflow run number as the APK package revision.

```sh
apk add ./all-os-openedr-VERSION-r0.apk
rc-service all-os-openedr start
rc-update add all-os-openedr default
```

The service is opt-in, including at boot. After a package upgrade, run `rc-service all-os-openedr restart` to load the new code. Removing the package stops the service and removes its runlevel entries while retaining the event log and service account. The package includes `LICENSE.md` and `NOTICE.md` in `/usr/share/licenses/all-os-openedr/`.

Alpine 3.23.8 and 3.24.4 passed signed APK install, upgrade, OpenRC start and restart, and removal in x86_64 containers. The service ran with no effective capabilities and wrote JSON lines to `/var/log/all-os-openedr/events.jsonl` with mode `0640`. A Wazuh 4.14.11 manager received an Alpine-generated event through a read-only shared log directory and matched rule 110101. On a shared filesystem, expose the log directory read-only to a supported Wazuh log reader and apply the JSON collection stanza below. Wazuh's [package list](https://documentation.wazuh.com/current/installation-guide/packages-list.html) currently provides DEB and RPM builds for Linux.

## Direct Wazuh ingestion and Wazah OpenSearch

1. Add [the JSON localfile stanza](../integrations/wazuh/localfile.xml) to the Wazuh agent's existing `ossec_config`. The Debian and Ubuntu package installs it at `/usr/share/all-os-openedr/wazuh/localfile.xml`. If the agent already monitors this path, update the existing stanza. Verify that the enrolled agent can read the protected log. The stanza allows Logcollector to catch up after a restart with a 2 MB limit on the existing file. Check earlier endpoint logs if an outage exceeds that window.
2. Reserve Wazuh local rule IDs 110100 and 110101 and install [the rules](../integrations/wazuh/110100-openedr_rules.xml) under `/var/ossec/etc/rules/` on the manager. Test the [fixture](../integrations/wazuh/process-observed.json) with `/var/ossec/bin/wazuh-logtest`. It should match 110101 at level 3. Adjust collection and severity to the site's alert volume before rolling out broadly.
3. Validate the Wazuh configuration and restart the services during the approved test window. Confirm a benign endpoint observation in the manager's `alerts.json`.
4. In a Wazuh-managed indexer such as Wazah's deployment, first verify the existing Filebeat stream by finding the alert in `wazuh-alerts-4.x-*`. If the management API reads those shared indices, set its prefix to `wazuh-alerts-4.x` and grant a read-only role with document-level security scoped to the OpenEDR source.
5. For a separate destination or dedicated indices on the existing OpenSearch cluster, follow the dedicated-index setup below.

References for supported topology and syntax are the [Wazuh OpenSearch integration](https://documentation.wazuh.com/current/integrations-guide/opensearch/index.html) and [Wazuh rule testing](https://documentation.wazuh.com/current/user-manual/ruleset/testing.html). The sample uses the Linux preview's normalized schema. The [upstream Windows guide](../getting-started/SettingFileBeat.md) describes log collection from `C:\ProgramData\edrsvc\log\*`. Capture representative logs on a licensed Windows test endpoint before implementing its normalization adapter.

### Read from the shared Wazuh alert indices

Install [the shared Wazuh reader role](../integrations/wazuh/openedr-wazuh-reader-role.json) with `PUT /_plugins/_security/api/roles/openedr_wazuh_reader`. Assign it to a dedicated manager API identity with no other role that grants alert access. Set `OPENSEARCH_INDEX_PREFIX=wazuh-alerts-4.x` and use the indexer's trusted CA. The role grants search on the shared alert pattern and uses an exact document-level filter on `data.openedr_source`. Verify that field is mapped as a keyword in the Wazuh indices. The role grants neither archive access nor write permission. Filebeat continues to use its separate existing writer. [Wazuh 4.14.11 alert index template](https://github.com/wazuh/wazuh/blob/v4.14.11/extensions/elasticsearch/7.x/wazuh-template.json) · [OpenSearch document-level security](https://docs.opensearch.org/2.19/security/access-control/document-level-security/)

With the native Wazuh template installed, run the role qualification command below with `--shared-wazuh`. It uses temporary alert and archive indices and a disposable reader credential. It verifies an unfiltered search excludes unrelated alerts in the same index, and confirms the reader cannot search archives or write alerts. It removes the test resources afterward. Verify the deployed identity and the endpoint-to-index delivery separately before enabling the manager against a live indexer.

To verify native delivery, take the agent ID, OpenEDR event ID, and expected rule ID from the endpoint and manager evidence. Use the same OpenSearch URL, trusted CA and scoped reader credentials as the manager.

```sh
python3 scripts/verify-wazuh-alert.py --agent-id "$WAZUH_AGENT_ID" \
  --event-id "$OPENEDR_EVENT_ID" --rule-id "$WAZUH_RULE_ID"
```

The command searches the shared alert indices and prints only the matched IDs, event type, and endpoint and manager timestamps. Exit status `1` means there was no exact match. Exit status `2` means the input, indexer connection or returned record could not be verified.

#### Keep native Filebeat replay idempotent

By default, replaying the same Filebeat alert with a fresh registry can produce another document in the same Wazuh index. For opt-in deduplication, save the exact alerts pipeline used by the installed Filebeat module with `GET /_ingest/pipeline/<pipeline-id>`, then compose a copy that fingerprints qualifying OpenEDR alerts before the native pipeline removes the original alert line.

```sh
python3 scripts/compose-wazuh-replay-pipeline.py wazuh-alerts-pipeline-backup.json \
  --pipeline-id "$WAZUH_ALERT_PIPELINE_ID" > openedr-wazuh-alerts-pipeline.json
```

Simulate the composed definition with the OpenSearch ingest API, then use an authorized cluster identity to install it under the same Wazuh alerts pipeline ID. The existing processors still choose the native daily index. The OpenSearch fingerprint processor uses the agent ID and the original Wazuh alert line, including its rule and payload, for normalized OpenEDR records with usable agent and event IDs. Byte-identical Filebeat replays share a document within the resulting index. Distinct alerts with the same event ID are stored separately, including alerts regenerated by Wazuh Manager. Other alerts retain their original behavior. Existing documents and records written to different daily indices remain separate. [OpenSearch fingerprint processor](https://docs.opensearch.org/latest/ingest-pipelines/processors/fingerprint/)

Keep the original definition for rollback and restore it under the same ID to remove deduplication from future deliveries. Check the active pipeline after Filebeat upgrades or pipeline reloads because loading a vendor definition can replace the composed one. [OpenSearch ingest APIs](https://docs.opensearch.org/latest/api-reference/ingest-apis/) · [Filebeat module pipelines](https://www.elastic.co/docs/reference/beats/filebeat/filebeat-modules-overview)

### Dedicated OpenSearch indices

Apply the following request bodies with a cluster operator identity. Map the roles to separate operator-managed identities. Use the writer only for Logstash and the reader only for alert search.

| API request | Body |
| --- | --- |
| `PUT /_index_template/openedr-alerts-v1` | [Index template](../integrations/wazuh/openedr-index-template.json) |
| `PUT /_plugins/_security/api/roles/openedr_v1_writer` | [Writer role](../integrations/wazuh/openedr-writer-role.json) |
| `PUT /_plugins/_security/api/roles/openedr_v1_reader` | [Reader role](../integrations/wazuh/openedr-reader-role.json) |
| `PUT /_plugins/_ism/policies/openedr-alert-retention-v1` | [Optional 30-day retention policy](../integrations/wazuh/openedr-retention-policy.json) |

The optional policy attaches to new dedicated indices and deletes them by index age. Choose the retention interval with the cluster owner before applying it. The index template maps the preview fields explicitly and leaves extra fields out of the mappings.

Before provisioning persistent accounts, a cluster operator can qualify the role definitions on the intended indexer with a synthetic alert. The first bulk write must create the generated index and inherit the shipped mappings. If the OpenEDR template is absent, the check stages it for the generated index alone. The check verifies that duplicate writes produce one searchable document, the reader cannot write, the writer cannot search, and both accounts are denied outside their scope. It removes its temporary accounts, roles, template, and indices when it exits.

```sh
python3 scripts/qualify-opensearch-roles.py \
  --url "$OPENEDR_OPENSEARCH_URL" --ca "$OPENEDR_OPENSEARCH_CA_FILE" \
  --admin-cert "$OPENSEARCH_ADMIN_CERT" --admin-key "$OPENSEARCH_ADMIN_KEY" \
  --integration-dir integrations/wazuh
```

Use the cluster's trusted CA and an operator-managed client certificate with permission to manage temporary indices and security roles. Run the check from the private cluster network. A successful check qualifies indexer access. The separate endpoint-to-index acceptance test below requires the staged Wazuh forwarder.

Install the [Logstash pipeline](../integrations/wazuh/openedr-opensearch.conf) on a host with read-only access to the manager's `alerts.json`. Merge the entry from [openedr-pipelines.yml](../integrations/wazuh/openedr-pipelines.yml) into the host's pipeline settings. Persist Logstash's data directory and the separate `OPENEDR_SINCEDB_PATH` position file. Supply `OPENEDR_OPENSEARCH_URL`, the approved CA at `OPENEDR_OPENSEARCH_CA_FILE`, and `OPENEDR_OPENSEARCH_USERNAME` and `OPENEDR_OPENSEARCH_PASSWORD` from the Logstash keystore. Size the persistent queue and upstream alert retention for the length of outage the site needs to tolerate.

The live pipeline resumes files it already tracks from the saved cursor and reads a newly discovered active file from the beginning. This includes alerts written to a replacement active file while Logstash was stopped. Keep the existing `OPENEDR_SINCEDB_PATH` and data directory when upgrading. Remove a previous `OPENEDR_FILE_START_POSITION=end` override to enable this behavior. On first installation, the default also processes the OpenEDR alerts already present in the active file.

To recover an approved batch from rotated archives, use a separate Logstash process with the same shipped pipeline and a separate persisted data directory. Stage only the selected complete Wazuh manager alert files in a directory mounted read-only to that process. The files can be plain JSON lines or gzip-compressed JSON alert rotations. Set `OPENEDR_FILE_MODE=read`, set `OPENEDR_WAZUH_ALERTS_PATH` to the absolute staged file path or a glob matching only the selected files, and set `OPENEDR_SINCEDB_PATH` to a new recovery cursor inside the separate data directory. Keep the live process in its default `tail` mode and keep TLS verification and the scoped writer and reader in place.

Read mode validates a gzip archive before sending any of its records and never deletes the source. Reuse the persisted data directory and cursor when replacing the recovery process. Stage files on local storage that keeps stable inode and device identifiers across restarts. After an interrupted gzip read or a change in those identifiers, an archive can replay from the beginning. The original event ID and observation date still address the same document. Set `OPENEDR_FILE_COMPLETED_LOG_PATH` to a writable file in the recovery data directory if you need a list of paths read. A listed path confirms ingestion by the file input. Search for each original event ID and observation timestamp in OpenSearch to verify delivery. Plan to rotate the optional completion log and retain the source files until you have verified the batch. [Logstash file identity and read mode](https://www.elastic.co/guide/en/logstash/8.19/plugins-inputs-file.html)

Validate the configuration, generate a benign observation, and query the dedicated index as the reader for its `data.openedr_event_id`. The UTC observation date determines the index and the event ID determines the document key, so an identical alert replay updates the same document. An observation emitted again with a new UTC date can appear in another daily index. Check that the writer receives 403 outside the dedicated index pattern before enabling the route.

For rollback, stop the dedicated forwarder and preserve its queue and position file. Restore the prior pipeline and manager rule configuration, then remove the endpoint stanza from the affected Wazuh agents and validate their configuration. A cluster operator can detach the optional retention policy when preserving the indexed records is required. Keep the existing Wazuh alert route in place during the change.

An isolated lab used Wazuh agent, manager, and indexer 4.14.11 with Logstash OSS 8.19.23 and OpenSearch output plugin 2.1.1. It verified duplicate handling, endpoint log rotation, the dedicated roles, and retention policy attachment. Twelve synthetic alerts queued during an indexer outage were indexed once each after a forced Logstash restart and indexer recovery. The production Wazah rollout and scheduled retention expiry remain to be verified.

## Kubernetes management preview

The stateless API serves recent OpenEDR alert fields from the dedicated OpenSearch index. The chart uses a private ClusterIP service, a disruption budget and multi-node scheduling. Use Kubernetes 1.30 or later with topology-spread node inclusion policies enabled. Keep at least two eligible worker nodes and enough allocatable capacity for a surge replica during an upgrade. Nodes with untolerated taints are excluded from the spread calculation. Before sending a bearer token across the network, use port forwarding for local testing or place a TLS-authenticating proxy in front of the service and apply your network policies.

Build `deploy/manager.Dockerfile` and make the resulting image available in your cluster's registry. Use a digest reference in the deployment. Create Kubernetes Secrets with the keys listed in [values.yaml](../deploy/chart/values.yaml), then supply a site-local values file to Helm.

```sh
helm upgrade --install openedr ./deploy/chart --namespace openedr --create-namespace \
  -f /path/to/site-values.yaml --wait --timeout 5m
```

### Qualify and promote the Fleet manager image

An eligible maintainer push to `main` or `release/**` publishes the manager image after the exact revision passes preview checks. Fleet uses the image digest for local staging and production. Endpoint package nightlies run independently.

- Verify that the `fleet/beta` GitRepo selects only `local-proxmox` and that its `openedr` namespace serves staging. Keep the recovery installation and data separate. Set `BETA_FLEET_CLUSTER` to `local-proxmox`. If it is unset, the workflow publishes the image and waits for staging to be configured.
- From the verified local context, read the `kube-system` namespace UID with `kubectl get namespace kube-system -o jsonpath='{.metadata.uid}'`. Store it in `BETA_FLEET_CLUSTER_UID`. In the GitHub `beta` environment, store `OPENEDR_BETA_KUBECONFIG` with the local HTTPS API server, inline CA, and a scoped token. Grant the token only `get` on the `kube-system` Namespace and `get` on the `openedr-openedr` Deployment in the `openedr` namespace.
- Restrict the runner group that serves the `cormier-runners` ARC scale set to the trusted workflow in this repository. The Linux runners need Bash, Git, GitHub CLI, kubectl, jq, and Mike Farah yq. The validation runner must be able to reach the local Kubernetes API. [GitHub runner-group access controls](https://docs.github.com/en/actions/how-tos/manage-runners/self-hosted-runners/manage-access)
- Verify that the `fleet/production` GitRepo targets Contabo. Provision `openedr-opensearch` (keys `url`, `username`, `password` and `ca.crt`), `openedr-manager` (`token`) and the `openedr-registry` pull Secret in each deployment namespace. Use `PRODUCTION_RELEASE_HOLD=true` to hold the Contabo handoff.

After local Fleet applies the staged bundle, the workflow verifies the cluster UID, the deployment's exact image digest and observed generation, and that all intended replicas are updated, ready, and available. It then hands the same image digest to `fleet/production`. A missing or failed local qualification stops promotion. Verify the serving digest and probe results on Contabo after Fleet applies the bundle. [Kubernetes deployment rollout completion](https://kubernetes.io/docs/concepts/workloads/controllers/deployment/#complete-deployment)

`deploy/fleet/values-<env>.yaml` holds the environment values. `scripts/render-fleet.sh` renders a bundle, and `--check` lints both environments.

`/healthz` checks the process, `/readyz` checks the mounted management token file and OpenSearch query access, and `/v1/events` requires a management bearer token. During an indexer outage or an invalid token update, the manager remains live and withdraws from the Service until readiness recovers. The preview provides read access to telemetry.

### Rotate the management bearer token

After upgrading all manager replicas to the rotation-capable release, update the existing Secret's `token` key with the old and replacement tokens on two separate lines. Each must be a distinct printable ASCII token with at least 32 characters. Keep the Secret mounted as a directory. Kubernetes propagates Secret volume changes asynchronously, and the manager reads the mounted file on each request. [Kubernetes Secret volume updates](https://kubernetes.io/docs/concepts/configuration/secret/#using-secrets-as-files-from-a-pod)

Verify that the new token authenticates on every pod over your existing trusted management path, then switch clients to it. Leave both tokens in the Secret until those clients have moved. Publish only the new token to end the overlap, and verify every replica accepts the new token and rejects the retired one. To roll back while both tokens remain authorized, switch clients back to the old token. Keep both tokens in the same Secret update so a replica always reads one complete credential set.

With the same manager authorization, `GET /v1/agents/007/summary?limit=25` returns redacted event counts for one numeric Wazuh agent ID. Preserve leading zeros and request 1 to 100 entries. The latest health report is selected by the endpoint's UTC observation time, even if an older report arrives later during replay. The `healthFreshness` field is `stale` when the last report is more than 15 minutes old, `fresh` for a more recent report, or `unknown` when there is no eligible report. Health states describe that report. The manager skips observations more than one minute ahead of its own clock. Enrollment and agent version remain unknown. See the [portable CLI guide](../portable-cli/all-os-openedr/README.md) to query or save the report.

Use `GET /v1/fleet/health?agents=007,042` to check up to 50 distinct agent IDs from your Wazuh inventory in one authenticated request. Preserve leading zeros. The response keeps the supplied order and includes one row per requested ID. Rows with no eligible report have unknown protection and freshness. An endpoint that has never produced an indexed health report needs to be included by its inventory ID to appear here. Both the fleet query and the single-agent summary report `workspaceProtection`, including `kernel_rule_mismatch` for the latest eligible observation that detected a loaded AppArmor mismatch. Older observations without that field appear as unknown. Both views also show signed native approval health as `nativeApprovals`. `denied_approval_present` identifies a registered approval that still matches a blocked digest. `policy_unverified` means the endpoint could not verify the policy or registrations. `consistent` and `not_configured` describe a verified check and an unconfigured check, respectively. Use freshness to interpret the last observation. Older records show `unknown`. Reports include only the status. Use the summary for a single agent when you need event counts alongside its health. A successful search without an eligible report returns unknown. If the configured index prefix matches no readable index, a search times out, or a shard search fails, the API returns HTTP 503. Check the dedicated OpenEDR index prefix, index health, and the reader account's access. The manager readiness probe also returns 503 until it can search the index.

The `launchBroker` and `intakeBroker` fields report the ordinary launch and protected intake broker states from the same health sample. `filesystem_isolation_failed` identifies a failed sandbox filesystem check, `broker_unavailable` identifies an inaccessible broker socket, and `not_configured` means the broker has no enrolled configuration. Older samples show `unknown`. Use `healthFreshness` to interpret the observation. A replayed older observation does not supersede a newer one.

Qualification used a local Kubernetes 1.35.8 cluster with three workers and a TLS fixture. The manager served authenticated traffic during a rolling upgrade, pod replacement, and a planned worker drain. After the drain, the remaining two workers carried all three replicas. Rehearse these operations against your site topology and capacity before enabling live traffic.

## Plugin contract

Agent plugins declare a name, API version, role and factory. Collectors provide `poll()` and return normalized event dictionaries. Sinks implement `write(events)`. Select the built-in plugins with `--collector linux-processes` and `--sink json-lines`.

An operator can install a trusted Python distribution into the service's environment and select an entry point explicitly as `distribution:plugin-name`. Use the `all_os_openedr.plugins` entry point group and export a `Plugin` object from `all_os_openedr.plugins` with API version 1 and the role `collector` or `sink`. Plugins run in the agent process with its permissions. The agent loads only explicitly selected entry points.

### Install the Debian collector and Wazuh sink examples

From the versioned source archive on Debian 13 with the matching core package installed, build the example distribution in a root-owned environment. The build uses the Debian-packaged build dependencies and requires no Python package index.

```sh
sudo apt install python3-venv python3-setuptools python3-wheel
sudo python3 -m venv --system-site-packages /opt/all-os-openedr-plugin-examples
sudo install -d /opt/all-os-openedr-plugin-examples/source
sudo install -m 0644 ./integrations/plugins/pyproject.toml \
    ./integrations/plugins/openedr_plugin_examples.py LICENSE.md NOTICE.md \
    /opt/all-os-openedr-plugin-examples/source/
sudo /opt/all-os-openedr-plugin-examples/bin/python -m pip install \
    --no-index --no-deps --no-build-isolation /opt/all-os-openedr-plugin-examples/source
cd /usr/lib/all-os-openedr
timeout 10s /opt/all-os-openedr-plugin-examples/bin/python -B -m all_os_openedr \
    --collector all-os-openedr-plugin-examples:linux-init \
    --sink all-os-openedr-plugin-examples:wazuh-process-jsonl \
    --output "$HOME/openedr-plugin-check.jsonl" --once
```

The collector reuses the process sampler and keeps only PID 1 in the visible PID namespace. The sink accepts complete schema 1 process observations and writes the fields used by Wazuh rule 110101 to a local file. Extra fields are dropped. Use the [Wazuh agent stanza and manager rule](#direct-wazuh-ingestion-and-wazah-opensearch) to forward the service log. The agent handles network delivery, so the sink can write while Wazuh is offline and the service can retain its existing network restrictions.

To run the example continuously, use a systemd drop-in for `all-os-openedr.service` to replace `ExecStart` with the example interpreter and selectors, omitting `--once` and `--output` to keep the packaged log path. Apply site-appropriate `MemoryMax` and `CPUQuota` in that drop-in. Plugins execute synchronously, so a slow or hung plugin can delay the agent. The smoke command's timeout bounds that one run. The polling interval controls when the next sample begins, and there is no per-plugin timeout in the in-process API. Use local, bounded work in plugin callbacks.

Stop the example service when installing an updated plugin distribution. Review the supported API and roles, run the smoke command, and restart using the approved environment. An incompatible declaration stops startup. Restore the previous distribution and interpreter path to roll back, or remove the drop-in to resume using the packaged collector and sink. The existing log can be retained across these changes.

## macOS

Run `sh packaging/macos/install.sh` for the installer stub. The native plan covers Apple silicon and Intel, the Endpoint Security entitlement, signed system extensions, notarization, and real-device install and removal tests.

## GitHub delivery

The project moves work from Backlog to Open, In Process, Pending Merge, Merged, and Released. Move an issue to Released when the published version contains it and the target's delivery checks pass. Daily upstream reconciliation imports clean changes from the corresponding upstream branch. Each import records the upstream commit as the merge's second parent. A conflict, a history rewrite that drops the previously imported commit, or changes to licensing or workflow files requires maintainer review.

Nightly filenames and tags use `<version>-nightly.<UTC date>.r.<workflow run number>.g<commit>`. The run number orders builds from the same day, including when the commit hashes sort in reverse order. Rerunning the workflow keeps its original date, run number, and tag. Scheduled and manually dispatched nightlies skip building when the same commit already has a published nightly. A failed publication leaves the commit eligible for the next nightly. Publication validates an existing tag against the build commit and verifies the published checksums before leaving the assets in place.

After publication, render the release notes into a checkout of the project's GitHub Wiki with an authenticated GitHub CLI.

```sh
python3 scripts/render-release-wiki.py RELEASE_TAG /path/to/wiki
```

The preview workflow publishes the versioned notes and release index after publishing the assets. To retry a published tag independently, dispatch **Preview CI and release** from main with channel `wiki` and set `wiki_tag` to that release tag. The job uses the repository token by default. If the wiki rejects its Git push, configure `OPENEDR_WIKI_TOKEN` with a maintainer-controlled credential authorized to write the wiki before retrying.

Use the same release-specific changes, upgrade steps, and known limitations in the release and the wiki. Include them in the published release notes under the Markdown headings `## Changes`, `## Upgrade`, and `## Known limitations`. Review the versioned page and release index. Update affected wiki how-to and reference pages and add screenshots where useful. Commit and push the wiki changes, then verify the release page and its links. The renderer uses the published release notes and links to the installation guide at the tagged commit. Run it again with the same tag to refresh the existing page. Use `--draft-details FILE` with a separate directory to prepare notes for an older release whose published notes lack those sections. This mode labels the file as a draft and omits the release index.

GitHub's repository Actions policy restricts workflow execution to the maintainer and permits only `push`, `pull_request_target`, `schedule`, and `workflow_dispatch`. Keep that policy active before enabling Actions. Maintainer updates and same-repository maintainer PRs from protected `codex/` or `release/` branches use `cormier-runners`. The PR workflow uses the base branch definition and checks out the exact head SHA after its identity checks pass. Contributors can run `sh scripts/check-preview.sh` in a local Linux environment and submit changes from their own forks. Keep the maintainer-only branch and stable tag rulesets active. Use Codex review on the exact PR revision before merging or publishing a stable release.

For stable publication, open the maintainer release PR against main. Verify the Codex summary reports a completed code review with no unresolved findings on the final PR head. Merge while the PR head and resulting release commit have the same tree. Update the maintainer branch `release/<version>` to that release commit, push the matching `v<version>` tag, and dispatch `Preview CI and release` on that branch with the stable channel.
