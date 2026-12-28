#!/bin/sh
set -eu

root=$(CDPATH='' cd -- "$(dirname -- "$0")/.." && pwd)
cd "$root"
python3 -B portable-cli/all-os-openedr/check_summary.py
work=$(mktemp -d)
trap 'rm -rf -- "$work"' EXIT
python3 -B -m all_os_openedr --once --output "$work/events.jsonl"
python3 -B - "$work/events.jsonl" <<'PY'
import array
import base64
import ctypes
import errno
import fcntl
import hashlib
import json
import os
import re
import select
import signal
import socket
import struct
import tempfile
import subprocess
import sys
import threading
import uuid
import zipapp
import zipfile
import zlib
from argparse import ArgumentTypeError
from concurrent.futures import ThreadPoolExecutor
from contextlib import ExitStack, nullcontext, redirect_stderr, redirect_stdout
from http.client import HTTPConnection
from http.server import ThreadingHTTPServer
from io import BytesIO, StringIO
from pathlib import Path
from tempfile import TemporaryDirectory
from types import SimpleNamespace
from unittest.mock import MagicMock, Mock, call, patch
from xml.etree import ElementTree

from all_os_openedr.apparmor_policy import (
    AA_MAY_APPEND, AA_MAY_WRITE, main as apparmor_policy_cli, policy_path, profile_name, render_profile,
    render_workspace_interpreters, workspace_profile_labels,
)
from all_os_openedr.agent import PLUGINS, RotatingJsonLines
from all_os_openedr.console_terminal import TerminalOutput, valid_dimensions
from all_os_openedr.containment_records import AUDIT_BOUNDARIES, AUDIT_LOSS_START, AUDIT_LOST, LIVE_ANCHOR_FIELDS, public_fields
from all_os_openedr.application_protocols import FTPRequests, HTTPRequests, PATH_LIMIT
from all_os_openedr.dns_observations import DNSRequests
from all_os_openedr.audit_rules import config_target, executable, login_uid, render_config_rules, render_rules
from all_os_openedr.containment import AuditUnavailable, IMMUTABLE_SEALS, LAUNCH_FAILED, has_volume_approval, launch, launch_download, namespace_status, run_backend, sandbox_identity, script_runtime
from all_os_openedr.containment import (
    LaunchAuthorizationRejected, load_launch_catalog, main as standalone_launch, python_zipapp_start, verify_startup_catalog,
)
from all_os_openedr.dns_observations import DNSTrace, dns_name
from all_os_openedr.endpoint_health import (
    SENSORS, SENSOR_PROFILES, broker_health, forwarder_health, intake_broker_health, intake_health, intake_read_health,
    native_health, sample, sensor_health, workspace_health,
)
from all_os_openedr.ima_policy import boot_policy_bytes
from all_os_openedr.ima_probe import NATIVE_ALLOWED, NATIVE_DENIED
from all_os_openedr.executable import ExecutableOpen, MAX_EXECUTABLE_SIZE, inspect_descriptor, parse_catalog, read_catalog
from all_os_openedr.executable_policy import policy_event, update_catalog
from all_os_openedr.file_provenance import DFID_NAME, FID, INFO_HEADER, METADATA, NEW_DFID_NAME, OLD_DFID_NAME, ON_DIRECTORY, OVERFLOW, RENAME, FileProvenance, decode_events, mounted_filesystem_uuid
from all_os_openedr.ima_audit import parse_failure as parse_ima_failure
from all_os_openedr.ima_policy import IMA_ATTRIBUTE, IMA_SHA256_PREFIX, approve as ima_approve, policy_rules, revoke as ima_revoke, select_filesystem
from all_os_openedr.launch_broker import DOCUMENT_LENGTH, DOCUMENT_LIMIT, INTAKE_SOCKET_PATH, MAX_MESSAGE, PEER, parse_policy, print_output, probe_broker, read_local_file, read_export, receive_snapshot, receive_message, receive_pipes, save_export, sealed_snapshot, send_descriptors, send_message, service, validate_reply, verify_project_members
from all_os_openedr.launch_broker import capture_ruby_selection, desktop_native_approval
from all_os_openedr.launch_records import append_record as append_launch_record
from all_os_openedr.nested_display import DisplayDisconnected, display_cancelled, validate_host_display, wait_for_display
from all_os_openedr.manager import ACTIVITY_ROUTE, CONTAINMENT_ROUTE, PROCESSES_ROUTE, Index, Manager
from all_os_openedr.network_trace import MAX_ACCOUNT_EVENTS_PER_SECOND, MAX_ACTOR_EVENTS_PER_SECOND, ObservationBudget
from all_os_openedr.plugins import API_VERSION, Plugin, Registry
from all_os_openedr.python_module import inflate_zipapp_member, verify_workspace_module, verify_zipapp, workspace_module_archive
from all_os_openedr.node_project import capture_project, read_project
from all_os_openedr.proc_connector import CONNECTOR, EXEC, EXIT, FORK, NETLINK, PROC, Lifecycle, StreamGap, proc_records
from all_os_openedr.process_tree import containment_process_tree
from all_os_openedr.protocol_observations import CLOSED_SOCKET, HEADER_BYTES, SYN, Packet, ProtocolTrace
from all_os_openedr.removable_copies import PATH_BYTES, TransferLog, TransferTrace, Volume
from all_os_openedr.removable_storage import Mount, RemovableStorage
from all_os_openedr.response import (
    apply, apply_containment_stop, apply_process_response, decode_token, isolation_rules, local_isolation_status, manager_peers,
    move_without_replacing, quarantine_inventory, serve, stop_containment_digest,
)
from all_os_openedr import containment_lookup, sandbox_audit
from all_os_openedr.sandbox_audit import ActivityBudget, parse_event as parse_sandbox_activity
from all_os_openedr.removal_guard import changed_since_boot, removal_blockers, workspace_profile_loaded
from all_os_openedr.samba_policy import (
    account_name, activate_share_policy, connected_trees, export_directory, render_share,
    share_name, verify_share_backing, verify_share_policy,
)
from all_os_openedr.nfs_policy import (
    apply_export_policy, client_network, export_mounts, export_path, live_exports,
    readers_shadow_writers, render_export, require_isolated_export,
)
from all_os_openedr.tcp_observations import TCPTrace

with TemporaryDirectory() as work:
    root = Path(work)
    assert not list(removal_blockers(root))
    policy = root / "etc/all-os-openedr-launch.json"
    policy.parent.mkdir()
    policy.write_text('{"download_intakes": {"1000": "intake-1000"}}', encoding="utf-8")
    assert "withdraw for each managed account" in list(removal_blockers(root))[0]
    policy.write_text('{"download_intakes": {}, "download_withdrawing_uid": 1000}', encoding="utf-8")
    assert "withdraw for each managed account" in list(removal_blockers(root))[0]
    policy.write_text('{"download_intakes": {}}', encoding="utf-8")
    assert not list(removal_blockers(root))
    marker = root / "run/all-os-openedr-native-withdrawal-reboot"
    marker.parent.mkdir()
    marker.touch()
    assert "Reboot" in list(removal_blockers(root))[0]
    profile = root / "etc/apparmor.d/all-os-openedr-workspace"
    profile.parent.mkdir()
    profile.touch()
    assert "AppArmor" in list(removal_blockers(root))[-1]
    marker.unlink()
    profile.unlink()
    assert not list(removal_blockers(root))
    policy.unlink()
    boot = root / "etc/ima/ima-policy"
    boot.parent.mkdir()
    boot.write_bytes(
        b"dont_appraise func=FILE_CHECK mask=^MAY_READ fsuuid=dead-beef uid=995\n"
        b"appraise func=BPRM_CHECK uid=1000 fowner>0 appraise_type=imasig\n"
    )
    assert "remaining managed native IMA rules" in list(removal_blockers(root))[0]
    boot.unlink()
    assert not list(removal_blockers(root))
    boot.touch()
    stats = root / "stat"
    with patch("all_os_openedr.removal_guard.BOOT_STAT", stats):
        stats.write_text(f"btime {int(boot.stat().st_mtime) - 10}\n", encoding="ascii")
        assert changed_since_boot(boot)
        stats.write_text(f"btime {int(boot.stat().st_mtime) + 10}\n", encoding="ascii")
        assert not changed_since_boot(boot)
    enabled = root / "enabled"
    loaded = root / "profiles"
    with patch("all_os_openedr.removal_guard.LOADED_PROFILES", loaded), \
            patch("all_os_openedr.removal_guard.APPARMOR_ENABLED", enabled):
        enabled.write_bytes(b"Y\n")
        assert not workspace_profile_loaded(False)
        try:
            workspace_profile_loaded(True)
        except ValueError as error:
            assert "securityfs" in str(error)
        else:
            raise AssertionError("An enrolled host requires an available AppArmor profile list")
        enabled.write_bytes(b"N\n")
        assert not workspace_profile_loaded(True)
        loaded.write_text("all-os-openedr-workspace-stock (enforce)\n", encoding="ascii")
        assert workspace_profile_loaded(True)

for content, expected in (
    (b"use strict;\n", ("perl", ())),
    (b"#!/usr/bin/perl -w\nuse strict;\n", ("perl", ("-w",))),
    (b"#!/usr/bin/env python3\nprint('fixture')\n", None),
    (b"#!/usr/bin/perl -I.\nuse strict;\n", None),
):
    options = SimpleNamespace(catalog=None, script_operand="perl", arguments=(), timeout=30, allow_perl=True)
    with sealed_snapshot("perl-operand-preview", (content,)) as snapshot, \
            patch("all_os_openedr.containment.load_launch_catalog", return_value={}), \
            patch("all_os_openedr.containment.sandbox", return_value=(17, "complete", 419)) as run, \
            patch("all_os_openedr.containment.emit") as report:
        event = {}
        status = launch_download(snapshot, options, event, reporter=report)
        if expected is None:
            assert status == LAUNCH_FAILED
            assert report.call_args.args[1:] == ("blocked", "unsupported_interpreter")
            run.assert_not_called()
        else:
            assert status == 17
            assert run.call_args.args[3] == expected
for content, accepted in (
    (b"puts 17\n", True),
    (b"#!/usr/bin/env ruby\nputs 17\n", True),
    (b"#!/usr/bin/ruby -rfixture\nputs 17\n", False),
    (b"#!/usr/bin/perl\nputs 17\n", False),
    (b"\xef\xbb\xbf#!/usr/bin/ruby -rfixture\nputs 17\n", False),
):
    options = SimpleNamespace(catalog=None, script_operand="ruby", arguments=(), timeout=30, allow_ruby=True)
    with sealed_snapshot("ruby-operand-preview", (content,)) as snapshot, \
            patch("all_os_openedr.containment.load_launch_catalog", return_value={}), \
            patch("all_os_openedr.containment.sandbox", return_value=(17, "complete", 419)) as run, \
            patch("all_os_openedr.containment.emit") as report:
        status = launch_download(snapshot, options, {}, reporter=report)
        if accepted:
            assert status == 17
            assert run.call_args.args[3] == ("ruby", ())
        else:
            assert status == LAUNCH_FAILED
            assert report.call_args.args[1:] == ("blocked", "unsupported_interpreter")
            run.assert_not_called()
for content, accepted in (
    (b"print -r -- fixture\n", True),
    (b"#!/usr/bin/zsh -u\nprint -r -- fixture\n", True),
    (b"#!/usr/bin/zsh -c\nprint -r -- fixture\n", False),
    (b"#!/bin/bash\nexit 17\n", False),
):
    options = SimpleNamespace(catalog=None, script_operand="zsh", arguments=(), timeout=30, allow_zsh=True)
    with sealed_snapshot("zsh-operand-preview", (content,)) as snapshot, \
            patch("all_os_openedr.containment.load_launch_catalog", return_value={}), \
            patch("all_os_openedr.containment.sandbox", return_value=(17, "complete", 419)) as run, \
            patch("all_os_openedr.containment.emit") as report:
        status = launch_download(snapshot, options, {}, reporter=report)
        if accepted:
            assert status == 17
            assert run.call_args.args[3] == ("zsh", ())
        else:
            assert status == LAUNCH_FAILED
            assert report.call_args.args[1:] == ("blocked", "unsupported_interpreter")
            run.assert_not_called()
with TemporaryDirectory() as temporary:
    candidate = Path(temporary) / "candidate"
    content = b"#!/bin/sh\nexit 0\n"
    digest = hashlib.sha256(content).hexdigest()
    candidate.write_bytes(content)
    with candidate.open("rb") as opened:
        candidate.unlink()
        candidate.write_bytes(b"replacement")
        snapshot = BytesIO()
        observation = inspect_descriptor(opened.fileno(), snapshot=snapshot)
        assert observation["openedr_executable_sha256"] == digest
        assert observation["openedr_executable_format"] == "script"
        assert observation["openedr_executable_path"].endswith(" (deleted)")
        assert snapshot.getvalue() == content
    with candidate.open("wb+") as opened:
        opened.truncate(MAX_EXECUTABLE_SIZE + 1)
        oversized = MAX_EXECUTABLE_SIZE + 1
        observation = inspect_descriptor(opened.fileno(), appimage_limit=oversized)
        assert observation["openedr_executable_measurement"] == "size_limit"
        assert "openedr_executable_sha256" not in observation
        opened.write(b"\x7fELF" + bytes(4) + b"AI\x02")
        opened.flush()
        assert inspect_descriptor(opened.fileno())["openedr_executable_measurement"] == "size_limit"
        observation = inspect_descriptor(opened.fileno(), appimage_limit=oversized)
        opened.seek(0)
        assert observation["openedr_executable_sha256"] == hashlib.file_digest(opened, "sha256").hexdigest()
    catalog = Path(temporary) / "catalog.json"
    catalog.write_text(json.dumps({"schema": 1, "verdicts": {digest: "trusted"}}))
    target = "1" * 32
    assert read_catalog(catalog, target=target) == (None, {})
    if os.geteuid() == 0:
        assert read_catalog(catalog)[1] == {digest: "trusted"}
        catalog.write_text(json.dumps({"schema": 2, "target": target, "revision": 1,
                                       "signer": "test-signer", "verdicts": {digest: "untrusted"}}))
        assert read_catalog(catalog, target=target)[1] == {digest: "untrusted"}
        assert read_catalog(catalog, target="2" * 32) == (None, {})
    catalog.chmod(0o666)
    assert read_catalog(catalog) == (None, {})
    assert read_catalog(None) == (None, {})

    execution_uuid = uuid.UUID("a431703b-1fb1-43c3-9344-4cfac8e9ef6c")
    assert list(policy_rules(execution_uuid)) == [
        f"appraise func=BPRM_CHECK fsuuid={execution_uuid}",
        f"appraise func=MMAP_CHECK mask=MAY_EXEC fsuuid={execution_uuid}",
    ]
    rules = list(policy_rules(execution_uuid, 999))
    assert rules[:2] == list(policy_rules(execution_uuid))
    assert rules[2:] == [
        f"dont_appraise func=FILE_CHECK mask=^MAY_READ fsuuid={execution_uuid} uid=999",
        f"appraise func=FILE_CHECK mask=^MAY_READ fsuuid={execution_uuid} uid>0",
    ]
    for invalid in (-1, 0, 4294967295):
        try:
            list(policy_rules(execution_uuid, invalid))
        except ValueError:
            pass
        else:
            raise AssertionError("IMA read policy accepted an invalid launcher UID")
    expected_user_rules = [
        f"appraise func={hook} {field}={uid} fowner>0 appraise_type=imasig"
        for uid in (1000, 1001)
        for field in ("uid", "euid")
        for hook in ("BPRM_CHECK", "CREDS_CHECK", "MMAP_CHECK mask=MAY_EXEC")
    ]
    assert list(policy_rules(execution_uuid, 999, appraise_uids=(1001, 1000, 1000))) == rules + expected_user_rules
    assert list(policy_rules(None, appraise_uids=(1001, 1000))) == expected_user_rules
    for launcher_uid, appraise_uids in ((None, ()), (999, (1000,))):
        try:
            list(policy_rules(None, launcher_uid, appraise_uids=appraise_uids))
        except ValueError:
            pass
        else:
            raise AssertionError("IMA accepted an empty policy or a volume read exception without a volume")
    for invalid in (-1, 0, 999, 4294967295, True, "1000"):
        try:
            list(policy_rules(execution_uuid, 999, appraise_uids=(1001, invalid)))
        except ValueError:
            pass
        else:
            raise AssertionError("IMA accepted an invalid appraisal UID or the containment launcher UID")
    try:
        select_filesystem("/")
    except ValueError:
        pass
    else:
        raise AssertionError("IMA accepted the root filesystem")
    configured = SimpleNamespace(execution_volume=(temporary, str(execution_uuid)))
    event = {}
    with patch("all_os_openedr.containment.select_filesystem", side_effect=OSError), \
         patch("all_os_openedr.containment.emit") as decision:
        assert launch(configured, event) == LAUNCH_FAILED
        decision.assert_called_once_with(event, "blocked", "execution_volume_unavailable")
        assert event["openedr_executable_volume_uuid"] == str(execution_uuid)
    with patch("all_os_openedr.containment.select_filesystem",
               return_value=(Path(temporary), 1, uuid.UUID(int=1))), \
         patch("all_os_openedr.containment.emit") as decision:
        assert launch(configured, event) == LAUNCH_FAILED
        decision.assert_called_once_with(event, "blocked", "execution_volume_mismatch")
    staged = Path(temporary) / "staged"
    staged_elf = b"\x7fELF" + bytes(60)
    staged.write_bytes(staged_elf)
    staged.chmod(0o755)
    configured.program = staged
    configured.catalog = catalog
    configured.arguments = []
    configured.timeout = 1
    staged_digest = hashlib.sha256(staged_elf).hexdigest()
    with patch("all_os_openedr.containment.select_filesystem",
               return_value=(Path(temporary), staged.stat().st_dev, execution_uuid)) as select_volume, \
         patch("all_os_openedr.containment.trusted_location", return_value=True), \
         patch("all_os_openedr.containment.load_launch_catalog", return_value={staged_digest: "trusted"}), \
         patch("all_os_openedr.containment.os.fstatvfs", return_value=SimpleNamespace(f_flag=os.ST_NOEXEC)) as mount, \
         patch("all_os_openedr.containment.os.execve") as native, \
         patch("all_os_openedr.containment.platform.machine", return_value="x86_64"), \
         patch("all_os_openedr.containment.sandbox", return_value=(0, "isolated", 123)) as isolated, \
         patch("all_os_openedr.containment.emit") as decision:
        assert launch(configured, {}) == LAUNCH_FAILED
        assert decision.call_args.args[1:] == ("blocked", "file_not_executable")
        isolated.assert_not_called()
        configured.contain_only = True
        assert launch(configured, {}) == 0
        assert decision.call_args.args[1:] == ("isolated", "containment_required")
        select_volume.assert_called_with(temporary, require_filesystem_root=True)
        staged.chmod(0o644)
        assert launch(configured, {}) == LAUNCH_FAILED
        assert decision.call_args.args[1:] == ("blocked", "file_not_executable")
        isolated.assert_called_once()
        staged.chmod(0o755)
        mount.return_value = SimpleNamespace(f_flag=0)
        assert launch(configured, {}) == 0
        native.assert_not_called()
        mount.return_value = SimpleNamespace(f_flag=os.ST_NOEXEC)
        staged.write_bytes(b"#!/usr/bin/python3\nprint('fixture')\n")
        staged.chmod(0o644)
        configured.allow_python = True
        isolated.reset_mock()
        assert launch(configured, {}) == LAUNCH_FAILED
        assert decision.call_args.args[1:] == ("blocked", "file_not_executable")
        isolated.assert_not_called()
        staged.chmod(0o755)
        assert launch(configured, {}) == 0
        assert decision.call_args.args[1:] == ("isolated", "catalog_unknown")
    candidate.write_bytes(content)
    with candidate.open("rb") as opened:
        fd = opened.fileno()
        with patch("all_os_openedr.ima_policy.os.setxattr") as set_label:
            assert ima_approve(fd, os.fstat(fd), {digest: "trusted"}) == digest
            set_label.assert_called_once_with(fd, IMA_ATTRIBUTE, IMA_SHA256_PREFIX + bytes.fromhex(digest), os.XATTR_CREATE)
        with patch("all_os_openedr.containment.os.getxattr", return_value=IMA_SHA256_PREFIX + bytes.fromhex(digest)):
            assert has_volume_approval(fd, digest)
            assert not has_volume_approval(fd, "0" * 64)
        with patch("all_os_openedr.containment.os.getxattr", side_effect=OSError(errno.ENODATA, "absent")):
            assert not has_volume_approval(fd, digest)
        opened.seek(0)
        with patch("all_os_openedr.ima_policy.os.setxattr") as set_label:
            try:
                ima_approve(fd, os.fstat(fd), {digest: "untrusted"})
            except ValueError:
                pass
            else:
                raise AssertionError("IMA approved an untrusted hash")
            set_label.assert_not_called()
        with patch("all_os_openedr.ima_policy.os.getxattr", side_effect=OSError(errno.ENODATA, "absent")), \
             patch("all_os_openedr.ima_policy.os.removexattr") as remove_label:
            ima_revoke(fd)
            remove_label.assert_not_called()

    calls = []
    def fanotify_init(init_flags, event_flags):
        calls.append(init_flags)
        if len(calls) == 1:
            ctypes.set_errno(errno.EINVAL)
            return -1
        return 42
    collector = ExecutableOpen.__new__(ExecutableOpen)
    collector.libc = SimpleNamespace(fanotify_init=fanotify_init)
    assert collector.open_channel() == 42
    assert calls == [collector.init_flags | collector.optional_init_flags, collector.init_flags]

    protected = Path(temporary) / "approved-tool"
    protected.touch(mode=0o700)
    path = executable(str(protected))
    assert list(render_rules(path, login_uid("2300"))) == [
        f"-a always,exit -F arch={abi} -S execve,execveat -F path={path} "
        "-F auid!=2300 -F auid!=unset -F success=1 -k openedr-restricted-exec"
        for abi in ("b64", "b32")
    ]
    rules = list(render_rules(path, 2300, login_uid("1000")))
    for index, abi in enumerate(("b64", "b32")):
        restricted, session = rules[index * 2:index * 2 + 2]
        assert f"arch={abi}" in restricted and restricted.endswith("openedr-restricted-exec")
        assert f"arch={abi}" in session and "-F auid>=1000 -F auid!=unset" in session
        assert session.endswith("openedr-session-exec")
    for argument in ("4294967295", "-1", "2300 -D"):
        try:
            login_uid(argument)
        except ArgumentTypeError:
            pass
        else:
            raise AssertionError(f"Accepted invalid login UID {argument!r}")
    invalid = Path(temporary) / "tool -D"
    invalid.touch(mode=0o700)
    try:
        executable(str(invalid))
    except ArgumentTypeError:
        pass
    else:
        raise AssertionError("Accepted an executable path with a space")

    configuration = Path(temporary) / "configuration"
    configuration.mkdir()
    startup_file = Path(temporary) / "startup"
    startup_file.touch()
    target_dir, target_file = map(config_target, (str(configuration), str(startup_file)))
    assert list(render_config_rules([target_dir, target_file, target_dir])) == [
        f"-a always,exit -F arch={abi} -F {field}={target} -F perm=wa -F success=1 -k openedr-config-change"
        for field, target in (("dir", configuration), ("path", startup_file)) for abi in ("b64", "b32")
    ]
    for argument in ("/", "startup", str(invalid), str(startup_file.with_suffix(".missing")), "/dev/null"):
        try:
            config_target(argument)
        except ArgumentTypeError:
            pass
        else:
            raise AssertionError(f"Accepted an invalid configuration target {argument!r}")

    approved = policy_path("/usr/bin/true")
    data = policy_path(sys.argv[1])
    profile = render_profile(profile_name("workload"), [approved], [], [data], [])
    assert "profile all-os-openedr-workload {" in profile
    assert "signal (receive) set=(hup, int, quit, abrt, kill, term, cont) peer=unconfined," in profile
    assert "signal (send, receive) peer=all-os-openedr-workload," in profile
    assert f'  "{approved}" rix,' in profile
    assert f'  "{data}" r,' in profile
    assert "*" not in profile and not re.search(r"(?m) [a-z]*[uU]x,$", profile)
    for validator, candidate in (
        (policy_path, str(invalid)),
        (profile_name, "bad*"),
    ):
        try:
            validator(candidate)
        except ArgumentTypeError:
            pass
        else:
            raise AssertionError(f"Accepted a nonliteral profile input {candidate!r}")
    for executables, writes in (([policy_path(str(protected))], []), ([approved], [approved])):
        try:
            render_profile(profile_name("workload"), executables, [], [], writes)
        except ValueError:
            pass
        else:
            raise AssertionError("Accepted code writable outside the trusted policy")

    archive = Path(temporary) / "protected"
    archive.mkdir()
    archive_file = archive / "ledger"
    archive_file.touch()
    scratch = Path(temporary) / "scratch"
    scratch.mkdir()
    alias = Path(temporary) / "alias"
    alias.symlink_to(archive, target_is_directory=True)
    assert policy_path(str(alias), directory=True) == archive
    policy = render_profile("all-os-openedr-workload", [approved], [], [], [],
                            protected_trees=[archive], write_directories=[scratch])
    assert f'  "{archive}/**" r,' in policy
    assert f'  audit deny "{archive}/**" wl,' in policy
    assert f'  audit deny "{archive}/**" a,' in policy
    assert f'  "{scratch}/*" rw,' in policy and f'"{scratch}/**"' not in policy
    profiles = Path(temporary) / "profiles"
    checker = "all_os_openedr.apparmor_policy"
    arguments = ["all-os-openedr-apparmor-policy", "--name", "workload",
                 "--verify-write-denial", str(archive_file)]
    with (patch(f"{checker}.APPARMOR_PROFILES", profiles), patch.object(sys, "argv", arguments),
          patch(f"{checker}.file_permission_query") as query,
          patch(f"{checker}.file_permission_allowed", return_value=False) as permission,
          redirect_stdout(StringIO()) as verification, redirect_stderr(StringIO())):
        profiles.write_text("all-os-openedr-workload (enforce)\n")
        assert apparmor_policy_cli() == 0
        assert verification.getvalue() == f"{archive_file}: write=denied append=denied\n"
        assert permission.call_args_list == [
            call(query.return_value, "all-os-openedr-workload", archive_file, AA_MAY_WRITE),
            call(query.return_value, "all-os-openedr-workload", archive_file, AA_MAY_APPEND),
        ]
        for grants in ((True, False), (False, True)):
            permission.side_effect = grants
            assert apparmor_policy_cli() == 1
        permission.reset_mock()
        profiles.write_text("all-os-openedr-workload (complain)\n")
        try:
            apparmor_policy_cli()
        except SystemExit as error:
            assert error.code == 2
        else:
            raise AssertionError("Verified a complain-mode profile")
        permission.assert_not_called()
    for writes, directories in (([archive_file], []), ([], [archive]), ([], [archive.parent]),
                                ([], [approved.parent])):
        try:
            render_profile("all-os-openedr-workload", [approved], [], [], writes,
                           protected_trees=[archive], write_directories=directories)
        except ValueError:
            pass
        else:
            raise AssertionError("Accepted overlapping protected or approved code paths")

    readers = SimpleNamespace(gr_gid=1001, gr_name="archive-readers")
    writers = SimpleNamespace(gr_gid=1002, gr_name="archive-writers")
    export = export_directory(str(archive))
    share = render_share(share_name("archive"), export, readers, writers)
    assert "read only = yes" in share
    assert "valid users = @archive-readers @archive-writers" in share
    assert "write list = @archive-writers" in share
    assert "server smb encrypt = required" in share
    assert "full_audit:success = none" in share
    assert "invalid users" not in share
    assert "hosts allow" not in share and "hosts deny" not in share
    clients = render_share("archive", export, readers, writers, ("blocked",), allowed_clients=(
        "192.0.2.7", "192.0.2.7/32", "198.51.100.0/25", "2001:db8::7/128",
    )).splitlines()
    assert "    hosts allow = 192.0.2.7 198.51.100.0/255.255.255.128 2001:db8::7" in clients
    assert "    hosts deny = ALL" in clients
    assert "    invalid users = blocked" in clients
    assert "    write list = @archive-writers" in clients
    frozen = render_share("archive", export, readers, writers, ("blocked",), freeze_writes=True, allowed_clients=(
        "192.0.2.7", "198.51.100.0/25", "2001:db8::7",
    )).splitlines()
    assert frozen == ["    write list =" if line == "    write list = @archive-writers" else line for line in clients]
    global_defaults = "[global]\nserver role = standalone server\nwrite list = @inherited-writers\n"
    with patch("all_os_openedr.samba_policy.samba_command") as testparm:
        testparm.return_value = global_defaults + "\n".join(frozen)
        verify_share_policy("archive")
        with patch("all_os_openedr.samba_policy.os.geteuid", return_value=0):
            for rights in ("read only = no", "read only = yes\nwrite list = @other",
                           "read only = yes\nadmin users = operator",
                           "read only = yes\nwrite list =\nprintable = yes"):
                testparm.reset_mock()
                testparm.return_value = global_defaults + "\n".join(frozen) + f"\n[other]\npath = {archive}\n{rights}\n"
                try:
                    activate_share_policy("archive", mode="freeze")
                except ValueError as error:
                    assert "Writable Samba share overlaps" in str(error)
                    testparm.assert_called_once_with("testparm", "-s", "-v", "/etc/samba/smb.conf")
                else:
                    raise AssertionError("Accepted a writable Samba share on the same backing directory")
        testparm.return_value = global_defaults + "\n".join(frozen) + (
            f"\n[read-only]\npath = {archive}\nread only = yes\nwrite list =\n"
            f"\n[separate]\npath = {Path(temporary) / 'different'}\nread only = no\n"
        )
        (Path(temporary) / "different").mkdir()
        verify_share_policy("archive")
        testparm.return_value = global_defaults + "\n".join(line for line in frozen if line != "    write list =")
        try:
            verify_share_policy("archive")
        except ValueError:
            pass
        else:
            raise AssertionError("Accepted a freeze with an inherited Samba write list")
    with (patch("all_os_openedr.samba_policy.samba_command") as testparm,
          patch("all_os_openedr.samba_policy.grp.getgrnam",
                side_effect={readers.gr_name: readers, writers.gr_name: writers}.__getitem__),
          patch("all_os_openedr.samba_policy.pwd.getpwnam",
                return_value=SimpleNamespace(pw_uid=1008, pw_gid=1007)),
          patch("all_os_openedr.samba_policy.os.getgrouplist", return_value=[1007, writers.gr_gid]) as groups):
        testparm.return_value = global_defaults + "\n".join(clients)
        assert verify_share_policy("archive", mode="restore")["write list"] == "@archive-writers"
        testparm.return_value = testparm.return_value.replace("    write list = @archive-writers", "    write list = approved")
        assert verify_share_policy("archive", mode="restore")["write list"] == "approved"
        groups.return_value = [readers.gr_gid]
        for value in ("    write list = approved", "    write list =", ""):
            testparm.return_value = global_defaults + "\n".join(
                value if line == "    write list = @archive-writers" else line for line in clients
            )
            try:
                verify_share_policy("archive", mode="restore")
            except ValueError:
                pass
            else:
                raise AssertionError("Accepted an unapproved, empty, or inherited Samba write list")
    with patch("all_os_openedr.samba_policy.samba_command") as testparm:
        rendered = "\n".join(clients)
        testparm.return_value = global_defaults + rendered
        assert verify_share_policy("archive", mode="clients")["hosts deny"] == "ALL"
        for invalid in (
            global_defaults + "hosts allow = 192.0.2.7\n" + rendered,
            global_defaults + "hosts deny = 192.0.2.7\n" + rendered,
            global_defaults + rendered.replace("    hosts allow = 192.0.2.7 198.51.100.0/255.255.255.128 2001:db8::7", ""),
            global_defaults + rendered.replace("hosts deny = ALL", "hosts deny = 192.0.2.7"),
            global_defaults + rendered.replace("192.0.2.7", "ALL"),
            global_defaults + rendered.replace("2001:db8::7", "2001:db8::/64"),
        ):
            testparm.return_value = invalid
            try:
                verify_share_policy("archive", mode="clients")
            except ValueError:
                pass
            else:
                raise AssertionError("Accepted invalid Samba client restrictions")
    with patch("all_os_openedr.samba_policy.samba_command") as testparm:
        testparm.return_value = global_defaults + "\n".join(clients)
        assert verify_share_policy("archive", mode="denials")["invalid users"] == "blocked"
        for value in ("    invalid users = @blocked", "    invalid users =", ""):
            testparm.return_value = global_defaults + "invalid users = inherited\n" + "\n".join(
                value if line == "    invalid users = blocked" else line for line in clients
            )
            try:
                verify_share_policy("archive", mode="denials")
            except ValueError:
                pass
            else:
                raise AssertionError("Accepted a group-based, empty, or inherited Samba denial list")
    def tree(share, session, identifier):
        return {"service": share, "session_id": session, "tcon_id": identifier, "connected_at": "start",
                "server_id": {"unique_id": "server"}}

    status = {"smb_conf": "/etc/samba/smb.conf",
              "sessions": {"1": {"username": "Blocked"}, "2": {"username": "approved"}},
              "tcons": {"1": tree("archive", "1", "1"), "2": tree("archive", "2", "2"),
                        "3": tree("auxiliary", "1", "3")}}
    with patch("all_os_openedr.samba_policy.samba_command") as smbstatus:
        smbstatus.return_value = json.dumps(status)
        assert connected_trees("archive", denied={"blocked"}) == {("server", "1", "1", "start")}
        assert {entry[2] for entry in connected_trees("archive")} == {"1", "2"}
        del status["sessions"]["1"]
        smbstatus.return_value = json.dumps(status)
        try:
            connected_trees("archive", denied={"blocked"})
        except ValueError:
            pass
        else:
            raise AssertionError("Accepted a Samba tree without its account identity")
    with (patch("all_os_openedr.samba_policy.pwd.getpwnam",
                return_value=SimpleNamespace(pw_uid=1008, pw_gid=1007)),
          patch("all_os_openedr.samba_policy.os.getgrouplist", return_value=[1007, 1002]) as groups):
        selected = render_share("archive", export, readers, writers, ("blocked",),
                                allowed_writers=("approved", "approved")).splitlines()
        assert "    write list = approved" in selected and "    invalid users = blocked" in selected
        assert "    valid users = @archive-readers @archive-writers" in selected
        groups.assert_called_once_with("approved", 1007)
        groups.return_value = [1007, 1001]
        try:
            render_share("archive", export, readers, writers, allowed_writers=("reader",))
        except ValueError:
            pass
        else:
            raise AssertionError("Allowed write access for an account outside the writer group")
    try:
        render_share("archive", export, readers, writers, allowed_writers=("approved",), freeze_writes=True)
    except ValueError:
        pass
    else:
        raise AssertionError("Accepted writer exceptions during a write freeze")
    for value in ("ALL", "workstation", "192.0.2.7/24", "192.0.2.7,ALL", "fe80::1%eth0", "2001:db8::/64",
                  "192.0.2.7\n[global]"):
        try:
            render_share("archive", export, readers, writers, allowed_clients=(value,))
        except ValueError:
            pass
        else:
            raise AssertionError("Accepted an invalid Samba client address or network")
    denied = render_share("archive", export, readers, writers, ("blocked", "retired", "blocked"))
    assert "    invalid users = blocked retired" in denied.splitlines()
    assert "    write list = @archive-writers" in denied.splitlines()
    assert account_name("retired-writer") == "retired-writer"
    for value in ("@archive-writers", "blocked retired", "bad\n[global]", "domain\\blocked"):
        try:
            account_name(value)
        except ArgumentTypeError:
            pass
        else:
            raise AssertionError("Accepted a nonliteral Samba account")
    for value in ("global", "homes", "archive\n[global]"):
        try:
            share_name(value)
        except ArgumentTypeError:
            pass
        else:
            raise AssertionError("Accepted a reserved or nonliteral share name")
    try:
        render_share("archive", export, readers, readers)
    except ValueError:
        pass
    else:
        raise AssertionError("Accepted the same group for readers and writers")
    nfs_path = export_path(str(archive))
    nfs_clients = [client_network(value) for value in ("192.0.2.7/32", "2001:db8::/64", "192.0.2.7")]
    writable = render_export(nfs_path, nfs_clients, security="krb5p")
    assert writable == (
        f"{nfs_path} 192.0.2.7(sec=krb5p,rw,sync,root_squash,mountpoint,no_subtree_check)"
        " 2001:db8::/64(sec=krb5p,rw,sync,root_squash,mountpoint,no_subtree_check)"
    )
    assert render_export(nfs_path, nfs_clients, security="krb5p", freeze_writes=True) == writable.replace(",rw,", ",ro,")
    table_options = "sync,wdelay,hide,no_subtree_check,mountpoint,sec=krb5p,rw,secure,root_squash,no_all_squash"
    other_export = "/srv/unrelated 198.51.100.1(sec=sys,rw)"
    before = "\n".join((f"{nfs_path} 192.0.2.7({table_options})",
                        f"{nfs_path} 2001:db8::/64({table_options})", other_export))
    after = before.replace(f"({table_options})", f"({table_options.replace(',rw,', ',ro,')})")
    fragment = Path("/etc/exports.d/archive.exports")
    frozen_options = {"sec=krb5p", "ro", "sync", "root_squash", "mountpoint", "no_subtree_check"}
    installed_freeze = dict.fromkeys(("192.0.2.7", "2001:db8::/64"), frozen_options)
    with (patch("all_os_openedr.nfs_policy.os.geteuid", return_value=0),
          patch("all_os_openedr.nfs_policy.require_isolated_export"),
          patch("all_os_openedr.nfs_policy.installed_fragment", return_value=(installed_freeze, "krb5p", ())),
          patch("all_os_openedr.nfs_policy.nfs_command", side_effect=["", before, "", after]) as nfs):
        assert apply_export_policy(nfs_path, fragment) == 2
        assert nfs.call_args_list[2].args == (
            "/usr/sbin/exportfs", "-i", "-o", "sec=krb5p,ro,sync,root_squash,mountpoint,no_subtree_check",
            f"192.0.2.7:{nfs_path}", f"[2001:db8::]/64:{nfs_path}",
        )
        nfs.reset_mock(side_effect=True)
        nfs.side_effect = ["", before + f"\n{nfs_path} 192.0.2.42({table_options})"]
        try:
            apply_export_policy(nfs_path, fragment)
        except ValueError:
            assert nfs.call_count == 2
        else:
            raise AssertionError("Activated an NFS freeze with an unlisted live client")
        nfs.reset_mock(side_effect=True)
        nfs.side_effect = ["", before.replace("sec=krb5p", "sec=sys")]
        try:
            apply_export_policy(nfs_path, fragment)
        except ValueError:
            assert nfs.call_count == 2
        else:
            raise AssertionError("Activated an NFS freeze over a different live security flavor")
    # Use mountinfo roots rather than lexical path prefixes for bind aliases.
    mount_rows = [
        rb"11 1 8:1 /data /srv/protected rw - ext4 /dev/fixture rw",
        rb"12 1 8:1 /data/subtree /srv/alias\040name rw - ext4 /dev/fixture rw",
        rb"13 1 8:1 /other /srv/unrelated rw - ext4 /dev/fixture rw",
        rb"14 1 8:2 / /srv/container rw - ext4 /dev/parent rw",
        rb"15 14 8:1 /data /srv/container/alias rw - ext4 /dev/fixture rw",
    ]
    mount_table = export_mounts(mount_rows)
    assert mount_table[12].point == Path("/srv/alias name")
    assert mount_table[12].root == Path("/data/subtree")
    assert mount_table[12].device == "8:1"
    protected_mount = mount_table[11]
    mount_locations = {mount.point: (mount, mount.root) for mount in mount_table.values()}
    with (patch("all_os_openedr.samba_policy.export_mounts", return_value=mount_table),
          patch("all_os_openedr.mount_layout.export_location",
                side_effect=lambda path, options: mount_locations[path]),
          patch("all_os_openedr.samba_policy.optional_export_table", return_value={}) as nfs_table,
          patch("all_os_openedr.samba_policy.Path.resolve", autospec=True, side_effect=lambda path, **kw: path)):
        sections = {
            "global": {"read only": "Yes"},
            "protected": {"path": "/srv/protected"},
            "other": {"path": "/srv/unrelated", "read only": "No"},
            "read-only-alias": {"path": "/srv/alias name"},
        }
        verify_share_backing("protected", sections)
        for alternate_path in ("/srv/alias name", "/srv/container"):
            sections["writable-alias"] = {"path": alternate_path, "read only": "No"}
            try:
                verify_share_backing("protected", sections)
            except ValueError as error:
                assert "Writable Samba share overlaps" in str(error)
            else:
                raise AssertionError("Accepted a writable Samba bind or nested mount alias")
        del sections["writable-alias"]
        nfs_table.return_value = {
            "/srv/unrelated": [["192.0.2.7(sec=sys,rw)"]],
            "/srv/alias name": [["192.0.2.7(sec=sys,ro)"]],
            "/srv/container": [["192.0.2.7(sec=sys,rw)"]],
        }
        verify_share_backing("protected", sections)
        for path, options in (("/srv/alias name", "sec=sys,rw"), ("/srv/container", "sec=sys,rw,crossmnt")):
            nfs_table.return_value = {path: [[f"192.0.2.7({options})"]]}
            try:
                verify_share_backing("protected", sections)
            except ValueError as error:
                assert "Writable NFS export overlaps the protected Samba share" in str(error)
            else:
                raise AssertionError("Accepted a writable NFS export overlapping Samba")
    with (patch("all_os_openedr.nfs_policy.export_mounts", return_value=mount_table),
          patch("all_os_openedr.nfs_policy.export_location",
                side_effect=lambda path, options: mount_locations[path]),
          patch("all_os_openedr.mount_layout.export_location",
                side_effect=lambda path, options: mount_locations[path]),
          patch("all_os_openedr.nfs_policy.SMBD", SimpleNamespace(is_file=lambda: True)),
          patch("all_os_openedr.nfs_policy.samba_configuration", return_value=sections),
          patch("all_os_openedr.nfs_policy.Path.resolve", autospec=True, side_effect=lambda path, **kw: path)):
        # The SMB service in the preceding scenario points at the protected data.
        del sections["protected"]
        require_isolated_export(protected_mount.point, {
            "/srv/unrelated": [["192.0.2.7(sec=sys,rw)"]],
            "/srv/container": [["192.0.2.7(sec=sys,ro,crossmnt)"]],
            "/srv/alias name": [["192.0.2.7(sec=sys,ro)"]],
        })
        for exported, options in (("/srv/alias name", "sec=sys,rw"),
                                  ("/srv/container", "sec=sys,rw,crossmnt")):
            try:
                require_isolated_export(protected_mount.point, {exported: [[f"192.0.2.7({options})"]]})
            except ValueError as error:
                assert "Writable NFS export overlaps" in str(error)
            else:
                raise AssertionError("Accepted an overlapping writable export")
        for path in ("/srv/alias name", "/srv/container"):
            sections["writers"] = {"path": path, "read only": "yes", "write list": "@writers"}
            try:
                require_isolated_export(protected_mount.point, {})
            except ValueError as error:
                assert "Writable Samba share overlaps the protected export" in str(error)
            else:
                raise AssertionError("Accepted a writable Samba share overlapping NFS")
    with patch("all_os_openedr.nfs_policy.nfs_command", return_value=r'/srv/alias\040name 192.0.2.7(sec=sys,rw)'):
        _, other = live_exports(protected_mount.point)
        assert list(other) == ["/srv/alias name"]
    with (patch("all_os_openedr.nfs_policy.os.geteuid", return_value=0),
          patch("all_os_openedr.nfs_policy.installed_fragment", return_value=(installed_freeze, "krb5p", ())),
          patch("all_os_openedr.nfs_policy.nfs_command", side_effect=["", before]) as nfs,
          patch("all_os_openedr.nfs_policy.require_isolated_export", side_effect=ValueError("overlap"))):
        try:
            apply_export_policy(nfs_path, fragment)
        except ValueError as error:
            assert str(error) == "overlap"
            assert nfs.call_count == 2
        else:
            raise AssertionError("Changed an export after the mount check failed")
    writer, reader = "2001:db8::4/126", "2001:db8::/124"
    writer_options = frozen_options - {"ro"} | {"rw"}
    installed_restore = {writer: writer_options, reader: frozen_options}
    assert not readers_shadow_writers(installed_restore)
    assert readers_shadow_writers({reader: frozen_options, writer: writer_options})
    assert not readers_shadow_writers({"2001:db8::5": frozen_options, writer: writer_options})
    frozen_table_options = table_options.replace(",rw,", ",ro,")
    before_restore = "\n".join((
        f"{nfs_path} {writer}({frozen_table_options})",
        f"{nfs_path} {reader}({frozen_table_options})", other_export,
    ))
    after_restore = before_restore.replace(f"{writer}({frozen_table_options})", f"{writer}({table_options})")
    with (patch("all_os_openedr.nfs_policy.os.geteuid", return_value=0),
          patch("all_os_openedr.nfs_policy.require_isolated_export"),
          patch("all_os_openedr.nfs_policy.installed_fragment", return_value=(installed_restore, "krb5p", (writer,))),
          patch("all_os_openedr.nfs_policy.nfs_command", side_effect=["", before_restore, "", after_restore]) as nfs):
        assert apply_export_policy(nfs_path, fragment, mode="restore") == 1
        assert nfs.call_args_list[2].args == (
            "/usr/sbin/exportfs", "-i", "-o", "sec=krb5p,rw,sync,root_squash,mountpoint,no_subtree_check",
            f"[2001:db8::4]/126:{nfs_path}",
        )
    before_revoke = before_restore.replace(frozen_table_options, table_options)
    reordered = "\n".join((
        f"{nfs_path} {reader}({frozen_table_options})",
        f"{nfs_path} {writer}({table_options})", other_export,
    ))
    demote_reader = (
        "/usr/sbin/exportfs", "-i", "-o", "sec=krb5p,ro,sync,root_squash,mountpoint,no_subtree_check",
        f"[2001:db8::]/124:{nfs_path}",
    )
    retain_writer = (
        "/usr/sbin/exportfs", "-i", "-o", "sec=krb5p,rw,sync,root_squash,mountpoint,no_subtree_check",
        f"[2001:db8::4]/126:{nfs_path}",
    )
    with (patch("all_os_openedr.nfs_policy.os.geteuid", return_value=0),
          patch("all_os_openedr.nfs_policy.require_isolated_export"),
          patch("all_os_openedr.nfs_policy.installed_fragment", return_value=(installed_restore, "krb5p", (writer,))),
          patch("all_os_openedr.nfs_policy.nfs_command") as nfs):
        nfs.side_effect = ["", before_revoke, "", reordered, "", after_restore]
        assert apply_export_policy(nfs_path, fragment, mode="revoke") == 1
        assert nfs.call_args_list[2].args == demote_reader
        assert nfs.call_args_list[4].args == retain_writer
        nfs.reset_mock(side_effect=True)
        nfs.side_effect = ["", reordered, "", after_restore]
        assert apply_export_policy(nfs_path, fragment, mode="revoke") == 0
        assert nfs.call_args_list[2].args == retain_writer
        nfs.reset_mock(side_effect=True)
        nfs.side_effect = ["", before_restore]
        try:
            apply_export_policy(nfs_path, fragment, mode="revoke")
        except ValueError as error:
            assert "cannot promote" in str(error)
            assert nfs.call_count == 2
        else:
            raise AssertionError("NFS write revocation promoted a read-only client")
    limited = render_export(nfs_path, ["192.0.2.0/28", "192.0.2.5", "2001:db8::/126"], security="krb5p",
                            write_clients=["192.0.2.4/30", "2001:db8::1", "2001:db8::1/128"])
    assert limited.split()[1:] == [
        "192.0.2.4/30(sec=krb5p,rw,sync,root_squash,mountpoint,no_subtree_check)",
        "2001:db8::1(sec=krb5p,rw,sync,root_squash,mountpoint,no_subtree_check)",
        "192.0.2.0/28(sec=krb5p,ro,sync,root_squash,mountpoint,no_subtree_check)",
        "2001:db8::/126(sec=krb5p,ro,sync,root_squash,mountpoint,no_subtree_check)",
    ]
    combined = render_export(nfs_path, ["192.0.2.0/30", "192.0.2.4/30"], security="sys",
                             write_clients=["192.0.2.0/29"])
    assert combined.split()[1:] == ["192.0.2.0/29(sec=sys,rw,sync,root_squash,mountpoint,no_subtree_check)"]
    for invalid in ("192.0.2.0/27", "198.51.100.7", "2001:db8::/125"):
        try:
            render_export(nfs_path, ["192.0.2.0/28", "2001:db8::/126"], security="sys", write_clients=[invalid])
        except ValueError:
            pass
        else:
            raise AssertionError("Accepted a writable network outside the approved NFS scope")
    try:
        render_export(nfs_path, ["192.0.2.0/28"], security="sys", freeze_writes=True, write_clients=["192.0.2.5"])
    except ValueError:
        pass
    else:
        raise AssertionError("Accepted a writer exception during an NFS write freeze")
    for value in ("*", "0.0.0.0/0", "::/0", "192.0.2.7/24", "192.0.2.7(rw)", "fe80::1%eth0"):
        try:
            client_network(value)
        except ArgumentTypeError:
            pass
        else:
            raise AssertionError("Accepted a nonliteral or unrestricted NFS client")
    alias = archive.parent / "nfs-alias"
    alias.symlink_to(archive, target_is_directory=True)
    for value in ("/", str(alias), f"{archive}/../{archive.name}", str(archive / "not-present")):
        try:
            export_path(value)
        except ArgumentTypeError:
            pass
        else:
            raise AssertionError("Accepted an unsafe NFS export path")

def kernel_event(kind, cpu, sequence, stamp, payload):
    event = PROC.pack(kind, cpu, stamp) + payload
    body = CONNECTOR.pack(1, 1, sequence, 0, len(event), 0) + event
    return NETLINK.pack(NETLINK.size + len(body), 3, 0, sequence, 0) + body


tracker = Lifecycle("boot", "host")


def ingest(kind, sequence, stamp, payload, cpu=0):
    record, = proc_records(kernel_event(kind, cpu, sequence, stamp, payload))
    return list(tracker.accept(record))


fork_parent, = ingest(FORK, 0xfffffffe, 100, struct.pack("=iiii", 1, 1, 200, 200))
fork_child, = ingest(FORK, 0xffffffff, 200, struct.pack("=iiii", 200, 200, 201, 201))
assert fork_child["openedr_parent_process_id"] == fork_parent["openedr_process_id"]
assert ingest(4, 0, 210, b"") == []  # Other connector events count toward continuity.
exec_child, = ingest(EXEC, 1, 250, struct.pack("=ii", 201, 201))
assert exec_child["openedr_process_id"] == fork_child["openedr_process_id"]
exit_child, = ingest(EXIT, 5, 300, struct.pack("=iiIIii", 201, 201, 9, 17, 200, 200), cpu=1)
assert exit_child["openedr_wait_status"] == 9
assert exit_child["openedr_process_id"] == fork_child["openedr_process_id"]
assert exit_child["openedr_parent_process_id"] == fork_parent["openedr_process_id"]
reused, = ingest(FORK, 2, 400, struct.pack("=iiii", 200, 200, 201, 201))
assert reused["openedr_process_id"] != fork_child["openedr_process_id"]
gap, uncorrelated = ingest(EXEC, 4, 420, struct.pack("=ii", 201, 201))
assert gap["openedr_event"] == "process.stream_gap" and gap["openedr_missing_events"] == 1
with TemporaryDirectory() as directory:
    log = Path(directory) / "events.jsonl"
    sink = PLUGINS.create("rotating-json-lines", "sink", output=log)
    sink.MAX_BYTES = 22
    log.write_bytes(b'{"legacy":"' + b"x" * 28 + b'"}\n')
    log.chmod(0o640)
    sink.write([{"sequence": index} for index in range(2)])
    assert log.with_suffix(".jsonl.2").read_bytes().startswith(b'{"legacy":')
    sink.write([{"sequence": index} for index in range(2, 7)])
    for index in range(4):
        path = log if not index else log.with_suffix(f".jsonl.{index}")
        assert path.stat().st_size <= sink.MAX_BYTES
        assert json.loads(path.read_bytes()) == {"sequence": 6 - index}
    assert not log.with_suffix(".jsonl.4").exists()
assert "openedr_process_id" not in uncorrelated
threaded, = ingest(FORK, 5, 430, struct.pack("=iiii", 1, 1, 300, 300))
thread, = ingest(FORK, 6, 440, struct.pack("=iiii", 1, 1, 301, 300))
leader_exit, = ingest(EXIT, 7, 450, struct.pack("=iiIIii", 300, 300, 0, 17, 1, 1))
worker_child, = ingest(FORK, 8, 460, struct.pack("=iiii", 301, 300, 302, 302))
worker_exit, = ingest(EXIT, 9, 470, struct.pack("=iiIIii", 301, 300, 0, 17, 1, 1))
assert thread["openedr_process_id"] == threaded["openedr_process_id"]
assert leader_exit["openedr_thread_group_leader"] and not worker_exit["openedr_thread_group_leader"]
assert worker_child["openedr_parent_process_id"] == threaded["openedr_process_id"]
assert worker_exit["openedr_process_id"] == threaded["openedr_process_id"]
assert 300 not in tracker.processes
old_exit, = ingest(EXIT, 6, 100, struct.pack("=iiIIii", 302, 302, 0, 17, 0, 0), cpu=1)
old_parent, = ingest(EXIT, 7, 110, struct.pack("=iiIIii", 400, 400, 0, 17, 302, 302), cpu=1)
assert "openedr_parent_process_id" not in old_parent
assert "openedr_process_id" not in old_exit
assert 302 in tracker.processes
try:
    list(proc_records(kernel_event(EXEC, 0, 10, 480, struct.pack("=ii", 201, 201))[:-1]))
except StreamGap:
    pass
else:
    raise AssertionError("Accepted a partial netlink frame")


class InstalledPlugin:
    def load(self):
        return Plugin("sink", API_VERSION, lambda text: text.upper())

with patch("all_os_openedr.plugins.distribution") as installed:
    installed.return_value.entry_points.select.return_value = [InstalledPlugin()]
    assert Registry({}).create("trusted-example:uppercase", "sink", text="event") == "EVENT"
    try:
        Registry({}).create("trusted-example:uppercase", "collector")
    except ValueError:
        pass
    else:
        raise AssertionError("The wrong plugin kind was accepted")

events = [json.loads(line) for line in Path(sys.argv[1]).read_text().splitlines()]
assert events and all(event["openedr_event"] == "process.observed" for event in events)
assert len(events) == len({event["openedr_event_id"] for event in events})
fixture = json.loads(Path("integrations/wazuh/process-observed.json").read_text())
from runpy import run_path

verify_alert = run_path("scripts/verify-wazuh-alert.py")["verify"]
compose_replay = run_path("scripts/compose-wazuh-replay-pipeline.py")["compose"]
replay_processor, = json.loads(Path("integrations/wazuh/openedr-native-replay-pipeline.json").read_text())["processors"]
native_pipeline = {"description": "fixture", "processors": [
    {"json": {"field": "message", "add_to_root": True}},
    {"date_index_name": {"field": "timestamp", "date_rounding": "d"}},
    {"remove": {"field": "message"}},
], "on_failure": [{"remove": {"field": "message"}}]}
combined_pipeline = compose_replay(native_pipeline, replay_processor)
assert combined_pipeline == {**native_pipeline, "processors": [
    *native_pipeline["processors"][:-1], replay_processor, native_pipeline["processors"][-1],
]}
assert compose_replay(combined_pipeline, replay_processor) == combined_pipeline
for invalid_pipeline in (
    {"processors": native_pipeline["processors"][:-1]},
    {"processors": [replay_processor, *native_pipeline["processors"]]},
    {"processors": [*combined_pipeline["processors"], replay_processor]},
):
    try:
        compose_replay(invalid_pipeline, replay_processor)
    except ValueError:
        pass
    else:
        raise AssertionError("Accepted an unrelated pipeline or a misplaced replay processor")
alert = {
    "agent": {"id": "002"}, "rule": {"id": "110101"}, "data": fixture,
    "timestamp": "2026-11-26T00:00:15.432+0000", "private": "fixture-private",
}
reader = Mock()
reader.execute.return_value = [alert]
verified_alert = verify_alert(reader, "002", fixture["openedr_event_id"], "110101")
assert verified_alert == {
    "agentId": "002", "eventId": fixture["openedr_event_id"], "ruleId": "110101",
    "event": "process.observed", "observedAt": fixture["openedr_observed_at"], "alertedAt": alert["timestamp"],
}
assert reader.execute.call_args.args[0]["query"]["bool"]["filter"] == [
    {"term": {"data.openedr_source": "all-os-openedr"}}, {"term": {"agent.id": "002"}},
    {"term": {"data.openedr_event_id": fixture["openedr_event_id"]}}, {"term": {"rule.id": "110101"}},
]
try:
    verify_alert(reader, "002", fixture["openedr_event_id"], "110122")
except ValueError:
    pass
else:
    raise AssertionError("Verify accepted an alert for a different rule")
reader.execute.return_value = []
assert verify_alert(reader, "002", fixture["openedr_event_id"], "110101") is None
assert set(events[0]) == set(fixture)
core_localfile = ElementTree.parse("integrations/wazuh/localfile.xml")
assert core_localfile.findtext("log_format") == "json"
assert core_localfile.findtext("only-future-events") == "no"
assert core_localfile.find("only-future-events").get("max-size") == "2MB"
assert ElementTree.parse("integrations/wazuh/110100-openedr_rules.xml").find("rule[@id='110101']") is not None
integration = Path("integrations/wazuh")
lifecycle_feed = ElementTree.parse(integration / "lifecycle-localfile.xml")
assert lifecycle_feed.findtext("location") == "/var/log/all-os-openedr-lifecycle/events.jsonl"
assert lifecycle_feed.findtext("log_format") == "json"
lifecycle_rules = ElementTree.parse(integration / "110100-openedr_rules.xml")
assert lifecycle_rules.find("rule[@id='110102']") is not None
assert lifecycle_rules.find("rule[@id='110103']") is not None
assert lifecycle_rules.find("rule[@id='110104']") is not None
assert lifecycle_rules.find("rule[@id='110105']") is not None
assert lifecycle_rules.find("rule[@id='110106']") is not None
provenance_feed = ElementTree.parse(integration / "file-provenance-localfile.xml")
assert provenance_feed.findtext("location") == "/var/log/all-os-openedr-file-provenance/events.jsonl"
assert provenance_feed.findtext("only-future-events") == "no"
assert provenance_feed.find("only-future-events").get("max-size") == "16MB"
assert provenance_feed.findtext("log_format") == "json"

def file_record(kind, handle, name=None):
    payload = b"testFSID" + struct.pack("=Ii", len(handle), 1) + handle
    if name is not None:
        payload += name + b"\0"
    return INFO_HEADER.pack(kind, 0, INFO_HEADER.size + len(payload)) + payload

def file_event(mask, *records):
    packed = b"".join(records)
    return METADATA.pack(METADATA.size + len(packed), 3, 0, METADATA.size, mask, -1, 0) + packed

rename = file_event(RENAME, file_record(NEW_DFID_NAME, b"parentB", b"after"),
                    file_record(OLD_DFID_NAME, b"parentA", b"before"), file_record(FID, b"object"))
opening = file_event(0x20, file_record(DFID_NAME, b"parentA", b"before"), file_record(FID, b"object"))
decoded = list(decode_events(opening + rename + file_event(OVERFLOW)))
assert [item[0] for item in decoded] == [0x20, RENAME, OVERFLOW]
before, after = decoded[0][2], decoded[1][2]
assert before[FID].identity("boot", 1) == after[FID].identity("boot", 1)
assert before[FID].identity("boot", 1) != after[FID].identity("boot", 2)
assert after[OLD_DFID_NAME].name == b"before" and after[NEW_DFID_NAME].name == b"after"
directory = next(decode_events(file_event(ON_DIRECTORY | 0x20, file_record(DFID_NAME, b"object", b"."))))
provenance = FileProvenance("/", "/tmp/preview-file-provenance.jsonl")
provenance.device = 1
filesystem_uuid = "7e272e85-8b59-4670-94c5-44f63fbad833"
filesystem_uuid_bytes = bytes.fromhex(filesystem_uuid.replace("-", ""))

def btrfs_uuid_ioctl(fd, request, data):
    assert fd == 12
    if request == 0x80111500:
        raise OSError("generic filesystem UUID request unavailable")
    assert request == 0x8400941F
    assert len(data) == 1024
    data[16:32] = filesystem_uuid_bytes

with patch("fcntl.ioctl", side_effect=btrfs_uuid_ioctl):
    provenance.filesystem_uuid = mounted_filesystem_uuid(12)
with patch.object(provenance, "resolve_path", return_value=b"/folder"):
    observation, = provenance.materialize(*directory)
assert observation["openedr_file_object_id"] == before[FID].identity(provenance.boot_id, 1)
assert observation["openedr_file_mount_device"] == "0:1"
assert observation["openedr_file_filesystem_uuid"] == filesystem_uuid
with patch("fcntl.ioctl", side_effect=OSError("filesystem UUID unavailable")):
    assert mounted_filesystem_uuid(12) is None
assert observation["openedr_file_path"] == "/folder" and "openedr_file_parent_id" not in observation
assert "openedr_file_path_bytes" not in observation
with patch.object(provenance, "resolve_path", side_effect=[b"/folder\xfe", b"/folder\xff"]):
    observation, = provenance.materialize(*decoded[1])
assert observation["openedr_file_path"] == r"/folder\xfe/after"
assert observation["openedr_file_old_path"] == r"/folder\xff/before"
assert bytes.fromhex(observation["openedr_file_path_bytes"]) == b"/folder\xfe/after"
assert bytes.fromhex(observation["openedr_file_old_path_bytes"]) == b"/folder\xff/before"
target_only = next(decode_events(file_event(0x20, file_record(FID, b"object"))))
with patch.object(provenance, "resolve_path", return_value=b"/folder/file\xff"):
    observation, = provenance.materialize(*target_only)
assert observation["openedr_file_path_source"] == "observed_target_handle"
assert bytes.fromhex(observation["openedr_file_path_bytes"]) == b"/folder/file\xff"
with patch.object(provenance, "resolve_path", return_value=br"/folder/file\xff"):
    literal_observation, = provenance.materialize(*target_only)
assert literal_observation["openedr_file_path"] == observation["openedr_file_path"]
assert "openedr_file_path_bytes" not in literal_observation
try:
    list(decode_events(rename[:-1]))
except ValueError:
    pass
else:
    raise AssertionError("Accepted a truncated native fanotify event")

response_feed = ElementTree.parse(integration / "response-localfile.xml")
assert response_feed.findtext("location") == "/var/log/all-os-openedr-response/actions.jsonl"
assert response_feed.findtext("log_format") == "json"
assert response_feed.findtext("only-future-events") == "no"
assert response_feed.find("only-future-events").get("max-size") == "2MB"
policy_catalog = {"schema": 2, "target": "a" * 32, "revision": 7, "signer": "fleet-policy",
                  "verdicts": {"b" * 64: "untrusted"}}
policy_payload = json.dumps(policy_catalog).encode()
assert parse_catalog(policy_payload) == policy_catalog
for invalid in (b'{"schema":1,"schema":1,"verdicts":{}}',
                json.dumps({**policy_catalog, "revision": True}).encode(),
                json.dumps({**policy_catalog, "target": "other-endpoint"}).encode(),
                json.dumps({**policy_catalog, "verdicts": {"b" * 64: "other"}}).encode()):
    try:
        parse_catalog(invalid)
    except ValueError:
        pass
    else:
        raise AssertionError("An invalid policy catalog was accepted")
with TemporaryDirectory() as temporary:
    catalog_path = Path(temporary) / "catalog"
    catalog_path.write_bytes(b'{"schema":1,"verdicts":{}}')
    sensor = ExecutableOpen.__new__(ExecutableOpen)
    sensor.catalog, sensor.catalog_version, sensor.catalog_id, sensor.verdicts = catalog_path, None, None, {}
    sensor.catalog_retry_at = 0

    def read_sample_catalog(path, *, target=None, allow_unscoped_policy=True):
        data = path.read_bytes()
        catalog = parse_catalog(data)
        if target is not None and catalog.get("target") != target:
            return None, {}
        if target is None and not allow_unscoped_policy and catalog["schema"] == 2:
            return None, {}
        return hashlib.sha256(data).hexdigest(), catalog["verdicts"]

    with patch("all_os_openedr.executable.read_catalog", side_effect=read_sample_catalog) as read, \
            patch("all_os_openedr.executable_policy.CATALOG", catalog_path):
        sensor.refresh_catalog()
        sensor.refresh_catalog()
        read.assert_called_once_with(catalog_path, target=None, allow_unscoped_policy=True)
        with catalog_path.open("rb") as previous:
            update_catalog(policy_payload)
            assert parse_catalog(previous.read())["schema"] == 1
        sensor.refresh_catalog()
        assert read.call_count == 2 and sensor.verdicts == policy_catalog["verdicts"]
        assert sensor.catalog_id == hashlib.sha256(policy_payload).hexdigest()
        enrollment_path = Path(temporary) / "policy-enrollment.json"
        with patch("all_os_openedr.executable.SIGNED_CATALOG", catalog_path), \
                patch("all_os_openedr.executable.SIGNED_CATALOG_ENROLLMENT", enrollment_path), \
                patch("all_os_openedr.executable.read_catalog_target", return_value="9" * 32) as target:
            sensor.refresh_catalog()
            assert sensor.catalog_id is None and sensor.verdicts == {}
            target.return_value = policy_catalog["target"]
            sensor.refresh_catalog()
            assert sensor.catalog_id == hashlib.sha256(policy_payload).hexdigest()
            target.return_value = None
            sensor.refresh_catalog()
            assert sensor.catalog_id is None and sensor.verdicts == {}
            enrollment_path.touch()
            catalog_path.write_bytes(b'{"schema":1,"verdicts":{}}')
            sensor.refresh_catalog()
            assert sensor.catalog_id is None and sensor.verdicts == {}
    catalog_path.write_bytes(policy_payload)
    with patch("all_os_openedr.executable.monotonic", return_value=100) as clock, \
            patch("all_os_openedr.executable.read_catalog", return_value=(None, {})) as read:
        sensor.refresh_catalog()
        assert sensor.catalog_id is None and sensor.verdicts == {}
        clock.return_value = 100.5
        sensor.refresh_catalog()
        assert read.call_count == 1
        clock.return_value = 101
        read.side_effect = read_sample_catalog
        sensor.refresh_catalog()
        assert sensor.catalog_id == hashlib.sha256(policy_payload).hexdigest()
        assert sensor.verdicts == policy_catalog["verdicts"]
        sensor.refresh_catalog()
        assert read.call_count == 2
    event = {}
    report = Mock()
    with patch("all_os_openedr.containment.trusted_file"), \
            patch("all_os_openedr.containment.read_catalog", side_effect=read_sample_catalog), \
            patch("all_os_openedr.containment.read_catalog_payload", return_value=(
                hashlib.sha256(policy_payload).hexdigest() + "\n"
            ).encode("ascii")) as expected_catalog, \
            patch("all_os_openedr.containment.SIGNED_CATALOG", catalog_path), \
            patch("all_os_openedr.executable.SIGNED_CATALOG_ENROLLMENT", enrollment_path), \
            patch("all_os_openedr.executable.read_catalog_target", return_value=policy_catalog["target"]) as endpoint_target:
        assert load_launch_catalog(catalog_path, event, report, standalone=True) == policy_catalog["verdicts"]
        assert event["openedr_executable_catalog_sha256"] == hashlib.sha256(policy_payload).hexdigest()
        denied_digest, trusted_digest = "b" * 64, "e" * 64
        signed_verdicts = {**policy_catalog["verdicts"], trusted_digest: "trusted"}
        with patch("all_os_openedr.containment.read_catalog", return_value=(
            event["openedr_executable_catalog_sha256"], signed_verdicts,
        )), patch("all_os_openedr.containment.read_local_blocks", return_value=("local", {trusted_digest})) as local:
            blocked = load_launch_catalog(catalog_path, {}, report, standalone=True)
            assert blocked[trusted_digest] == blocked[denied_digest] == "untrusted"
            local.return_value = ("empty", set())
            rolled_back = load_launch_catalog(catalog_path, {}, report, standalone=True)
            assert rolled_back[trusted_digest] == "trusted" and rolled_back[denied_digest] == "untrusted"
            local.side_effect = ValueError("invalid_local_executable_blocks")
            assert load_launch_catalog(catalog_path, {}, report, standalone=True) is None
            assert report.call_args.args[1:] == ("blocked", "local_blocks_unavailable")
        expected_catalog.return_value = b"0" * 64 + b"\n"
        assert load_launch_catalog(catalog_path, {}, report, standalone=True) is None
        assert load_launch_catalog(catalog_path, {}, report, target=policy_catalog["target"]) is None
        report.assert_called_with({}, "blocked", "catalog_unavailable")
        expected_catalog.side_effect = FileNotFoundError
        assert load_launch_catalog(catalog_path, {}, report, target=policy_catalog["target"]) is None
        expected_catalog.side_effect = None
        expected_catalog.return_value = (hashlib.sha256(policy_payload).hexdigest() + "\n").encode("ascii")
        assert load_launch_catalog(catalog_path, {}, report, target=policy_catalog["target"]) == policy_catalog["verdicts"]
        endpoint_target.return_value = "9" * 32
        assert load_launch_catalog(catalog_path, {}, report, standalone=True) is None
        report.assert_called_with({}, "blocked", "catalog_unavailable")
        endpoint_target.return_value = None
        assert load_launch_catalog(catalog_path, {}, report, standalone=True) is None
        other_catalog = catalog_path.with_name("alternative.json")
        other_catalog.write_bytes(policy_payload)
        assert load_launch_catalog(other_catalog, {}, report, standalone=True) is None
        assert load_launch_catalog(other_catalog, {}, report, target=policy_catalog["target"]) == policy_catalog["verdicts"]
        catalog_path.write_bytes(b'{"schema":1,"verdicts":{}}')
        endpoint_target.return_value = policy_catalog["target"]
        assert load_launch_catalog(catalog_path, {}, report, standalone=True) is None
        other_catalog.write_bytes(catalog_path.read_bytes())
        assert load_launch_catalog(other_catalog, {}, report, standalone=True) == {}
        endpoint_target.return_value = None
        enrollment_path.unlink()
        assert load_launch_catalog(catalog_path, {}, report, standalone=True) == {}
policy_feed = ElementTree.parse(integration / "policy-localfile.xml")
assert policy_feed.findtext("location") == "/var/log/all-os-openedr-policy/changes.jsonl"
assert policy_feed.findtext("only-future-events") == "no"
assert policy_feed.find("only-future-events").get("max-size") == "16MB"
policy_receipt = policy_event("applied", policy_catalog["target"], policy_catalog, hashlib.sha256(policy_payload).hexdigest())
assert policy_receipt["openedr_policy_revision"] == 7 and policy_receipt["openedr_policy_signer"] == "fleet-policy"

with patch.object(sys, "argv", ["launcher", "--catalog", "/etc/verdicts.json", "/srv/program"]), \
        patch("all_os_openedr.containment.os.getuid", return_value=1000), \
        patch("all_os_openedr.containment.os.geteuid", return_value=1000), \
        patch("all_os_openedr.containment.launch_event", return_value={}), \
        patch("all_os_openedr.containment.prevent_privilege_gain", side_effect=OSError(errno.EPERM, "denied")), \
        patch("all_os_openedr.containment.emit") as report, patch("all_os_openedr.containment.launch") as start:
    assert standalone_launch() == LAUNCH_FAILED
    start.assert_not_called()
    report.assert_called_once_with({}, "blocked", "no_new_privileges_unavailable")

# Standalone native approval requires the same catalog and installed file after its audit.
with TemporaryDirectory() as temporary:
    program = Path(temporary) / "program"
    original = b"\x7fELF test program"
    program.write_bytes(original)
    program.chmod(0o700)
    digest = hashlib.sha256(program.read_bytes()).hexdigest()
    options = SimpleNamespace(program=program, arguments=[], catalog=program.with_name("catalog.json"),
                              execution_volume=None, require_native=True)
    approved = ("approved-catalog", {digest: "trusted"})
    for current, reason in ((approved, None), (("updated-catalog", {}), "catalog_changed"),
                            ((None, {}), "catalog_unavailable"), (approved, "native_file_changed")):
        program.write_bytes(original)
        event = {"openedr_event_id": "approval", "openedr_containment_launch_id": "native-launch"}
        report = Mock()

        def read_after_approval(*args, **kwargs):
            if report.call_count == 0:
                return approved
            assert report.call_count == 1
            assert report.call_args.args[1:] == ("approved", "catalog_trusted")
            if reason == "native_file_changed":
                program.write_bytes(original + b" changed")
            return current

        with (patch("all_os_openedr.containment.trusted_location", return_value=True),
              patch("all_os_openedr.containment.read_launch_catalog", side_effect=read_after_approval) as catalog,
              patch("all_os_openedr.containment.os.execve", side_effect=OSError(errno.ENOEXEC, "test")) as execute):
            assert launch(options, event, reporter=report) == LAUNCH_FAILED
        assert catalog.call_count == 2
        assert all(call.kwargs == {"target": None, "standalone": True} for call in catalog.call_args_list)
        approval, failure = (call.args for call in report.call_args_list)
        assert approval[1:] == ("approved", "catalog_trusted")
        assert failure[1:] == ("blocked", reason or "native_exec_failed")
        assert failure[0]["openedr_containment_launch_id"] == approval[0]["openedr_containment_launch_id"]
        assert failure[0]["openedr_event_id"] != approval[0]["openedr_event_id"]
        if reason:
            execute.assert_not_called()
        else:
            execute.assert_called_once()


# Native-only callers get a denial when an executable cannot run under native approval.
with TemporaryDirectory() as temporary:
    program = Path(temporary) / "program"
    options = SimpleNamespace(program=program, arguments=[], catalog=program.with_name("catalog.json"),
                              execution_volume=None, require_native=True)
    for source, verdict, trusted, reason in (
        (b"\x7fELF fixture", "unknown", True, "native_approval_required"),
        (b"\x7fELF fixture", "trusted", False, "native_approval_required"),
        (b"\x7fELF fixture", "untrusted", True, "catalog_denied"),
        (b"#!/bin/sh\nexit 0\n", "trusted", True, "native_approval_required"),
    ):
        program.write_bytes(source)
        program.chmod(0o700)
        digest = hashlib.sha256(source).hexdigest()
        verdicts = {} if verdict == "unknown" else {digest: verdict}
        report = Mock()
        with (patch("all_os_openedr.containment.trusted_location", return_value=trusted),
              patch("all_os_openedr.containment.read_launch_catalog", return_value=("catalog", verdicts)),
              patch("all_os_openedr.containment.read_local_blocks", return_value=(None, set())),
              patch("all_os_openedr.containment.os.execve") as execute,
              patch("all_os_openedr.containment.contain_snapshot") as sandbox):
            assert launch(options, {}, reporter=report) == LAUNCH_FAILED
            execute.assert_not_called()
            sandbox.assert_not_called()
        assert [entry.args[1:] for entry in report.call_args_list] == [("blocked", reason)]


# The standalone launcher must recheck the broker's desktop handoff before exec.
with TemporaryDirectory() as temporary:
    program = Path(temporary) / "registered"
    program.write_bytes(b"\x7fELF desktop fixture")
    program.chmod(0o700)
    digest = hashlib.sha256(program.read_bytes()).hexdigest()
    catalog = program.with_name("catalog.json")
    catalog_digest = "c" * 64
    label = "all-os-openedr-workspace-standalone (enforce)"
    registry = {"desktop_native": {"1000": {digest: str(program)}}}
    for expected_digest, expected_catalog, profile, bindings, reason in (
        ("a" * 64, catalog_digest, label, registry, "native_file_changed"),
        (digest, "b" * 64, label, registry, "catalog_changed"),
        (digest, catalog_digest, "unconfined", registry, "native_profile_unavailable"),
        (digest, catalog_digest, label, {}, "launch_policy_changed"),
        (digest, catalog_digest, label, {**registry, "pending_uids": [1000]}, "launch_policy_changed"),
    ):
        options = SimpleNamespace(program=program, arguments=[], catalog=catalog, execution_volume=None,
                                  require_native=True, expected_native_digest=expected_digest,
                                  expected_native_catalog=expected_catalog)
        report = Mock()
        with (patch("all_os_openedr.containment.trusted_location", return_value=True),
              patch("all_os_openedr.containment.read_launch_catalog", return_value=(catalog_digest, {digest: "trusted"})),
              patch("all_os_openedr.containment.read_local_blocks", return_value=(None, set())),
              patch("all_os_openedr.containment.os.getuid", return_value=1000),
              patch("all_os_openedr.containment.Path.read_text", return_value=profile),
              patch("all_os_openedr.launch_broker.read_policy", return_value=(None, None, str(catalog), {}, bindings)),
              patch("all_os_openedr.containment.os.execve") as execute,
              patch("all_os_openedr.containment.contain_snapshot") as sandbox):
            assert launch(options, {}, reporter=report) == LAUNCH_FAILED
            execute.assert_not_called()
            sandbox.assert_not_called()
        assert report.call_args.args[1:] == ("blocked", reason)


usb_disk = SimpleNamespace(device_type="disk", device_number=os.makedev(8, 0), sys_path="/sys/usb1/sda", sys_name="sda",
                           properties={"ID_BUS": "usb", "ID_SERIAL": "vendor_fixture", "ID_SERIAL_SHORT": "fixture"},
                           find_parent=lambda *_: None, attributes={}, device_node="/dev/sda", device_links=[])
partition = SimpleNamespace(device_type="partition", device_number=os.makedev(8, 1), sys_path="/sys/usb1/sda/sda1",
                            sys_name="sda1", properties={"ID_FS_UUID": "fixture-volume"},
                            find_parent=lambda *_: usb_disk, action="add", device_node="/dev/sda1",
                            device_links=["/dev/disk/by-uuid/fixture-volume"])
storage = RemovableStorage()
present, = storage.add(usb_disk, "device.present")
attached, = storage.update(partition)
assert present["openedr_device_id"] == attached["openedr_device_id"]
assert attached["openedr_device_identity_scope"] == "reported_media"
assert storage.update(partition) == []
mounted_line = br"42 1 8:1 / /srv/USB\040fixtures rw - ext4 /dev/sda1 rw"
mounted, = storage.scan_mounts([mounted_line])
assert mounted["openedr_event"] == "device.mounted" and mounted["openedr_device_mountpoint"] == "/srv/USB fixtures"
assert mounted["openedr_device_number"] == "8:1" and mounted["openedr_device_filesystem_uuid"] == "fixture-volume"
assert storage.scan_mounts([mounted_line]) == []
partition.action = "remove"
removed, = storage.update(partition)
assert removed["openedr_device_attachment"] == mounted["openedr_device_attachment"]
assert storage.scan_mounts([mounted_line]) == []
unmounted, = storage.scan_mounts([])
assert unmounted["openedr_event"] == "device.unmounted" and unmounted["openedr_device_id"] == mounted["openedr_device_id"]
partition.action = "add"
reattached, = storage.update(partition)
assert reattached["openedr_device_id"] == attached["openedr_device_id"]
assert reattached["openedr_device_attachment"] != attached["openedr_device_attachment"]
btrfs_line = br"43 1 0:19 /subvolume /srv/btrfs rw - btrfs /dev/disk/by-uuid/fixture-volume rw"
btrfs_mounted, = storage.scan_mounts([btrfs_line], initial=True)
assert btrfs_mounted["openedr_event"] == "device.mount_present"
assert btrfs_mounted["openedr_device_number"] == "8:1" and btrfs_mounted["openedr_device_mount_number"] == "0:19"
assert btrfs_mounted["openedr_device_attachment"] == reattached["openedr_device_attachment"]
assert storage.scan_mounts([])[0]["openedr_event"] == "device.unmounted"
serialless = SimpleNamespace(**{**vars(usb_disk), "sys_path": "/sys/usb2/sdb", "properties": {"ID_BUS": "usb"}})
fallback, = storage.add(serialless, "device.present")
assert fallback["openedr_device_identity_scope"] == "attachment"
assert fallback["openedr_device_id"] == fallback["openedr_device_attachment"]
unrelated = SimpleNamespace(**{**vars(usb_disk), "sys_path": "/sys/pci/sdc", "properties": {"ID_BUS": "ata"}})
assert storage.add(unrelated, "device.present") == []
removable_feed = ElementTree.parse(integration / "removable-storage-localfile.xml")
assert removable_feed.findtext("location") == "/var/log/all-os-openedr-removable-storage/events.jsonl"
copy_feed = ElementTree.parse(integration / "removable-copies-localfile.xml")
assert copy_feed.findtext("location") == "/var/log/all-os-openedr-removable-copies/events.jsonl"
assert lifecycle_rules.find("rule[@id='110133']") is not None
assert lifecycle_rules.find("rule[@id='110134']") is not None
tcp_feed = ElementTree.parse(integration / "tcp-localfile.xml")
assert tcp_feed.findtext("location") == "/var/log/all-os-openedr-tcp/events.jsonl"
tcp_trace = TCPTrace("boot", "host", 100)
comm = b"fixture\xff".ljust(16, b"\0").hex(" ")
tuple6 = "4026531840 43210 443 ::1 ::1"

def tcp_record(phase, stamp, direction=1, addresses=tuple6):
    data = f"{phase} 2500000000 1 {stamp} 1234 2000000000 {direction} {comm} {addresses} 1000\n"
    return tcp_trace.receive(json.dumps({"type": "printf", "data": data}))

started = tcp_record(1, 2500000001)
established = tcp_record(2, 2500000002)
ended = tcp_record(5, 2500000003)
assert len({event["openedr_event_id"] for event in (started, established, ended)}) == 3
assert len({event["openedr_network_socket_id"] for event in (started, established, ended)}) == 1
assert started["openedr_network_direction"] == "outbound"
assert started["openedr_file_actor_id"] == hashlib.sha256(b"boot:1234:200").hexdigest()
assert started["openedr_network_namespace"] == "4026531840"
assert started["openedr_network_monotonic_ns"] == "2500000001"
assert started["openedr_uid"] == "1000"
assert started["openedr_network_ip_version"] == 6 and started["openedr_network_remote_port"] == 443
assert started["openedr_process"] == "fixture\\xff"
listening = tcp_record(4, 2500000001, 3, "4026531840 443 0 0.0.0.0 0.0.0.0")
assert listening["openedr_network_direction"] == "listener" and "openedr_network_remote_ip" not in listening
assert listening["openedr_network_ip_version"] == 4
assert tcp_record(2, 2500000003, 2)["openedr_gap_reason"] == "tcp_invalid_trace_record"
assert tcp_record(5, 2499999999)["openedr_gap_reason"] == "tcp_invalid_trace_record"
assert tcp_record(5, 2500000003, 1, tuple6.replace("::1 ::1", "::1 127.0.0.1"))[
    "openedr_gap_reason"
] == "tcp_invalid_trace_record"
capacity = tcp_trace.receive(json.dumps({"type": "printf", "data": "map_full\n"}))
assert capacity["openedr_gap_reason"] == "tcp_socket_tracking_capacity"
gap = tcp_trace.receive(b'{"type":"lost_events","data":3}')
assert gap["openedr_gap_reason"] == "tcp_kernel_events_lost"
assert re.fullmatch(lifecycle_rules.findtext("rule[@id='110135']/field"), started["openedr_event"])
assert re.fullmatch(lifecycle_rules.findtext("rule[@id='110136']/field"), gap["openedr_event"])
clock = [1]
budget = ObservationBudget(tcp_trace, clock=lambda: clock[0])
for _ in range(MAX_ACTOR_EVENTS_PER_SECOND):
    assert budget.admit(started) is started
assert budget.admit(started)["openedr_gap_reason"] == "tcp_output_rate_limit"
assert budget.admit(started) is None
assert budget.admit(gap) is gap and budget.admit(gap) is None
for index in range(MAX_ACCOUNT_EVENTS_PER_SECOND - MAX_ACTOR_EVENTS_PER_SECOND):
    other_actor = {**started, "openedr_file_actor_id": f"peer-{index}"}
    assert budget.admit(other_actor) is other_actor
assert budget.admit({**started, "openedr_file_actor_id": "over-account"}) is None
other_account = {**started, "openedr_file_actor_id": "new-account", "openedr_uid": "1001"}
assert budget.admit(other_account) is other_account
clock[0] += 1
assert budget.admit(started) is started
assert dns_name(b"\0") == "."
assert dns_name(b"\x03A.B\x02\xff_\0") == "a\\046b.\\255_"
assert len(dns_name((b"\x3f" + b"a" * 63) * 3 + b"\x3d" + b"b" * 61 + b"\0")) == 253
for invalid_name in (b"", b"\x40" + b"a" * 64 + b"\0", b"\xc0\x0c", b"\x02ab", b"\0\0", b"\x01\x01"):
    try:
        dns_name(invalid_name)
    except ValueError:
        pass
    else:
        raise AssertionError(f"Accepted malformed DNS name {invalid_name!r}")
dns_feed = ElementTree.parse(integration / "dns-localfile.xml")
assert dns_feed.findtext("location") == "/var/log/all-os-openedr-dns/events.jsonl"
dns_trace = DNSTrace("boot", "host", 100)
wire_name = b"\x07ExAmPlE\x04test\0".hex(" ")
data = f"2500000001\t1\t1234\t2000000000\t1000\t4026531840\t43210\t::1\t::1\t28\t{comm}\t{wire_name}\n"
query = dns_trace.receive(json.dumps({"type": "printf", "data": data}))
assert query["openedr_dns_name"] == "example.test" and query["openedr_dns_type"] == "AAAA"
assert query["openedr_network_transport"] == "udp" and query["openedr_network_remote_port"] == 53
assert query["openedr_file_actor_id"] == started["openedr_file_actor_id"]
assert query["openedr_network_monotonic_ns"] == "2500000001"
assert query["openedr_event_id"] != started["openedr_event_id"]
gap = dns_trace.receive(json.dumps({"type": "printf", "data": "nonlinear\n"}))
assert gap["openedr_gap_reason"] == "dns_nonlinear_question"
assert dns_trace.receive(b'{"type":"lost_events","data":3}')["openedr_gap_reason"] == "dns_kernel_events_lost"
assert re.fullmatch(lifecycle_rules.findtext("rule[@id='110137']/field"), query["openedr_event"])
assert re.fullmatch(lifecycle_rules.findtext("rule[@id='110138']/field"), gap["openedr_event"])
http = HTTPRequests()
assert list(http.feed(0, b"GET HtTp://user:secret@example.test/a;token=secret")) == []
headers = b"?token=secret HTTP/1.1\r\nAuthorization: Basic secret\r\n\r\n"
request, = http.feed(0, headers)
assert request == {"openedr_application_protocol": "http", "openedr_request_method": "GET",
                   "openedr_request_host": "example.test", "openedr_request_path": "/a"}
request, = http.feed(0, b"GET //nested/path;token=secret?query=secret HTTP/1.1\r\nHost: origin.test\r\n\r\n")
assert request == {"openedr_application_protocol": "http", "openedr_request_method": "GET",
                   "openedr_request_host": "origin.test", "openedr_request_path": "//nested/path"}
request, = http.feed(0, b"GET /" + b"x" * PATH_LIMIT + b" HTTP/1.1\r\nHost: origin.test\r\n\r\n")
assert request == {"openedr_application_protocol": "http", "openedr_request_method": "GET",
                   "openedr_request_path_scope": "unavailable"}
bad_body = b"GET /fake HTTP/1.1\r\n\r\n"
fixed = b"POST /fixed HTTP/1.1\r\nContent-Length: " + str(len(bad_body)).encode() + b"\r\n\r\n"
chunked = b"POST /chunk HTTP/1.1\r\nTransfer-Encoding: chunked\r\n\r\n"
tail = b"GET /last HTTP/1.1\r\nHost: example.test\r\n\r\n"
request, = http.feed(0, fixed + bad_body[:2])
assert request["openedr_request_path"] == "/fixed"
http.skip(0, len(bad_body) - 2)
framed = format(len(bad_body), "x").encode() + b"\r\n" + bad_body + b"\r\n0\r\nX-Ignored: secret\r\n\r\n"
assert [e["openedr_request_path"] for e in http.feed(0, chunked + framed + tail)] == ["/chunk", "/last"]
http = HTTPRequests()
offer = b"GET /switch HTTP/1.1\r\nConnection: Upgrade\r\nUpgrade: example, Demo/v1\r\n\r\n"
assert len(list(http.feed(0, offer))) == 1
assert list(http.feed(1, b"HTTP/1.1 200 OK\r\nContent-Length: 3\r\n\r\nx")) == []
assert list(http.feed(1, b"yz")) == []
assert [e["openedr_request_path"] for e in http.feed(0, tail)] == ["/last"]
assert list(http.feed(1, b"HTTP/1.1 204 No Content\r\n\r\n")) == []
assert len(list(http.feed(0, offer))) == 1
assert list(http.feed(1, b"HTTP/1.1 101 Switching Protocols\r\nConnection: upgrade\r\nUpgrade: demo/v1\r\n\r\n")) == []
assert list(http.feed(0, tail)) == []
for selected in (b"Connection: upgrade\r\nUpgrade: different", b"Connection: upgrade\r\nUpgrade: demo/v2",
                 b"Upgrade: example"):
    http = HTTPRequests()
    assert len(list(http.feed(0, offer))) == 1
    try:
        list(http.feed(1, b"HTTP/1.1 101 Switching Protocols\r\n" + selected + b"\r\n\r\n"))
    except ValueError as error:
        assert str(error) == "Unmatched HTTP upgrade"
    else:
        raise AssertionError("Accepted an unmatched HTTP upgrade")
try:
    list(HTTPRequests().feed(0, b"POST /ambiguous HTTP/1.1\r\nContent-Length: 0\r\nTransfer-Encoding: chunked\r\n\r\n"))
except ValueError:
    pass
else:
    raise AssertionError("Accepted ambiguous HTTP message framing")
ftp = FTPRequests()
for direction, chunk in (
    (1, b"220 Hello\r\n"),
    (0, b"USER secret\r\nPASS secret\r\nPWD\r\n"),
    (1, b"331 Username okay\r\n230 Logged in\r\n257 \"/base\"\r\n"),
    (0, b"CWD pub\r\n"),
    (1, b"250 Directory changed\r\n"),
    (0, b"CWD missing\r\n"),
    (1, b"550 Directory unavailable\r\n"),
    (0, b"RE"),
):
    assert list(ftp.feed(direction, chunk)) == []
request, = ftp.feed(0, b"TR item\r\n")
assert request == {"openedr_application_protocol": "ftp", "openedr_request_method": "RETR",
                   "openedr_request_path": "/base/pub/item", "openedr_request_path_scope": "absolute"}
assert list(ftp.feed(1, b"226 Complete\r\n")) == []
request, = ftp.feed(0, b"RETR link/../item\r\n")
assert request["openedr_request_path"] == "/base/pub/link/../item"
assert list(ftp.feed(1, b"226 Complete\r\n")) == []
assert list(ftp.feed(0, b"USER other\r\nPASS secret\r\n")) == []
request, = ftp.feed(0, b"RETR pending\r\n")
assert request["openedr_request_path"] == "pending" and request["openedr_request_path_scope"] == "relative"
assert list(ftp.feed(1, b"331 Username okay\r\n230 Logged in\r\n226 Complete\r\n")) == []
request, = ftp.feed(0, b"RETR after-login\r\n")
assert request["openedr_request_path"] == "after-login" and request["openedr_request_path_scope"] == "relative"
assert list(ftp.feed(1, b"226 Complete\r\n")) == []
assert list(ftp.feed(0, b"PWD\r\n")) == []
assert list(ftp.feed(1, b'257 "/new-home"\r\n')) == []
request, = ftp.feed(0, b"RETR after-pwd\r\n")
assert request["openedr_request_path"] == "/new-home/after-pwd"
assert list(ftp.feed(1, b"226 Complete\r\n")) == []
request, = ftp.feed(0, b"RETR export://item\r\n")
assert request == {"openedr_application_protocol": "ftp", "openedr_request_method": "RETR",
                   "openedr_request_path_scope": "unavailable"}
assert list(ftp.feed(1, b"226 Complete\r\n")) == []
assert list(ftp.feed(0, b"CDUP\r\n")) == []
assert list(ftp.feed(1, b"250 Directory changed\r\n")) == []
request, = ftp.feed(0, b"RETR ../new\r\n")
assert request["openedr_request_path"] == "../new" and request["openedr_request_path_scope"] == "relative"
assert list(ftp.feed(1, b"226 Complete\r\n")) == []
assert list(ftp.feed(0, b"AUTH TLS\r\n")) == []
assert list(ftp.feed(1, b"534 Upgrade rejected\r\n")) == []
request, = ftp.feed(0, b"RETR visible\r\n")
assert request["openedr_request_path"] == "visible"
assert list(ftp.feed(1, b"226 Complete\r\n")) == []
assert list(ftp.feed(0, b"AUTH TLS\r\n")) == []
assert list(ftp.feed(1, b"234 Starting TLS\r\n")) == []
assert list(ftp.feed(0, b"RETR secret\r\n")) == []
protocol = ProtocolTrace("boot", "host", 100)
packet = Packet()
packet.cookie, packet.stamp = 5, 2_500_000_002
packet.actor.connected, packet.actor.born = 2_500_000_000, 2_000_000_000
packet.actor.pid, packet.actor.uid, packet.actor.netns = 1234, 1000, 4026531840
packet.actor.comm[:] = b"fixture".ljust(16, b"\0")
packet.ip_version, packet.local_port, packet.peer_port = 4, 43210, 80
packet.local[:4] = packet.peer[:4] = b"\x7f\0\0\x01"

def protocol_feed(sequence, data=b"", flags=0):
    packet.sequence, packet.length, packet.captured, packet.flags = sequence, len(data), len(data), flags
    packet.stamp += 1
    return list(protocol.receive_packet(bytes(packet)[:HEADER_BYTES] + data))

assert protocol_feed(0xfffffffc, flags=SYN) == []
assert protocol_feed(0xfffffffd, b"GET /") == []
assert protocol_feed(0xfffffffd, b"GET /") == []
last_segment = b"example HTTP/1.1\r\nHost: example.test\r\n\r\n"
observed, = protocol_feed(2, last_segment)
assert observed["openedr_file_actor_id"] == started["openedr_file_actor_id"]
assert observed["openedr_request_path"] == "/example"
assert observed["openedr_network_attribution"] == "socket_connect_actor"
packet.stamp += 121_000_000_000
resumed, = protocol_feed(2 + len(last_segment), b"GET /after-idle HTTP/1.1\r\n\r\n")
assert resumed["openedr_request_path"] == "/after-idle"
assert resumed["openedr_network_socket_id"] == observed["openedr_network_socket_id"]
closed = CLOSED_SOCKET.pack(packet.cookie, packet.actor.connected)
assert list(protocol.receive_packet(closed)) == []
assert not protocol.flows
packet.actor.connected += 1
assert protocol_feed(40, flags=SYN) == []
assert list(protocol.receive_packet(closed)) == []
assert (packet.cookie, packet.actor.connected) in protocol.flows
discontinuity, = protocol_feed(44, b"GET /later HTTP/1.1\r\n\r\n")
assert discontinuity["openedr_gap_reason"] == "application_stream_discontinuity"
protocol_feed_xml = ElementTree.parse(integration / "protocol-localfile.xml")
assert protocol_feed_xml.findtext("location") == "/var/log/all-os-openedr-protocol/events.jsonl"
assert protocol_feed_xml.findtext("only-future-events") == "no"
assert protocol_feed_xml.find("only-future-events").get("max-size") == "16MB"
assert re.fullmatch(lifecycle_rules.findtext("rule[@id='110139']/field"), observed["openedr_event"])
assert re.fullmatch(lifecycle_rules.findtext("rule[@id='110140']/field"), discontinuity["openedr_event"])
def dns_frame(name, qtype=1, flags=0x0100, trailing=b""):
    qname = b"".join(bytes([len(label)]) + label for label in name.split(b".")) + b"\0"
    header = b"\x12\x34" + flags.to_bytes(2, "big") + b"\0\1" + b"\0" * 6
    question = qname + qtype.to_bytes(2, "big") + b"\0\1"
    body = header + question + trailing
    return len(body).to_bytes(2, "big") + body


dns = DNSRequests()
a = dns_frame(b"Test.Example")
aaaa = dns_frame(b"next.example", 28)
assert list(dns.feed(0, a[:1])) == []
assert list(dns.feed(0, a[1:17])) == []
joined = list(dns.feed(0, a[17:] + aaaa))
assert joined == [
    {"openedr_dns_name": "test.example", "openedr_dns_type": "A"},
    {"openedr_dns_name": "next.example", "openedr_dns_type": "AAAA"},
]
assert list(dns.feed(1, dns_frame(b"inbound.example"))) == []
assert list(dns.feed(0, dns_frame(b"not-a-question.example", flags=0x8100))) == []
assert list(dns.feed(0, dns_frame(b"other-type.example", 16))) == []
large = dns_frame(b"large.example", trailing=b"x" * 8000)
event, = dns.feed(0, large[:4096])
assert event == {"openedr_dns_name": "large.example", "openedr_dns_type": "A"}
assert len(dns.prefix) <= 271
dns.skip(0, len(large) - 4096)
assert list(dns.feed(0, a)) == joined[:1]
for frame in (b"\0\x0b", a[:2] + a[2:14] + b"\xc0\x0c" + a[16:]):
    try:
        list(DNSRequests().feed(0, frame))
    except ValueError:
        pass
    else:
        raise AssertionError("Accepted invalid DNS frame")
dns = DNSRequests()
assert list(dns.feed(0, a[:4])) == []
try:
    dns.skip(0, 2)
except ValueError:
    pass
else:
    raise AssertionError("Accepted capture loss within a DNS question")
protocol = ProtocolTrace("boot", "host", 100)
packet.peer_port = 53
assert protocol_feed(800, flags=SYN) == []
assert protocol_feed(801, a[:1]) == []
first_dns, second_dns = protocol_feed(802, a[1:] + aaaa)
assert first_dns["openedr_event"] == "network.dns_query"
assert first_dns["openedr_dns_name"] == "test.example"
assert second_dns["openedr_dns_type"] == "AAAA"
assert first_dns["openedr_network_transport"] == "tcp"
assert first_dns["openedr_network_attribution"] == "socket_connect_actor"
assert first_dns["openedr_file_actor_id"] == started["openedr_file_actor_id"]
assert first_dns["openedr_network_socket_id"] == second_dns["openedr_network_socket_id"]
assert first_dns["openedr_event_id"] != second_dns["openedr_event_id"]
assert re.fullmatch(lifecycle_rules.findtext("rule[@id='110137']/field"), first_dns["openedr_event"])
fixed_volume = Volume(Mount(51, "8:1", "/srv/fixed", "ext4", "/dev/sda1"), 8388609, "fixed-uuid", 101)
usb_volume = Volume(Mount(52, "8:2", "/srv/USB volume", "ext4", "/dev/sdb1"), 8388610, "usb-uuid", 102, "media-id")
transfer = TransferTrace(fixed_volume, usb_volume, "boot", "host")
copy_header = "buffered\t100\t10\t1001\t1000\t8388609\t19\t8\t0\t8388610\t28\t7\t4\t64"
fixed_input = b"/srv/fixed/input"
usb_output = b"/srv/USB volume/output"

def transfer_line(header, source, destination):
    return header + "\t" + "\t".join(path.ljust(PATH_BYTES, b"\0").hex(" ") for path in (source, destination)) + "\n"

copy_line = transfer_line(copy_header, fixed_input, usb_output)
record = transfer.receive(json.dumps({"type": "printf", "data": copy_line}))
assert record["openedr_event"] == "file.copy_inferred"
assert record["openedr_copy_direction"] == "to_removable" and record["openedr_copy_bytes"] == 64
assert record["openedr_copy_removable_uuid"] == "usb-uuid" and record["openedr_device_id"] == "media-id"
assert record["openedr_copy_source_id"] != record["openedr_copy_destination_id"]
assert record["openedr_copy_source_offset"] == 0 and record["openedr_copy_destination_offset"] == 4
reverse = transfer_line("copy_file_range\t110\t10\t1001\t1000\t8388610\t28\t7\t4\t8388609\t19\t8\t0\t64",
                        usb_output, fixed_input)
reverse_record = transfer.parse_transfer(reverse)
assert reverse_record["openedr_event"] == "file.copy_observed"
assert reverse_record["openedr_copy_direction"] == "from_removable"
assert reverse_record["openedr_copy_actor_id"] == record["openedr_copy_actor_id"]
assert reverse_record["openedr_copy_destination_id"] == record["openedr_copy_source_id"]
assert transfer.parse_transfer(transfer_line(copy_header, b"/srv/fixed-bypass/input", usb_output)) is None
assert transfer.parse_transfer(transfer_line(copy_header, b"/srv/fixed/../unrelated/input", usb_output)) is None
assert transfer.parse_transfer(transfer_line(copy_header.replace("8388610", "8388609"), fixed_input, usb_output)) is None
unusual = transfer_line(copy_header, b"/srv/fixed/in\tput", b"/srv/USB volume/out\nput\n")
paths = transfer.receive(json.dumps({"type": "printf", "data": unusual}).encode())
assert paths["openedr_copy_source_path"] == "/srv/fixed/in\tput"
assert paths["openedr_copy_destination_path"] == "/srv/USB volume/out\nput\n"
raw_path = b"/srv/fixed/in\xffput"
binary_name = transfer.parse_transfer(transfer_line(copy_header, raw_path, usb_output))
assert binary_name["openedr_copy_source_path"] == r"/srv/fixed/in\xffput"
assert bytes.fromhex(binary_name["openedr_copy_source_path_bytes"]) == raw_path
assert (transfer.parse_transfer(copy_line.rsplit("\t", 1)[0] + "\t2f 00\n")["openedr_gap_reason"]
        == "copy_trace_path_unavailable")
long_path = b"/srv/fixed/" + b"nested-directory/" * 20 + b"source"
assert transfer.parse_transfer(transfer_line(copy_header, long_path, usb_output))["openedr_copy_source_path"] == long_path.decode()
suffix_path = b"/srv/fixed/linked name (deleted)"
assert (transfer.parse_transfer(transfer_line(copy_header, suffix_path, usb_output))["openedr_copy_source_path"]
        == suffix_path.decode())
assert transfer.receive(b'{"type":"lost_events","data":2}')["openedr_gap_reason"] == "copy_trace_kernel_events_lost"
with patch("all_os_openedr.removable_copies.unique_mount_id", side_effect=[101, 102]):
    assert transfer.active()
with patch("all_os_openedr.removable_copies.unique_mount_id", side_effect=[101, 103]):
    assert not transfer.active()

with patch("all_os_openedr.removable_copies.MAX_EVENTS_PER_SECOND", 2), \
        patch.object(TransferLog, "append") as capture:
    limited = TransferLog(transfer, clock=iter((1, 1, 1, 1, 1, 2)).__next__)
    for _ in range(4):
        limited.write(record)
    limited.write(transfer.gap("copy_trace_mount_changed"))
    limited.write(record)
    assert [entry.args[0].get("openedr_gap_reason") for entry in capture.call_args_list] == [
        None, None, "copy_trace_rate_limit", "copy_trace_mount_changed", None,
    ]

def append_fixture(data, *, log):
    with log.open("a", encoding="utf-8") as output:
        output.write(json.dumps(data, separators=(",", ":")) + "\n")

with tempfile.TemporaryDirectory() as directory:
    log = Path(directory) / "events.jsonl"
    with patch("all_os_openedr.removable_copies.LOG_MAX_BYTES", 40), \
            patch("all_os_openedr.removable_copies.LOG_BACKUPS", 2), \
            patch("all_os_openedr.removable_copies.append", side_effect=append_fixture):
        writer = TransferLog(transfer, path=log)
        for marker in range(12):
            writer.append({"marker": marker, "fixture": "0123456789"})
        assert [json.loads(path.read_text())["marker"] for path in sorted(log.parent.iterdir())] == [11, 10, 9]
        assert all(path.stat().st_size <= 40 for path in log.parent.iterdir())
approval = {
    "action": "release", "endpoint": "a" * 32, "agent": "001", "lease": "b" * 32,
    "alert": "1750012345.1234", "signer": "incident-operator", "issued_ms": 1750012345000, "seconds": 0,
}
encoded = base64.urlsafe_b64encode(json.dumps(approval).encode()).decode()
assert decode_token(f"v1.{encoded}.")[0] == approval
renewal = {**approval, "action": "renew", "seconds": 120}
encoded = base64.urlsafe_b64encode(json.dumps(renewal).encode()).decode()
assert decode_token(f"v1.{encoded}.")[0] == renewal
for duration in (False, 0, 901):
    encoded = base64.urlsafe_b64encode(json.dumps({**renewal, "seconds": duration}).encode()).decode()
    try:
        decode_token(f"v1.{encoded}.")
    except ValueError as error:
        assert str(error) == "invalid_duration"
    else:
        raise AssertionError("An invalid renewal duration was accepted")
stop_approval = {
    **approval, "action": "stop-launch", "launch_id": "e" * 32,
    "boot_id": "a431703b-1fb1-43c3-9344-4cfac8e9ef6c",
}
encoded = base64.urlsafe_b64encode(json.dumps(stop_approval).encode()).decode()
assert decode_token(f"v1.{encoded}.")[0] == stop_approval
for overrides in ({"launch_id": "../broker"}, {"boot_id": "prior"}, {"seconds": 10}, {"pid": 19}):
    encoded = base64.urlsafe_b64encode(json.dumps({**stop_approval, **overrides}).encode()).decode()
    try:
        decode_token(f"v1.{encoded}.")
    except ValueError:
        pass
    else:
        raise AssertionError(f"Accepted an invalid containment stop approval: {overrides}")
with patch("all_os_openedr.response.BOOT_ID") as boot, \
        patch("all_os_openedr.response.socket.socket") as connection, \
        patch("all_os_openedr.response.pwd.getpwnam", return_value=SimpleNamespace(pw_uid=999)), \
        patch("all_os_openedr.response.peer_uid", return_value=999) as peer, \
        patch("all_os_openedr.response.approval_age") as age, \
        patch("all_os_openedr.response.consume_approval") as consume, \
        patch("all_os_openedr.response.audit") as receipt:
    boot.read_text.return_value = "different"
    for allowed, failure in ((False, "containment_stop_disabled"), (True, "containment_boot_mismatch")):
        try:
            apply_containment_stop(stop_approval, allowed=allowed)
        except ValueError as error:
            assert str(error) == failure
        else:
            raise AssertionError(f"Containment stop passed {failure}")
    connection.assert_not_called()
    consume.assert_not_called()
    boot.read_text.return_value = stop_approval["boot_id"]
    channel = connection.return_value.__enter__.return_value
    channel.connect.side_effect = FileNotFoundError
    try:
        apply_containment_stop(stop_approval, allowed=True)
    except ValueError as error:
        assert str(error) == "launch_not_running"
    else:
        raise AssertionError("Signed containment stop accepted a missing broker")
    channel.connect.side_effect = None
    peer.return_value = 0
    try:
        apply_containment_stop(stop_approval, allowed=True)
    except ValueError as error:
        assert str(error) == "unexpected_containment_broker"
    else:
        raise AssertionError("Signed containment stop accepted an untrusted broker")
    consume.assert_not_called()
    channel.sendall.assert_not_called()
    receipt.assert_not_called()
    channel.connect.reset_mock()
    age.reset_mock()
    peer.return_value = 999
    channel.recv.return_value = b"1"
    apply_containment_stop(stop_approval, allowed=True)
    consume.assert_called_once_with(stop_approval)
    assert age.call_count == 3
    channel.connect.assert_called_once_with("/run/all-os-openedr-containment-control/" + stop_approval["launch_id"])
    channel.sendall.assert_called_once_with(b"S")
    assert [item.args[0] for item in receipt.call_args_list] == ["authorized", "terminated"]

bulk_digest = "c" * 64
bulk_ids = [f"{number:032x}" for number in range(7)]
with patch("all_os_openedr.response.private_directory"), \
     patch("all_os_openedr.response.containment_socket_ids", return_value=(999, bulk_ids)), \
     patch("all_os_openedr.response.inspect_containment_launch", side_effect=[
         {"sha256": bulk_digest}, {"sha256": "d" * 64}, ValueError("launch_not_running"),
         TimeoutError(), {"sha256": bulk_digest}, {"sha256": "e" * 64}, {"sha256": "f" * 64},
     ]), patch("all_os_openedr.response.read_control_record", side_effect=[
         ["d" * 64, bulk_digest], ["e" * 64], ValueError("launch_details_unavailable"),
     ]), patch("all_os_openedr.response.apply_containment_stop", side_effect=[None, None, ValueError("operator_stop_unconfirmed")]) as stop:
    assert stop_containment_digest(bulk_digest) == {
        "sha256": bulk_digest, "stopped": bulk_ids[:2], "unconfirmed": [bulk_ids[3], bulk_ids[4], bulk_ids[6]],
    }
    assert stop.call_args_list == [
        call({"action": "local-stop", "launch_id": bulk_ids[0]}, report=False),
        call({"action": "local-stop", "launch_id": bulk_ids[1]}, report=False),
        call({"action": "local-stop", "launch_id": bulk_ids[4]}, report=False),
    ]
from all_os_openedr import executable_policy as signed_policy
from all_os_openedr.containment import contain_snapshot
from all_os_openedr.response import stop_containment_account

with patch("all_os_openedr.containment.stop_control") as control, \
     patch("all_os_openedr.containment.sandbox") as sandbox, \
     patch("all_os_openedr.containment.emit") as report:
    control.return_value.__enter__.return_value = None
    event = {"openedr_executable_format": "elf", "openedr_containment_launch_id": bulk_ids[0],
             "openedr_requester_uid": 1000, "openedr_executable_sha256": bulk_digest}
    assert contain_snapshot(None, SimpleNamespace(), event, report, delegated=True) == LAUNCH_FAILED
    report.assert_called_once_with(event, "blocked", "control_unavailable")
    sandbox.assert_not_called()

with patch("all_os_openedr.response.private_directory"), \
     patch("all_os_openedr.response.containment_socket_ids", return_value=(999, bulk_ids[:5])), \
     patch("all_os_openedr.response.inspect_containment_launch", side_effect=[
         {"requester_uid": 1000}, {"requester_uid": 1001}, ValueError("launch_not_running"),
         TimeoutError(), {"requester_uid": 1000},
     ]), patch("all_os_openedr.response.apply_containment_stop", side_effect=[None, ValueError("operator_stop_unconfirmed")]) as stop:
    assert stop_containment_account(1000) == {
        "stopped": [bulk_ids[0]], "unconfirmed": [bulk_ids[3], bulk_ids[4]],
    }
    assert stop.call_args_list == [
        call({"action": "local-stop", "launch_id": bulk_ids[0]}, report=False),
        call({"action": "local-stop", "launch_id": bulk_ids[4]}, report=False),
    ]

signed_payload = b'{"test":"checkpoint"}'
signed_digest = hashlib.sha256(signed_payload).hexdigest()
signed_catalog = {"schema": 2, "revision": 3, "verdicts": {bulk_digest: "untrusted", "d" * 64: "trusted"}}
with (patch.object(signed_policy, "local_target", return_value="test-endpoint"),
      patch.object(signed_policy, "current_catalog", return_value=(signed_digest, signed_catalog)),
      patch.object(signed_policy, "read_checkpoint", return_value=(signed_payload, signed_catalog)),
      patch.object(signed_policy, "read_catalog_payload", return_value=(signed_digest + "\n").encode()) as expected,
      patch.object(signed_policy, "check_sensor_target", return_value="test-endpoint"),
      patch.object(signed_policy, "read_policy", return_value=(
          None, None, str(signed_policy.CATALOG), {}, {"catalog_target": "test-endpoint"})) as launched_policy,
      patch.object(signed_policy, "stop_containment_digests", return_value={"stopped": [], "unconfirmed": []}) as stop):
    assert signed_policy.stop_signed_denials() == {
        "revision": 3, "catalogSha256": signed_digest, "stopped": [], "unconfirmed": [],
    }
    stop.assert_called_once_with({bulk_digest})
    expected.return_value = b"unverified"
    try:
        signed_policy.stop_signed_denials()
    except signed_policy.Rejected:
        pass
    else:
        raise AssertionError("Accepted a signed policy with inconsistent publication metadata")
    expected.return_value = (signed_digest + "\n").encode()
    launched_policy.return_value = (None, None, "/etc/all-os-openedr-intake-verdicts.json", {}, {})
    try:
        signed_policy.stop_signed_denials()
    except signed_policy.Rejected:
        pass
    else:
        raise AssertionError("Stopped launches governed by a different catalog")
    assert stop.call_count == 1
process_approval = {
    **approval, "action": "terminate", "pid": 778, "uid": 1200,
    "boot_id": "a431703b-1fb1-43c3-9344-4cfac8e9ef6c", "actor_id": "d" * 64, "unit": "workload.service",
}
payload = base64.urlsafe_b64encode(json.dumps(process_approval).encode()).decode()
assert decode_token(f"v1.{payload}.")[0] == process_approval
for fields in ({"pid": 1}, {"uid": 0}, {"boot_id": "old"}, {"actor_id": "bad"},
               {"unit": "../workload.service"}, {"seconds": 20}, {"action": "release"}):
    request = {**process_approval, **fields}
    payload = base64.urlsafe_b64encode(json.dumps(request).encode()).decode()
    try:
        decode_token(f"v1.{payload}.")
    except ValueError:
        pass
    else:
        raise AssertionError(f"Accepted an invalid process response: {fields}")
with patch("all_os_openedr.response.BOOT_ID") as boot, \
     patch("all_os_openedr.response.approval_age"), \
     patch("all_os_openedr.response.consume_approval") as consume, \
     patch("all_os_openedr.response.audit") as process_audit, \
     patch("all_os_openedr.response.verify_process_scope") as target, \
     patch("all_os_openedr.response.os.pidfd_open", return_value=23) as open_pid, \
     patch("all_os_openedr.response.os.close") as close, \
     patch("all_os_openedr.response.signal.pidfd_send_signal") as send, \
     patch("all_os_openedr.response.select.poll") as poll:
    boot.read_text.return_value = process_approval["boot_id"] + "\n"
    poll.return_value.poll.return_value = [(23, 1)]
    apply_process_response(process_approval, {"workload.service": 1200})
    open_pid.assert_called_once_with(778)
    assert target.call_count == 2
    assert send.call_args.args[0] == 23
    assert process_audit.call_args.args[0] == "terminated"
    close.assert_called_once_with(23)
    send.reset_mock()
    target.side_effect = [None, ValueError("process_identity_mismatch")]
    try:
        apply_process_response(process_approval, {"workload.service": 1200})
    except ValueError as error:
        assert str(error) == "process_identity_mismatch"
    else:
        raise AssertionError("Terminated a process after its final identity check failed")
    assert consume.call_count == 2
    send.assert_not_called()

    with patch("all_os_openedr.response.approval_age") as local_age:
        consume.reset_mock()
        target.side_effect = None
        process_audit.reset_mock()
        local_response = {field: process_approval[field] for field in
                          ("pid", "uid", "boot_id", "actor_id", "unit", "action", "lease")}
        assert apply_process_response(local_response, {"workload.service": 1200}, local=True) == "terminated"
        assert process_audit.call_args_list == [
            call("authorized", local_response, "local_console"),
            call("terminated", local_response, "local_console"),
        ]
        local_age.assert_not_called()
        consume.assert_not_called()
quarantine_approval = {
    **approval, "action": "quarantine", "path": "tools/program file",
    "volume": "a431703b-1fb1-43c3-9344-4cfac8e9ef6c", "sha256": "d" * 64,
}
for request in (quarantine_approval, {**quarantine_approval, "action": "restore"}):
    payload = base64.urlsafe_b64encode(json.dumps(request).encode()).decode()
    assert decode_token(f"v1.{payload}.")[0] == request
for fields in (
    {"path": "/etc/passwd"}, {"path": "tools/../program"}, {"path": "tools//program"},
    {"path": ".openedr-quarantine/another-file"}, {"sha256": "abc"}, {"volume": "other"},
    {"seconds": 10}, {"action": "release"},
):
    request = {**quarantine_approval, **fields}
    payload = base64.urlsafe_b64encode(json.dumps(request).encode()).decode()
    try:
        decode_token(f"v1.{payload}.")
    except ValueError:
        pass
    else:
        raise AssertionError(f"Accepted an invalid file response target: {fields}")
with TemporaryDirectory() as directory, patch("all_os_openedr.response.trusted_file"):
    source = Path(directory, "source")
    destination = Path(directory, "destination")
    source.write_bytes(b"held file")
    destination.write_bytes(b"replacement")
    initial = source.stat()
    try:
        move_without_replacing(source, destination, initial)
    except ValueError as error:
        assert str(error) == "quarantine_destination_exists"
    else:
        raise AssertionError("File response overwrote a destination")
    assert source.read_bytes() == b"held file" and destination.read_bytes() == b"replacement"
    destination.unlink()
    move_without_replacing(source, destination, initial)
    assert destination.stat().st_ino == initial.st_ino and not source.exists()
with TemporaryDirectory() as directory:
    root = Path(directory)
    volume = "917ca2b1-4d97-4427-a62a-9cc8fa922405"
    vault = root / ".openedr-quarantine"
    config = {"filesystem": directory, "uuid": volume}
    first, second, third, fourth, fifth = (digit * 32 for digit in "12345")
    fixture = b"#!/bin/sh\nexit 0\n"
    receipt = {"path": "bin/fixture", "sha256": hashlib.sha256(fixture).hexdigest()}
    device = root.stat().st_dev
    with patch("all_os_openedr.response.select_filesystem", return_value=(root, device, volume)), \
            patch("all_os_openedr.response.restricted_file", side_effect=Path.read_bytes), \
            patch("all_os_openedr.response.private_directory", side_effect=lambda path, **_: path.stat()):
        assert quarantine_inventory(config, after="", limit=16) == {"volume": volume, "items": [], "next_after": None}
        vault.mkdir()
        for lease in (first, fourth, fifth):
            (vault / f"{lease}.json").write_text(json.dumps(receipt), encoding="utf-8")
        for lease in (first, second, third, fifth):
            (vault / lease).write_bytes(fixture)
        (vault / f"{third}.json").write_text('{"path":"../fixture"}', encoding="utf-8")
        (vault / "unrelated").write_bytes(fixture)
        with patch("all_os_openedr.response.verified_quarantine_file",
                   side_effect=[nullcontext(), ValueError("quarantine_digest_mismatch")]) as verify:
            page = quarantine_inventory(config, after="", limit=2)
            assert page == {"volume": volume, "next_after": second, "items": [
                {"id": first, "status": "held", **receipt}, {"id": second, "status": "receipt_missing"},
            ]}
            rest = quarantine_inventory(config, after=page["next_after"], limit=16)
            assert rest["next_after"] is None and rest["items"] == [
                {"id": third, "status": "receipt_unverified"}, {"id": fourth, "status": "receipt_only", **receipt},
                {"id": fifth, "status": "payload_unverified", **receipt},
            ]
            assert [args[2] for args, _ in verify.call_args_list] == [vault / first, vault / fifth]
with patch("all_os_openedr.response.owned_table", return_value=("c" * 32, True)), \
     patch("all_os_openedr.response.time.time_ns", return_value=approval["issued_ms"] * 1_000_000), \
     patch("all_os_openedr.response.nft") as firewall:
    try:
        apply(approval, ())
    except ValueError as error:
        assert str(error) == "wrong_active_lease"
    else:
        raise AssertionError("A release for another lease was accepted")
    firewall.assert_not_called()
primary = {"ip": "192.0.2.2", "port": 1514}
standby = {"ip": "2001:db8::2", "port": 2514}
peers = manager_peers({"peers": [primary, standby]})
assert tuple((str(address), port) for address, port in peers) == (("192.0.2.2", 1514), ("2001:db8::2", 2514))
assert manager_peers(primary) == peers[:1]
for invalid in (
    {"peers": []},
    {"peers": [{"ip": f"192.0.2.{i}", "port": 1514} for i in range(2, 7)]},
    {"peers": [primary], **primary},
    {"peers": [standby, {**standby, "ip": "2001:db8:0:0:0:0:0:2"}]},
    {"peers": [{**primary, "port": True}]},
    {"peers": [{**primary, "ip": "manager.example"}]},
    {"peers": [{**primary, "ip": "::ffff:192.0.2.2"}]},
    {"peers": [{**primary, "ip": "255.255.255.255"}]},
):
    try:
        manager_peers(invalid)
    except ValueError:
        pass
    else:
        raise AssertionError("An invalid isolation manager allowlist was accepted")
lease = "c" * 32
rules = isolation_rules(lease, peers, 15_000, False)
assert "input ip saddr 192.0.2.2 tcp sport 1514 ct state established ct direction reply accept" in rules
assert "output ip6 daddr 2001:db8::2 tcp dport 2514 ct direction original accept" in rules
assert "meta nfproto @lease counter drop" in rules
timed_elements = [{"elem": {"val": family, "expires": 30}} for family in ("ipv4", "ipv6")]
with (patch("all_os_openedr.response.isolation_table", return_value=(renewal["lease"], timed_elements)) as table,
      patch("all_os_openedr.response.time.time_ns", return_value=renewal["issued_ms"] * 1_000_000),
      patch("all_os_openedr.response.consume_approval") as consume,
      patch("all_os_openedr.response.nft") as firewall,
      patch("all_os_openedr.response.audit") as receipt):
    for table_state, request, expected in (
        ((None, []), renewal, "wrong_active_lease"),
        (("f" * 32, timed_elements), renewal, "wrong_active_lease"),
        ((renewal["lease"], []), renewal, "isolation_lease_not_active"),
        ((renewal["lease"], timed_elements[:1]), renewal, "isolation_lease_not_active"),
        ((renewal["lease"], timed_elements), {**renewal, "seconds": 30}, "renewal_does_not_extend"),
    ):
        table.return_value = table_state
        try:
            apply(request, peers)
        except ValueError as error:
            assert str(error) == expected
        else:
            raise AssertionError("An invalid isolation renewal was accepted")
    consume.assert_not_called()
    firewall.assert_not_called()
    receipt.assert_not_called()
    table.return_value = (renewal["lease"], timed_elements)
    apply(renewal, peers)
    consume.assert_called_once_with(renewal)
    firewall.assert_called_once_with(
        "-f", "-", script=("delete element inet all_os_openedr_response lease { ipv4, ipv6 }\n"
                           "add element inet all_os_openedr_response lease "
                           "{ ipv4 timeout 120000ms, ipv6 timeout 120000ms }\n"),
    )
    assert receipt.call_args_list == [call("authorized", renewal), call("renewed", renewal)]
with (patch("all_os_openedr.response.isolation_table", return_value=(renewal["lease"], timed_elements)),
      patch("all_os_openedr.response.time.time_ns",
            side_effect=[renewal["issued_ms"] * 1_000_000, (renewal["issued_ms"] + 100_000) * 1_000_000]),
      patch("all_os_openedr.response.time.monotonic_ns", return_value=1_000_000_000),
      patch("all_os_openedr.response.consume_approval"),
      patch("all_os_openedr.response.audit") as receipt,
      patch("all_os_openedr.response.nft") as firewall):
    try:
        apply(renewal, peers)
    except ValueError as error:
        assert str(error) == "renewal_does_not_extend"
    else:
        raise AssertionError("A clock adjustment let renewal shorten the lease")
    firewall.assert_not_called()
    receipt.assert_called_once_with("authorized", renewal)
other_lease = "d" * 32
with TemporaryDirectory() as directory, \
     patch("all_os_openedr.response.STATE", Path(directory)), \
     patch("all_os_openedr.response.private_directory"), \
     patch("all_os_openedr.response.os.umask"), \
     patch("all_os_openedr.response.owned_table", return_value=(lease, True)) as table, \
     patch("all_os_openedr.response.nft") as firewall, \
     patch("all_os_openedr.response.audit") as receipt:
    assert serve(True, expected_lease=other_lease) == 1
    firewall.assert_not_called()
    receipt.assert_called_once_with("rejected", {"action": "release", "lease": other_lease}, "wrong_active_lease")

    for expected in (lease, None):
        receipt.reset_mock()
        firewall.reset_mock()
        assert serve(True, expected_lease=expected) == 0
        firewall.assert_called_once_with("delete", "table", "inet", "all_os_openedr_response")
        receipt.assert_called_once_with("local_release", {"action": "release", "lease": lease},
                                       reason="active_lease_removed")

    table.return_value = (None, False)
    receipt.reset_mock()
    firewall.reset_mock()
    assert serve(True, expected_lease=lease) == 0
    firewall.assert_not_called()
    receipt.assert_called_once_with("local_release", {"action": "release", "lease": lease},
                                   reason="already_inactive")

with (TemporaryDirectory() as directory, patch("all_os_openedr.response.STATE", Path(directory)),
      patch("all_os_openedr.response.private_directory"), patch("all_os_openedr.response.os.umask"),
      patch("all_os_openedr.response.approval_from_wazuh") as remote,
      patch("all_os_openedr.response.load_config", return_value=("a" * 32, "001", peers, {})) as config,
      patch("all_os_openedr.response.owned_table", return_value=(lease, True)) as table,
      patch("all_os_openedr.response.nft") as firewall, patch("all_os_openedr.response.audit") as receipt,
      patch("builtins.print") as console):
    assert serve(False, local_isolate=80) == 1
    firewall.assert_not_called()
    assert receipt.call_args.args[-1] == "already_isolated"

    receipt.reset_mock()
    table.return_value = (lease, False)
    with patch("all_os_openedr.response.time.monotonic_ns", side_effect=(0, 2_000_000)):
        assert serve(False, local_isolate=80) == 0
    request = receipt.call_args.args[1]
    assert request["action"] == "local-isolate" and request["agent"] == "001" and request["seconds"] == 80
    assert request["lease"] != lease
    assert receipt.call_args_list == [call("local_authorized", request), call("local_isolated", request)]
    firewall.assert_called_once_with("-f", "-", script=isolation_rules(request["lease"], peers, 79_998, True))
    console.assert_called_with(request["lease"], flush=True)
    config.assert_called_with(check_enrollment=False)
    remote.assert_not_called()

    receipt.reset_mock()
    firewall.reset_mock()
    receipt.side_effect = OSError("cannot write audit")
    assert serve(False, local_isolate=80) == 1
    firewall.assert_not_called()

with patch("all_os_openedr.response.isolation_table") as table:
    for current, timers, state, remaining in (
        (None, [], "inactive", {}),
        (lease, [], "inactive", {}),
        (lease, timed_elements[:1], "degraded", {"ipv4": timed_elements[0]["elem"]["expires"]}),
        (lease, [{"elem": {"val": "ipv4", "expires": 0}}, timed_elements[1]], "active",
         {"ipv4": 0, "ipv6": timed_elements[1]["elem"]["expires"]}),
    ):
        table.return_value = current, timers
        assert local_isolation_status() == {"status": state, "lease": current, "remaining_seconds": remaining}

with (TemporaryDirectory() as directory, patch("all_os_openedr.response.STATE", Path(directory)),
      patch("all_os_openedr.response.private_directory"), patch("all_os_openedr.response.os.umask"),
      patch("all_os_openedr.response.approval_from_wazuh") as remote,
      patch("all_os_openedr.response.consume_approval") as replay, patch("all_os_openedr.response.load_config") as config,
      patch("all_os_openedr.response.isolation_table") as table, patch("all_os_openedr.response.nft") as firewall,
      patch("all_os_openedr.response.audit") as receipt):
    for current, timers, seconds, reason in (
        (other_lease, timed_elements, 120, "wrong_active_lease"),
        (lease, timed_elements[:1], 120, "isolation_lease_not_active"),
        (lease, [], 120, "isolation_lease_not_active"),
        (lease, timed_elements, 1, "renewal_does_not_extend"),
    ):
        table.return_value = current, timers
        assert serve(False, local_renew=(lease, seconds)) == 1
        firewall.assert_not_called()
        assert receipt.call_args.args[-1] == reason

    table.return_value = lease, timed_elements
    receipt.reset_mock()
    with (patch("all_os_openedr.response.time.time_ns", return_value=5_000_000_000),
          patch("all_os_openedr.response.time.monotonic_ns", return_value=10_000_000_000)):
        assert serve(False, local_renew=(lease, 120)) == 0
    request = {"action": "local-renew", "lease": lease, "seconds": 120, "issued_ms": 5000}
    assert receipt.call_args_list == [call("local_authorized", request), call("local_renewed", request)]
    firewall.assert_called_once()
    assert "120000ms" in firewall.call_args.kwargs["script"]
    assert "add rule" not in firewall.call_args.kwargs["script"]
    remote.assert_not_called()
    replay.assert_not_called()
    config.assert_not_called()

with (TemporaryDirectory() as directory, patch("all_os_openedr.response.STATE", Path(directory)),
      patch("all_os_openedr.response.private_directory"), patch("all_os_openedr.response.os.umask"),
      patch("all_os_openedr.response.approval_from_wazuh") as remote,
      patch("all_os_openedr.response.load_config") as config,
      patch("all_os_openedr.response.apply_file_response") as file_response):
    target = {field: quarantine_approval[field] for field in ("volume", "path", "sha256")}
    settings = {"filesystem": "/srv/managed", "uuid": target["volume"]}
    config.return_value = ("a" * 32, "001", peers, {"quarantine": settings})
    assert serve(False, local_quarantine=(target["volume"], target["path"], target["sha256"])) == 0
    request, applied_settings = file_response.call_args.args
    assert file_response.call_args.kwargs == {"local": True} and applied_settings == settings
    assert request == {**target, "action": "quarantine", "agent": "001", "lease": request["lease"]}
    assert re.fullmatch("[a-f0-9]{32}", request["lease"])
    assert serve(False, request["lease"]) == 0
    file_response.assert_called_with({"action": "restore", "agent": "001", "lease": request["lease"]},
                                    settings, local=True)
    config.assert_called_with(check_enrollment=False)
    remote.assert_not_called()

audit_feed = ElementTree.parse(integration / "audit-localfile.xml")
assert audit_feed.findtext("location") == "/var/log/audit/audit.log"
assert audit_feed.findtext("log_format") == "audit"
audit_rules = ElementTree.parse(integration / "110110-openedr-execution_rules.xml")
for rule_id, key in (
    (110110, "openedr-restricted-exec"),
    (110111, "openedr-session-exec"),
    (110118, "openedr-config-change"),
):
    rule = audit_rules.find(f"rule[@id='{rule_id}']")
    assert rule.findtext("if_sid") == "80700"
    assert rule.findtext("field[@name='audit.type']") == "^SYSCALL$"
    assert rule.findtext("field[@name='audit.success']") == "^yes$"
    assert rule.findtext("field[@name='audit.key']") == f"^{key}$"
    if rule_id == 110118:
        assert rule.find("options") is None
        assert rule.findtext("group") == "openedr_configuration_change,"
prevention = audit_rules.find("rule[@id='110112']")
assert prevention.findtext("if_sid") == "80700"
assert prevention.findtext("group") == "openedr_execution_prevention,"
file_protection = audit_rules.find("rule[@id='110113']")
assert file_protection.findtext("if_sid") == "80700"
assert file_protection.findtext("group") == "openedr_file_protection,"
file_rule = re.compile(file_protection.findtext("match"))
record = ('type=AVC msg=audit(1795708221.152:129): apparmor="DENIED" operation="open" '
          'class="file" profile="all-os-openedr-share" name="/srv/smb/archive/ledger"')
for mask in ("w", "a", "l", "c", "d", "wc"):
    assert file_rule.search(f'{record} denied_mask="{mask}"')
assert not file_rule.search(f'{record} denied_mask="r" type=SYSCALL denied_mask="w"')
assert not file_rule.search(record.replace('class="file"', 'class="net"') + ' denied_mask="w"')
ima_failure = (b'type=INTEGRITY_DATA msg=audit(1795728256.146:111): pid=852 uid=0 auid=1000 ses=3 '
               b'subj=unconfined op=appraise_data cause=missing-hash comm="python3" name="/srv/exec/sample" '
               b'dev="vdc" ino=15 res=0 errno=0')
ima_event = parse_ima_failure(ima_failure + b'\x1dUID="root" AUID="debian"', "host", "boot")
assert ima_event["openedr_ima_cause"] == "missing-hash"
assert ima_event["openedr_ima_auid"] == 1000 and ima_event["openedr_pid"] == 852
assert ima_event["openedr_executable_path"] == "/srv/exec/sample"
assert ima_event["openedr_event_id"] == parse_ima_failure(ima_failure, "host", "boot")["openedr_event_id"]
assert parse_ima_failure(ima_failure.replace(b"res=0", b"res=1"), "host", "boot") is None
assert parse_ima_failure(ima_failure.replace(b"op=appraise_data", b"op=collect_data"), "host", "boot") is None
denied_mapping = ima_failure.replace(b"op=appraise_data cause=missing-hash", b"op=collect_data cause=failed-mprotect")
assert parse_ima_failure(denied_mapping, "host", "boot")["openedr_ima_cause"] == "failed-mprotect"
assert parse_ima_failure(denied_mapping.replace(b"res=0", b"res=1"), "host", "boot") is None
ima_rule = ElementTree.parse(integration / "110100-openedr_rules.xml").find("rule[@id='110119']")
assert re.fullmatch(ima_rule.findtext("field[@name='openedr_event']"), ima_event["openedr_event"])
status = b'{"child-pid":456,"pid-namespace":789}\n{"exit-code":42}\n'
assert namespace_status(BytesIO(status), 42) == 456
assert namespace_status(BytesIO(status), 0) is None
assert namespace_status(BytesIO(status.splitlines()[0]), 42) is None
assert namespace_status(BytesIO(b'[]\n{"exit-code":42}\n'), 42) is None
assert sandbox_identity(status) == {"openedr_containment_pid": 456, "openedr_containment_pid_namespace": 789}
assert sandbox_identity(status.splitlines()[0]) is None
assert sandbox_identity(b'{"child-pid":true}\n') is None
assert sandbox_identity(b'{"child-pid":456,"pid-namespace":true}\n') == {"openedr_containment_pid": 456}
audit_started = threading.Event()
audit_release = threading.Event()
identity = {}


def stalled_audit(created):
    identity.update(created)
    audit_started.set()
    audit_release.wait(10)


with os.fdopen(os.memfd_create("openedr-verify-status", os.MFD_CLOEXEC), "rb") as status_file:
    fd = status_file.fileno()
    child = ("import json, os, sys, time; "
             "os.write(int(sys.argv[1]), (json.dumps({'child-pid': os.getpid()}) + chr(10)).encode()); "
             "time.sleep(30)")
    with ThreadPoolExecutor(max_workers=1) as executor:
        backend = executor.submit(run_backend, [sys.executable, "-c", child, str(fd)], (fd,), fd, 2, stalled_audit)
        try:
            assert audit_started.wait(4)
            pidfd = os.pidfd_open(identity["openedr_containment_pid"])
            try:
                assert select.select([pidfd], [], [], 4)[0], "A blocked audit write extended the sandbox deadline"
            finally:
                os.close(pidfd)
        finally:
            audit_release.set()
        try:
            backend.result(5)
        except subprocess.TimeoutExpired:
            pass
        else:
            raise AssertionError("The expired backend returned normal completion")

failed_identity = {}


def rejected_audit(created):
    failed_identity.update(created)
    raise AuditUnavailable


with os.fdopen(os.memfd_create("openedr-verify-status", os.MFD_CLOEXEC), "rb") as status_file:
    fd = status_file.fileno()
    try:
        run_backend([sys.executable, "-c", child, str(fd)], (fd,), fd, 8, rejected_audit)
    except AuditUnavailable:
        assert not Path(f"/proc/{failed_identity['openedr_containment_pid']}").exists()
    else:
        raise AssertionError("The backend continued after the sandbox creation audit write failed")
with os.fdopen(os.memfd_create("openedr-verify-status", os.MFD_CLOEXEC), "rb") as status_file:
    fd = status_file.fileno()
    try:
        run_backend([sys.executable, "-c", child.rsplit(";", 1)[0], str(fd)], (fd,), fd, 8, rejected_audit)
    except AuditUnavailable:
        pass
    else:
        raise AssertionError("The backend accepted an exit before the failed audit callback finished")

gated_child = (
    "import json, os, socket, sys; from pathlib import Path; "
    "child = os.fork(); "
    "sys.exit(os.waitstatus_to_exitcode(os.waitpid(child, 0)[1])) if child else None; "
    "os.write(int(sys.argv[1]), (json.dumps({'child-pid': os.getpid()}) + '\\n').encode()); "
    "gate = socket.socket(fileno=int(sys.argv[2])); gate.settimeout(8); "
    "assert gate.recv(1) == b'\\x01'; Path(sys.argv[3]).touch()"
)
with TemporaryDirectory() as directory:
    for outcome in ("approve", "reject", "monitor_exit", "catalog_changed", "catalog_unavailable", "local_blocks_changed"):
        marker = Path(directory) / outcome
        auditing = threading.Event()
        finish_audit = threading.Event()
        creation = {}

        def write_startup_audit(identity):
            creation.update(identity)
            auditing.set()
            assert finish_audit.wait(5)
            if outcome == "reject":
                raise AuditUnavailable

        def check_startup():
            assert finish_audit.is_set()
            digest = {"catalog_changed": "replaced", "catalog_unavailable": None}.get(outcome, "admitted")
            local_id = "new-local-blocks" if outcome == "local_blocks_changed" else None
            with patch("all_os_openedr.containment.read_launch_catalog", return_value=(digest, {})), \
                    patch("all_os_openedr.containment.read_local_blocks", return_value=(local_id, set())):
                verify_startup_catalog("/etc/fixture-verdicts.json", "admitted", target="test-endpoint")

        release, gate = socket.socketpair(socket.AF_UNIX, socket.SOCK_DGRAM)
        with release, gate, os.fdopen(os.memfd_create("openedr-gate-status", os.MFD_CLOEXEC), "rb") as status_file:
            fd, gate_fd = status_file.fileno(), gate.fileno()
            command = [sys.executable, "-c", gated_child, str(fd), str(gate_fd), str(marker)]
            with ThreadPoolExecutor(max_workers=1) as executor:
                result = executor.submit(run_backend, command, (fd, gate_fd), fd, 8, write_startup_audit,
                                         startup_gate=release, check_startup=check_startup)
                try:
                    assert auditing.wait(4)
                    assert not marker.exists() and not result.done()
                    if outcome == "monitor_exit":
                        child_fd = os.pidfd_open(creation["openedr_containment_pid"])
                        try:
                            os.kill(creation["openedr_containment_monitor_pid"], signal.SIGKILL)
                            assert select.select([child_fd], [], [], 3)[0], "The gated child outlived its monitor"
                            assert not marker.exists()
                        finally:
                            os.close(child_fd)
                finally:
                    finish_audit.set()
                if outcome == "reject":
                    try:
                        result.result(5)
                    except AuditUnavailable:
                        assert not marker.exists()
                        assert not Path(f"/proc/{creation['openedr_containment_pid']}").exists()
                    else:
                        raise AssertionError("A rejected audit write released the executable")
                elif outcome == "monitor_exit":
                    assert result.result(5) == -signal.SIGKILL and not marker.exists()
                elif outcome.startswith(("catalog_", "local_blocks_")):
                    try:
                        result.result(5)
                    except LaunchAuthorizationRejected as error:
                        assert str(error) == outcome and not marker.exists()
                        assert not Path(f"/proc/{creation['openedr_containment_pid']}").exists()
                    else:
                        raise AssertionError("The application ran without the admitted catalog")
                else:
                    assert result.result(5) == 0 and marker.is_file()

launch_id = "a" * 32
assert CONTAINMENT_ROUTE.fullmatch("/v1/containment/" + launch_id)
assert CONTAINMENT_ROUTE.fullmatch("/v1/containment/" + launch_id + "?id=other") is None
with TemporaryDirectory() as directory, ThreadingHTTPServer(("127.0.0.1", 0), Manager) as manager:
    root = Path(directory)
    manager.token_path = root / "token"
    manager.index = SimpleNamespace(search=Mock(return_value=[]))
    old, new = b"a" * 32, b"b" * 32

    def rotate(contents):
        pending = root / "next-token"
        pending.write_bytes(contents)
        pending.replace(manager.token_path)

    def response(path, token=None):
        connection = HTTPConnection("127.0.0.1", manager.server_port, timeout=3)
        try:
            headers = {"Authorization": "Bearer " + token.decode("ascii")} if token else {}
            connection.request("GET", path, headers=headers)
            reply = connection.getresponse()
            reply.read()
            return reply.status
        finally:
            connection.close()

    rotate(old + b"\n")
    runner = threading.Thread(target=manager.serve_forever)
    runner.start()
    try:
        assert response("/v1/events", old) == 200 and response("/v1/events", new) == 401
        rotate(old + b"\n" + new + b"\n")
        assert response("/v1/events", old) == response("/v1/events", new) == response("/readyz") == 200
        rotate(new + b"\n")
        assert response("/v1/events", old) == 401 and response("/v1/events", new) == 200
        for invalid in (b"short", new + b"\n" + new, new + b"\n" + old + b"\n" + b"c" * 32):
            rotate(invalid)
            assert response("/healthz") == 200
            assert response("/readyz") == response("/v1/events", new) == 503
        rotate(old + b"\n" + new)
        assert response("/readyz") == response("/v1/events", old) == response("/v1/events", new) == 200
    finally:
        manager.shutdown()
        runner.join(timeout=4)

with TemporaryDirectory() as directory:
    launches = Path(directory) / "launches.jsonl"
    activity = Path(directory) / "events.jsonl"
    identity = {"openedr_source": "all-os-openedr", "openedr_host": "local-endpoint",
                "openedr_boot_id": str(uuid.uuid4()), "openedr_uid": 999, "openedr_containment_audit_session": 7}
    launch = {**identity, "openedr_containment_launch_id": launch_id, "openedr_requester_uid": 1000}
    creation = {**launch, "openedr_event": "executable.sandbox_created"}
    decision = {**launch, "openedr_event": "executable.launch_decision", "openedr_containment_decision": "isolated"}
    operation = {**identity, "openedr_event": "executable.sandbox_activity", "openedr_pid": 40,
                 "openedr_containment_activity_result": "failed", "private_path": "/private/canary"}
    launches.with_suffix(".jsonl.1").write_text(json.dumps(creation) + "\n")
    launches.write_text(json.dumps(decision) + "\n")
    activity.with_suffix(".jsonl.2").write_text(json.dumps(operation) + "\n")
    activity.write_text("\n".join(json.dumps(event) for event in (
        {**operation, "openedr_boot_id": str(uuid.uuid4())},
        {**operation, "openedr_containment_audit_session": 8},
        {**operation, "openedr_uid": 1000},
        {**operation, "openedr_containment_activity_result": "limit_reached"},
    )) + "\n{incomplete")
    for segment in Path(directory).iterdir():
        segment.chmod(0o600)
    with patch.object(containment_lookup, "trusted", side_effect=lambda metadata, owner: not metadata.st_mode & 0o022):
        report = containment_lookup.lookup(launch_id, launches, activity)
        assert report["status"] == "observed" and report["partial"] and report["truncated"]
        assert report["launch"][1]["openedr_requester_uid"] == 1000
        export_denial = {**decision, "openedr_event": "executable.export_denied",
                         "openedr_containment_decision": "blocked", "openedr_containment_reason": "launch_policy_changed"}
        launches.write_text(json.dumps(decision) + "\n" + json.dumps(export_denial) + "\n")
        report = containment_lookup.lookup(launch_id, launches, activity)
        assert report["status"] == "observed" and report["launch"][-1] == export_denial
        assert report["launch"][1]["openedr_containment_decision"] == "isolated"
        assert len(report["activity"]) == 1 and "private_path" not in report["activity"][0]
        activity.write_text("malformed record\n[]\n")
        report = containment_lookup.lookup(launch_id, launches, activity)
        assert report["status"] == "observed" and report["partial"] and len(report["activity"]) == 1
        assert containment_lookup.lookup("f" * 32, launches, activity)["status"] == "launch_unavailable"
        launches.write_text(json.dumps(creation) + "\n")
        assert containment_lookup.lookup(launch_id, launches, activity)["status"] == "ambiguous_launch"
        launches.write_text(json.dumps(decision) + "\n")
        activity.unlink()
        activity.symlink_to(launches)
        try:
            containment_lookup.lookup(launch_id, launches, activity)
            raise AssertionError("Followed a symbolic link in the audit log")
        except OSError as error:
            assert error.errno == errno.ELOOP
with TemporaryDirectory() as directory:
    launch_log = Path(directory) / "launches.jsonl"
    activity_log = Path(directory) / "events.jsonl"
    timestamp = "2026-12-26T10:15:00.120+00:00"
    created_id, decision_id, activity_id = "1" * 32, "2" * 32, "3" * 64

    def json_line(event, event_id, **fields):
        return json.dumps({**event, "openedr_event_id": event_id, "openedr_observed_at": timestamp,
                           **fields}).encode() + b"\n"

    created_line = json_line(creation, created_id)
    decision_line = json_line(decision, decision_id)
    activity_event = {key: value for key, value in operation.items() if key != "private_path"}
    activity_line = json_line(activity_event, activity_id)
    other_boot = json_line(activity_event, activity_id, openedr_boot_id=str(uuid.uuid4()))
    other_uid = json_line(activity_event, activity_id, openedr_uid=1000)
    other_launch = json_line(decision, decision_id, openedr_containment_launch_id="b" * 32)
    launch_log.with_suffix(".jsonl.1").write_bytes(created_line)
    launch_log.write_bytes(decision_line + other_launch)
    activity_log.with_suffix(".jsonl.2").write_bytes(activity_line)
    activity_log.write_bytes(other_boot + other_uid)
    with patch.object(containment_lookup, "trusted", side_effect=lambda metadata, owner: not metadata.st_mode & 0o022):
        def replay(*event_ids):
            return containment_lookup.replay_records(launch_id, event_ids, launch_log, activity_log)

        def refused(*event_ids):
            try:
                replay(*event_ids)
            except ValueError:
                return
            raise AssertionError("Exported an incomplete or ambiguous selection")

        assert replay(activity_id, decision_id, created_id) == activity_line + decision_line + created_line
        refused(created_id, "0" * 32)
        refused(created_id, created_id)
        activity_log.write_bytes(activity_line)
        refused(created_id, activity_id)
        activity_log.write_bytes(b"{incomplete")
        assert replay(created_id) == created_line
        refused(created_id, activity_id)
        launch_log.write_bytes(decision_line + b"{incomplete")
        refused(created_id)

        started, stopped = AUDIT_BOUNDARIES
        stop_id, restart_id, unrelated_id, loss_id = (digit * 64 for digit in "4567")
        closed = json_line(decision, decision_id, openedr_kernel_monotonic_ns=200)
        launch_log.with_suffix(".jsonl.1").write_bytes(
            json_line(creation, created_id, openedr_containment_fork_after_ns=100))
        launch_log.write_bytes(closed)
        boundary = {**identity, "openedr_event": stopped, "openedr_kernel_monotonic_ns": 140}
        del boundary["openedr_containment_audit_session"]
        stop_line = json_line(boundary, stop_id)
        restart_line = json_line(boundary, restart_id, openedr_event=started, openedr_kernel_monotonic_ns=180)
        loss_line = json_line(boundary, loss_id, openedr_event=AUDIT_LOST,
                              openedr_kernel_monotonic_ns=240, **{AUDIT_LOSS_START: 90})
        activity_log.with_suffix(".jsonl.2").write_bytes(activity_line + stop_line + restart_line + loss_line)
        for start, report_stamp in ((201, 240), (20, 99), (180, 170), (0, 150)):
            activity_log.write_bytes(json_line(boundary, unrelated_id, openedr_event=AUDIT_LOST,
                                               openedr_kernel_monotonic_ns=report_stamp,
                                               **{AUDIT_LOSS_START: start}))
            refused(loss_id, unrelated_id)
        for changed in (
            {"openedr_kernel_monotonic_ns": 99}, {"openedr_kernel_monotonic_ns": 201},
            {"openedr_host": "other"}, {"openedr_boot_id": str(uuid.uuid4())}, {"openedr_uid": 1000},
        ):
            activity_log.write_bytes(json_line(boundary, unrelated_id, **changed))
            refused(stop_id, unrelated_id)
        assert replay(restart_id, activity_id, loss_id, stop_id, decision_id) == (
            restart_line + activity_line + loss_line + stop_line + closed)
        report = containment_lookup.lookup(launch_id, launch_log, activity_log)
        assert report["coverage_event_ids"] == [stop_id, restart_id, loss_id] and report["coverage_interrupted"]
        activity_log.write_bytes(stop_line)
        refused(stop_id)
        activity_log.write_bytes(b"")
        for decision_bytes in (b"", decision_line):
            launch_log.write_bytes(decision_bytes)
            refused(stop_id)
            assert replay(activity_id) == activity_line

assert PROCESSES_ROUTE.fullmatch("/v1/containment/" + launch_id + "/processes")
assert ACTIVITY_ROUTE.fullmatch("/v1/containment/" + launch_id + "/activity")
creation = {
    "openedr_source": "all-os-openedr", "openedr_event": "executable.sandbox_created",
    "openedr_containment_launch_id": launch_id, "openedr_uid": 999, "openedr_requester_uid": 1000,
    "openedr_executable_path": "/path-that-must-stay-out-of-the-api",
}
standalone = {
    "openedr_source": "all-os-openedr", "openedr_event": "executable.launch_decision",
    "openedr_containment_launch_id": launch_id, "openedr_uid": "1001",
    "openedr_executable_path": "/standalone-path-that-must-stay-out-of-the-api",
}
other_launch = {**creation, "openedr_containment_launch_id": "b" * 32}
other_event = {**creation, "openedr_event": "process.exec"}
index = Index.__new__(Index)
index.base, index.authorization = "https://index.invalid/openedr-alerts-v1-*", "Basic fixture"
index.client = SimpleNamespace(open=lambda *_args, **_kwargs: None)
complete_search = {"timed_out": False, "_shards": {"total": 1, "failed": 0}}
for status in (
    {"timed_out": False, "_shards": {"total": 0, "failed": 0}},
    {"timed_out": False, "_shards": {"total": 2, "failed": 1}},
    {"timed_out": True, "_shards": {"total": 1, "failed": 0}},
):
    with patch.object(index.client, "open", return_value=BytesIO(json.dumps(status).encode())):
        try:
            index.search_response({"size": 0})
        except ValueError:
            pass
        else:
            raise AssertionError("Accepted an incomplete index search")
for event in (creation, standalone):
    payload = {**complete_search, "hits": {"hits": [
        {"_source": {"data": row}} for row in (event, other_launch, other_event)]}}
    with patch.object(index.client, "open", return_value=BytesIO(json.dumps(payload).encode())) as open_search:
        matches = index.search(4, launch_id=launch_id)
        assert matches == [{key: value for key, value in event.items() if key != "openedr_executable_path"}]
        index_request = open_search.call_args.args[0]
        assert index_request.full_url.endswith("_search?allow_no_indices=false&allow_partial_search_results=false")
        request = json.loads(index_request.data)
        assert request["size"] == 4
        assert {"term": {"data.openedr_containment_launch_id": launch_id}} in request["query"]["bool"]["filter"]
        assert "data.openedr_uid" in request["_source"]
        assert "data.openedr_requester_uid" in request["_source"]
        assert "data.openedr_executable_path" not in request["_source"]

boot = "4c6a4a9e-2e2a-484c-886d-ece33cf527b0"
stream = "b" * 32
endpoint = {"openedr_host": "endpoint", "openedr_boot_id": boot}
root_id, child_id, grandchild_id = (x * 64 for x in ("a", "c", "d"))
anchor = {**creation, **endpoint, "openedr_containment_pid": "301", "openedr_containment_monitor_pid": "300",
          "openedr_containment_fork_after_ns": "1000000.000000",
          "openedr_containment_fork_before_ns": "1100000.000000"}
root = {**endpoint, "openedr_event": "process.fork", "openedr_pid": "301", "openedr_parent_pid": "300",
        "openedr_process_id": root_id, "openedr_stream_id": stream, "openedr_kernel_monotonic_ns": "1050000.000000"}
child = {**root, "openedr_pid": "302", "openedr_process_id": child_id, "openedr_parent_process_id": root_id}
grandchild = {**child, "openedr_pid": "303", "openedr_process_id": grandchild_id,
              "openedr_parent_process_id": child_id, "openedr_executable_path": "/omit-from-tree"}
exited = {**grandchild, "openedr_event": "process.task_exit", "openedr_wait_status": 0}


def hit(data, agent="001"):
    return {"agent": {"id": agent}, "data": data}


with patch.object(index, "execute", side_effect=[
    [hit(anchor)], [hit(root)], [hit(child)], [hit(grandchild)], [], [hit(exited)],
]) as search:
    tree = containment_process_tree(index, launch_id)
    assert tree["status"] == "observed" and tree["root_process_id"] == root_id and not tree["truncated"]
    assert [node["openedr_process_id"] for node in tree["processes"]] == [root_id, child_id, grandchild_id]
    assert all("openedr_executable_path" not in row for row in (*tree["processes"], *tree["events"]))
    root_filters = search.call_args_list[1].args[0]["query"]["bool"]["filter"]
    assert {"term": {"agent.id": "001"}} in root_filters
    assert {"term": {"data.openedr_boot_id": boot}} in root_filters
    assert {"range": {"data.openedr_kernel_monotonic_ns": {"gte": 1000000, "lte": 1100000}}} in root_filters
    descendant_filters = search.call_args_list[3].args[0]["query"]["bool"]["filter"]
    assert {"terms": {"data.openedr_parent_process_id": [child_id]}} in descendant_filters
    assert {"term": {"data.openedr_stream_id": stream}} in descendant_filters
with patch.object(index, "execute", side_effect=[[hit(anchor)], [hit(root, agent="002")]]):
    assert containment_process_tree(index, launch_id)["status"] == "root_unavailable"
with patch.object(index, "execute", side_effect=[[hit(anchor)], [hit(root), hit(root)]]):
    assert containment_process_tree(index, launch_id)["status"] == "ambiguous_root"

local_anchor = {**anchor, "openedr_containment_pid": 301, "openedr_containment_monitor_pid": 300,
                "openedr_containment_fork_after_ns": 1000000, "openedr_containment_fork_before_ns": 1100000}
local_events = [
    {**row, "openedr_pid": int(row["openedr_pid"]), "openedr_parent_pid": int(row["openedr_parent_pid"]),
     "openedr_kernel_monotonic_ns": 1050000, "openedr_thread_group_leader": True}
    for row in (root, child, grandchild, exited)
]
foreign = {**local_events[1], "openedr_stream_id": "f" * 32, "openedr_process_id": "f" * 64}
gap = {**endpoint, "openedr_stream_id": stream, "openedr_event": "process.stream_gap"}
with patch.object(containment_lookup, "retained_records", side_effect=[
    ([local_anchor], False), ([*local_events, foreign, gap], False),
]):
    local_tree = containment_lookup.lookup_processes(launch_id)
    assert local_tree["status"] == "observed" and local_tree["partial"] and not local_tree["truncated"]
    assert [node["openedr_process_id"] for node in local_tree["processes"]] == [root_id, child_id, grandchild_id]
    assert len(local_tree["events"]) == 1 and "openedr_executable_path" not in local_tree["events"][0]

older = {**local_events[0], "openedr_kernel_monotonic_ns": 999999}
retained_lifecycles = [*local_events, *([older] * 8)]  # Delivery order can differ from kernel order.


def bounded_lifecycles(_path, matches, limit, **_kwargs):
    selected = [row for row in retained_lifecycles if matches(row)]
    return selected[-limit:], len(selected) > limit


with patch.object(containment_lookup, "retained_records", side_effect=bounded_lifecycles), \
        patch.object(containment_lookup, "LIFECYCLE_LIMIT", 5):
    scoped = containment_lookup.launch_processes(launch_id, [local_anchor], False, containment_lookup.LIFECYCLE_LOG)
    assert scoped["status"] == "observed" and not scoped["partial"] and len(scoped["processes"]) == 3
    retained_lifecycles.append({**gap, "openedr_kernel_monotonic_ns": 999998})
    with_gap = containment_lookup.launch_processes(launch_id, [local_anchor], False, containment_lookup.LIFECYCLE_LOG)
    assert with_gap["status"] == "observed" and with_gap["partial"] and len(with_gap["processes"]) == 3

with TemporaryDirectory() as directory:
    scope = "endpoint", boot, 1000000
    old_record = {**older, "openedr_source": "all-os-openedr"}
    new_record = {**local_events[0], "openedr_source": "all-os-openedr"}
    gap_record = {**gap, "openedr_source": "all-os-openedr"}
    limit = max(len(json.dumps(row, separators=(",", ":"))) + 1 for row in (old_record, new_record, gap_record))
    for mode in ("bounded", "gap", "previous_writer", "changed"):
        output = Path(directory) / mode
        sink = RotatingJsonLines(output, lifecycle=True)
        sink.MAX_BYTES = limit
        first = gap_record if mode == "gap" else old_record
        sink.write([first])
        if mode == "previous_writer":
            sink = RotatingJsonLines(output, lifecycle=True)
            sink.MAX_BYTES = limit
        sink.write([new_record])
        if mode == "changed":
            with output.with_name(output.name + ".1").open("ab") as segment:
                segment.write(b"{broken}\n")
        with patch.object(containment_lookup, "trusted", side_effect=lambda metadata, owner: not metadata.st_mode & 0o022):
            found, partial = containment_lookup.retained_records(output, lambda event: True, 8, lifecycle=scope)
            expected = [new_record] if mode == "bounded" else [first, new_record]
            assert found == expected and partial == (mode == "changed")
            unfiltered, _ = containment_lookup.retained_records(output, lambda event: True, 8, raw=True)
            assert [row for row, _ in unfiltered] == [first, new_record]

live_anchor = public_fields({**local_anchor, "openedr_event_id": "8" * 32,
                             "openedr_containment_audit_session": 17}, LIVE_ANCHOR_FIELDS)
with patch.object(containment_lookup, "read_control_record", return_value=live_anchor):
    assert containment_lookup.read_live_anchor(launch_id) == live_anchor
    try:
        containment_lookup.read_live_anchor("f" * 32)
    except ValueError:
        pass
    else:
        raise AssertionError("Accepted a live anchor for a different launch")
live_activity = {**endpoint, "openedr_source": "all-os-openedr", "openedr_event": "executable.sandbox_activity",
                 "openedr_uid": 999, "openedr_pid": 302, "openedr_containment_audit_session": 17,
                 "openedr_containment_activity_file_access": "write", "openedr_containment_activity_result": "failed"}


def live_records(path, matches, limit, **_kwargs):
    if path == containment_lookup.LIFECYCLE_LOG:
        return [event for event in local_events if matches(event)][:limit], False
    foreign_activity = {**live_activity, "openedr_containment_audit_session": 18}
    return [event for event in (live_activity, foreign_activity) if matches(event)][:limit], False


with patch.object(containment_lookup, "retained_records", side_effect=live_records), \
        patch.object(containment_lookup, "read_launches", return_value=([], False)) as launches:
    restored = containment_lookup.lookup_timeline(launch_id, live_anchor=live_anchor)
    assert restored["anchor_source"] == "live_broker" and restored["partial"] and restored["audit_status"] == "observed"
    assert restored["process_tree_status"] == "observed" and restored["root_process_id"] == root_id
    assert sum(row["openedr_event"] == "executable.sandbox_activity" for row in restored["timeline"]) == 1
    assert restored["launch"][0]["openedr_event_id"] == live_anchor["openedr_event_id"]
    assert "openedr_executable_path" not in restored["launch"][0]
    launches.return_value = ([live_anchor], False)
    retained = containment_lookup.lookup_timeline(launch_id, live_anchor=live_anchor)
    assert retained["anchor_source"] == "retained" and not retained["partial"]
    launches.return_value = ([{**live_anchor, "openedr_containment_audit_session": 18}], False)
    refused = containment_lookup.lookup_timeline(launch_id, live_anchor=live_anchor)
    assert refused["status"] == "ambiguous_launch" and not refused["timeline"]

final_decision = {**live_anchor, "openedr_event": "executable.launch_decision", "openedr_event_id": launch_id,
                  "openedr_uid": 999, "openedr_containment_decision": "isolated"}
with patch.object(containment_lookup, "retained_records", side_effect=live_records), \
        patch.object(containment_lookup, "read_launches", return_value=([final_decision], False)) as launches:
    ended = containment_lookup.lookup_timeline(launch_id)
    assert ended["anchor_source"] == "retained_decision" and ended["partial"] and ended["audit_status"] == "observed"
    assert ended["process_tree_status"] == "observed" and ended["root_process_id"] == root_id
    assert [row["openedr_event"] for row in ended["launch"]] == ["executable.launch_decision"]
    assert containment_lookup.lookup_processes(launch_id)["anchor_source"] == "retained_decision"
    assert sum(row["openedr_event"] == "executable.sandbox_activity" for row in ended["timeline"]) == 1
    launches.return_value = ([{**final_decision, "openedr_containment_decision": "blocked"}], False)
    assert containment_lookup.lookup_timeline(launch_id)["status"] == "no_sandbox_observed"
    launches.return_value = ([final_decision, final_decision], False)
    assert containment_lookup.lookup_timeline(launch_id)["status"] == "ambiguous_launch"

boundary = {**endpoint, "openedr_source": "all-os-openedr", "openedr_uid": 999,
            "openedr_event": AUDIT_BOUNDARIES[1], "openedr_kernel_monotonic_ns": 1500000}
finished = {**final_decision, "openedr_kernel_monotonic_ns": 2000000}
for marker, interrupted in (
    (boundary, True),
    ({**boundary, "openedr_event": AUDIT_BOUNDARIES[0]}, True),
    ({**boundary, "openedr_kernel_monotonic_ns": 999999}, False),
    ({**boundary, "openedr_kernel_monotonic_ns": 2000001}, False),
    ({**boundary, "openedr_uid": 998}, False),
    ({**boundary, "openedr_host": "different"}, False),
    ({**boundary, "openedr_boot_id": "different"}, False),
):
    def records_with_boundary(path, matches, limit, **kwargs):
        records, partial = live_records(path, matches, limit, **kwargs)
        if path != containment_lookup.LIFECYCLE_LOG:
            assert not matches(marker)
        return records, partial

    with patch.object(containment_lookup, "retained_records", side_effect=records_with_boundary), \
            patch.object(containment_lookup, "read_launches", return_value=([live_anchor, finished], False)):
        audited = containment_lookup.lookup(launch_id)
        timeline = containment_lookup.lookup_timeline(launch_id)
        assert audited["status"] == "observed" and len(audited["activity"]) == 1
        assert audited.get("coverage_interrupted", False) == audited["partial"] == interrupted
        assert timeline.get("coverage_interrupted", False) == interrupted

activity_id = "e" * 64
replayed_activity = {**live_activity, "openedr_event_id": activity_id}
activity_line = (json.dumps(replayed_activity) + "\n").encode()
with patch.object(containment_lookup, "read_launches", return_value=([(final_decision, b"decision\n")], False)), \
        patch.object(containment_lookup, "retained_records", return_value=([(replayed_activity, activity_line)], False)):
    assert containment_lookup.replay_records(launch_id, [activity_id]) == activity_line

old_lifetime, new_lifetime = "a" * 64, "b" * 64
birth = {"openedr_event": "process.fork", "openedr_pid": 71}
tree = {"processes": [
    {**birth, "openedr_process_id": old_lifetime, "openedr_kernel_monotonic_ns": 10},
    {**birth, "openedr_process_id": new_lifetime, "openedr_kernel_monotonic_ns": 40},
], "events": [
    {**birth, "openedr_event": "process.task_exit", "openedr_process_id": old_lifetime, "openedr_kernel_monotonic_ns": 20},
    {**birth, "openedr_event": "process.task_exit", "openedr_process_id": new_lifetime, "openedr_kernel_monotonic_ns": 50},
]}
activity = [{"openedr_event": "executable.sandbox_activity", "openedr_pid": 71, "openedr_kernel_monotonic_ns": stamp}
            for stamp in (47, 15, 28)]
timeline, unattributed = containment_lookup.timeline_events(tree, activity)
assert unattributed == 1
assert [row["openedr_kernel_monotonic_ns"] for row in timeline] == [10, 15, 20, 28, 40, 47, 50]
assert [row.get("openedr_process_id") for row in timeline if row["openedr_event"] == "executable.sandbox_activity"] == [
    old_lifetime, None, new_lifetime,
]
tree["events"][0]["openedr_kernel_monotonic_ns"] = 48
timeline, unattributed = containment_lookup.timeline_events(tree, activity)
assert unattributed == 1 and "openedr_process_id" not in next(row for row in timeline if row["openedr_kernel_monotonic_ns"] == 47)

parent_id, child_id = "c" * 64, "d" * 64
child_fork = {**birth, "openedr_pid": 72, "openedr_process_id": child_id,
              "openedr_parent_pid": 71, "openedr_parent_process_id": parent_id,
              "openedr_kernel_monotonic_ns": 30}
parent_exec = {**birth, "openedr_event": "process.exec", "openedr_process_id": parent_id,
               "openedr_kernel_monotonic_ns": 15}
launch_activity = [{**activity[0], "openedr_kernel_monotonic_ns": stamp} for stamp in (24, 35)]
for fork, extra_events, expected in (
    (child_fork, [], [parent_id, None]),
    ({**child_fork, "openedr_parent_pid": 73}, [], [None, None]),
    ({**child_fork, "openedr_parent_process_id": old_lifetime}, [], [None, None]),
    (child_fork, [{**parent_exec, "openedr_event": "process.task_exit", "openedr_thread_group_leader": True,
                   "openedr_kernel_monotonic_ns": 20}], [None, None]),
):
    live_tree = {"processes": [
        {**birth, "openedr_process_id": parent_id, "openedr_kernel_monotonic_ns": 10}, fork,
    ], "events": [parent_exec, *extra_events]}
    timeline, unattributed = containment_lookup.timeline_events(live_tree, launch_activity)
    assert [row.get("openedr_process_id") for row in timeline
            if row["openedr_event"] == "executable.sandbox_activity"] == expected
    assert unattributed == expected.count(None)

network = parse_sandbox_activity(b"17 302 1065000 41 -1\n", "endpoint", boot, 999)
assert network["openedr_containment_activity_class"] == "network"
assert network["openedr_containment_activity_result"] == "failed"
assert network["openedr_containment_activity_errno"] == 1
assert network["openedr_containment_audit_session"] == 17
family_field = "openedr_containment_activity_socket_family"
assert family_field not in network
for probe, family, code in ((b"41", "ipv4", b"2"), (b"41", "ipv6", b"3"), (b"53", "unix", b"1")):
    observed = parse_sandbox_activity(b"17 302 1065000 %s 0 %s\n" % (probe, code), "endpoint", boot, 999)
    assert observed[family_field] == family and observed["openedr_containment_activity_class"] == "network"
assert family_field not in parse_sandbox_activity(b"17 302 1065000 53 -1 0\n", "endpoint", boot, 999)
for probe, operation in ((b"101", "ptrace"), (b"310", "process_vm_readv"), (b"311", "process_vm_writev")):
    denied_access = parse_sandbox_activity(b"17 302 1065000 %s -1 0\n" % probe, "endpoint", boot, 999)
    assert denied_access["openedr_containment_activity_class"] == "process"
    assert denied_access["openedr_containment_activity_operation"] == operation
    assert denied_access["openedr_containment_activity_result"] == "failed"
    assert denied_access["openedr_containment_activity_errno"] == 1
    permitted_access = parse_sandbox_activity(b"17 302 1065000 %s 0 0\n" % probe, "endpoint", boot, 999)
    assert permitted_access["openedr_containment_activity_result"] == "succeeded"
    assert "openedr_containment_activity_errno" not in permitted_access
    assert "openedr_containment_activity_file_access" not in permitted_access and family_field not in permitted_access
    assert parse_sandbox_activity(b"17 302 1065000 %s 7 0\n" % probe, "endpoint", boot, 999) is None
    assert parse_sandbox_activity(b"17 302 1065000 %s -1 2\n" % probe, "endpoint", boot, 999) is None
opened = parse_sandbox_activity(b"17 302 1067000 257 3\n", "endpoint", boot, 999)
assert opened["openedr_containment_activity_class"] == "file"
assert opened["openedr_containment_activity_result"] == "succeeded"
assert "openedr_containment_activity_errno" not in opened
access_field = "openedr_containment_activity_file_access"
assert access_field not in opened
for probe, outcome, code, expected in (
    (b"2", b"3", b"1", "read_only"),
    (b"257", b"-2", b"2", "write"),
    (b"85", b"4", b"2", "write"),
    (b"257", b"3", b"3", "path_only"),
    (b"257", b"3", b"0", None),
    (b"437", b"-2", b"0", None),
    (b"437", b"3", b"1", "read_only"),
    (b"437", b"-2", b"2", "write"),
    (b"437", b"3", b"3", "path_only"),
    (b"41", b"3", b"0", None),
):
    access_record = parse_sandbox_activity(b"17 302 1067000 %s %s %s\n" % (probe, outcome, code), "endpoint", boot, 999)
    assert access_record.get(access_field) == expected
write_attempt = parse_sandbox_activity(b"17 302 1067000 257 -2 2\n", "endpoint", boot, 999)
assert write_attempt["openedr_containment_activity_errno"] == 2
assert parse_sandbox_activity(b"17 302 1067000 257 -2 4\n", "endpoint", boot, 999) is None
for probe, operation in (
    (76, "truncate"), (77, "ftruncate"), (82, "rename"), (83, "mkdir"), (84, "rmdir"),
    (86, "link"), (87, "unlink"), (88, "symlink"), (90, "chmod"), (91, "fchmod"), (132, "utime"),
    (188, "setxattr"), (189, "lsetxattr"), (190, "fsetxattr"),
    (197, "removexattr"), (198, "lremovexattr"), (199, "fremovexattr"),
    (235, "utimes"), (258, "mkdirat"), (261, "futimesat"), (263, "unlinkat"), (264, "renameat"),
    (265, "linkat"), (266, "symlinkat"), (268, "fchmodat"), (280, "utimensat"), (285, "fallocate"),
    (316, "renameat2"), (452, "fchmodat2"),
):
    for outcome in (0, -2):
        mutation = parse_sandbox_activity(b"17 302 1068000 %d %d 0\n" % (probe, outcome), "endpoint", boot, 999)
        assert mutation["openedr_containment_activity_operation"] == operation
        assert mutation["openedr_containment_activity_class"] == "file"
        assert mutation[access_field] == "write"
        assert mutation["openedr_containment_activity_result"] == ("failed" if outcome else "succeeded")
        assert mutation.get("openedr_containment_activity_errno") == (2 if outcome else None)
assert parse_sandbox_activity(b"17 302 1068000 999 0 0\n", "endpoint", boot, 999) is None
for outcome in (0, -13):
    mapped = parse_sandbox_activity(b"17 302 1068000 9 %d 0\n" % outcome, "endpoint", boot, 999)
    assert mapped["openedr_containment_activity_operation"] == "mmap"
    assert mapped["openedr_containment_activity_class"] == "file"
    assert mapped[access_field] == "write"
    assert mapped["openedr_containment_activity_result"] == ("failed" if outcome else "succeeded")
    assert mapped.get("openedr_containment_activity_errno") == (13 if outcome else None)
    assert family_field not in mapped
assert parse_sandbox_activity(b"17 302 1068000 9 65536 0\n", "endpoint", boot, 999) is None
assert parse_sandbox_activity(b"17 302 1068000 9 0 1\n", "endpoint", boot, 999) is None
with TemporaryDirectory() as directory, socket.socket(socket.AF_UNIX, socket.SOCK_DGRAM) as receiver:
    notify_path = str(Path(directory) / "notify")
    receiver.bind(notify_path)
    receiver.settimeout(1)
    attached = (sandbox_audit.PROBES_ATTACHED + "\n").encode("ascii")
    sample_frame = json.dumps({"type": "printf", "data": f"17 302 {sandbox_audit.time.monotonic_ns()} 90 -2 0\n"})
    tracer = Mock(stdout=[b"unrelated tracer output\n", attached, attached,
                          b'{"type":"lost_events","data":{"events":17}}\n', sample_frame.encode("ascii")])
    tracer.poll.return_value = tracer.wait.return_value = 0
    with patch.dict(os.environ, {"NOTIFY_SOCKET": notify_path}), \
            patch.object(sandbox_audit.os, "geteuid", return_value=0), patch.object(sandbox_audit.os, "umask"), \
            patch.object(sandbox_audit.platform, "machine", return_value="x86_64"), \
            patch.object(sandbox_audit.pwd, "getpwnam", return_value=SimpleNamespace(pw_uid=999)), \
            patch.object(sandbox_audit, "exclusive_log", return_value=nullcontext()), \
            patch.object(sandbox_audit, "write_activity") as record, \
            patch.object(sandbox_audit.subprocess, "run", return_value=SimpleNamespace(returncode=0, stdout=b"")), \
            patch.object(sandbox_audit.subprocess, "Popen", return_value=nullcontext(tracer)) as spawn:
        assert sandbox_audit.main() == 1  # An unexpected clean tracer exit must trigger recovery.
        assert sandbox_audit.main(["--record-stop"]) == 0
    markers = [call.args[0] for call in record.call_args_list]
    started, stopped = AUDIT_BOUNDARIES
    assert [event["openedr_event"] for event in markers] == [
        started, AUDIT_LOST, "executable.sandbox_activity", stopped]
    loss = markers[1]
    assert 0 < loss[AUDIT_LOSS_START] <= loss["openedr_kernel_monotonic_ns"]
    assert loss["openedr_missing_events"] == 17
    assert all(event["openedr_uid"] == 999 and event["openedr_kernel_monotonic_ns"] > 0 for event in markers)
    assert len({event["openedr_event_id"] for event in markers}) == 4 and spawn.call_count == 1
    assert spawn.call_args.args[0][4:6] == ["-f", "json"]
    assert spawn.call_args.args[0][-2:] == [sandbox_audit.SCRIPT, "999"]
    environment = spawn.call_args.kwargs["env"]
    assert "NOTIFY_SOCKET" not in environment and environment[sandbox_audit.PROBES_ATTACHED] == "1"
    assert receiver.recv(256) == b"READY=1\nSTATUS=Containment audit probes attached"
    assert select.select([receiver], [], [], 0)[0] == []

with TemporaryDirectory() as directory:
    path = Path(directory) / "events.jsonl"

    def append_activity_record(event, *, log):
        with log.open("a", encoding="utf-8") as output:
            output.write(json.dumps(event, separators=(",", ":")) + "\n")

    records = [{**opened, "openedr_pid": 310 + index} for index in range(10)]
    limit = 2 * (len(json.dumps(records[0], separators=(",", ":"))) + 1)
    with patch.object(sandbox_audit, "LOG", path), patch.object(sandbox_audit, "LOG_MAX_BYTES", limit), \
            patch.object(sandbox_audit, "append", side_effect=append_activity_record):
        for record in records:
            sandbox_audit.write_activity(record)
    for backup in range(4):
        log = path if not backup else path.with_name(f"{path.name}.{backup}")
        end = 10 - 2 * backup
        assert log.stat().st_size == limit
        assert [json.loads(line) for line in log.read_text().splitlines()] == records[end - 2:end]
    assert not path.with_name(f"{path.name}.4").exists()

assert parse_sandbox_activity(b"17 302 1067000 59 3\n", "endpoint", boot, 999) is None
cap = parse_sandbox_activity(b"17 302 1068000 limit 0\n", "endpoint", boot, 999)
clock = [2000000]
budget_started = clock[0]
budget = ActivityBudget(lambda: clock[0])
recorded = [result for idx in range(320)
            if (result := budget.admit({**observed, "openedr_pid": 302 + idx % 4})) is not None]
assert len(recorded) == 129
assert recorded[-1]["openedr_containment_activity_result"] == "limit_reached"
assert "openedr_containment_activity_operation" not in recorded[-1]
assert access_field not in recorded[-1]
assert family_field not in recorded[-1]
assert budget.admit(cap) is None
read_budget = ActivityBudget(lambda: clock[0])
read_attempt = parse_sandbox_activity(b"17 302 1067000 257 -2 1\n", "endpoint", boot, 999)
for _ in range(sandbox_audit.MAX_READ_RECORDS):
    assert read_budget.admit(read_attempt) == read_attempt
assert read_budget.admit(read_attempt)["openedr_containment_activity_result"] == "limit_reached"
assert read_budget.admit(read_attempt) is None
assert read_budget.admit(write_attempt) == write_attempt
assert read_budget.admit(network) == network
reordered = ActivityBudget(lambda: clock[0])
assert reordered.admit(cap) == cap
assert reordered.admit(opened) == opened and reordered.admit(network) == network
assert reordered.admit(cap) is None
clock[0] += 151 * 10**9
assert budget.admit(network) is None
assert budget.admit({**network, "openedr_kernel_monotonic_ns": clock[0]}) is None
assert budget.admit({**network, "openedr_containment_audit_session": 18,
                     "openedr_kernel_monotonic_ns": clock[0]}) is not None
clock[0] = budget_started + 810 * 10**9
delivery_boundary = {**network, "openedr_kernel_monotonic_ns": clock[0] - 90 * 10**9}
assert budget.admit(delivery_boundary) is None
other_session = {**delivery_boundary, "openedr_containment_audit_session": 18}
assert budget.admit(other_session) == other_session
assert 17 in budget.sessions
clock[0] += 1
assert budget.admit(other_session) is None
assert budget.admit({**network, "openedr_containment_audit_session": 19,
                     "openedr_kernel_monotonic_ns": clock[0]}) is not None
assert 17 not in budget.sessions
runtime_dir = Path("packaging/debian")
runtime_seconds = max(int(re.search(r"^RuntimeMaxSec=(\d+)s$", unit.read_text(), re.M)[1])
                      for unit in (runtime_dir / f"all-os-openedr-{name}@.service" for name in ("launch", "intake")))
assert sandbox_audit.SESSION_EXPIRY_NS >= (
    runtime_seconds * 10**9 + sandbox_audit.BROKER_STOP_GRACE_NS + sandbox_audit.MAX_DELIVERY_NS
)
assert sandbox_audit.MAX_SESSIONS * 150 * 10**9 >= 4096 * sandbox_audit.SESSION_EXPIRY_NS
capacity = ActivityBudget(lambda: clock[0])
for session in range(sandbox_audit.MAX_SESSIONS):
    assert capacity.admit({**network, "openedr_containment_audit_session": session,
                           "openedr_kernel_monotonic_ns": clock[0]}) is not None
assert capacity.admit({**network, "openedr_containment_audit_session": sandbox_audit.MAX_SESSIONS,
                       "openedr_kernel_monotonic_ns": clock[0]}) is None
legacy_creation = {**anchor, "openedr_uid": "999", "openedr_containment_audit_session": "17"}
del legacy_creation["openedr_containment_fork_after_ns"]
with patch.object(index, "execute", side_effect=[
    [hit(legacy_creation)],
    [hit({**observed, "openedr_executable_path": "/omit-from-activity"}), hit(write_attempt), hit(cap)],
]) as query:
    activity = index.containment_activity(launch_id)
    assert activity["status"] == "observed" and activity["truncated"] and len(activity["events"]) == 2
    assert "openedr_executable_path" not in activity["events"][0]
    assert activity["events"][0][family_field] == "unix"
    assert activity["events"][1][access_field] == "write"
    filters = query.call_args.args[0]["query"]["bool"]["filter"]
    assert {"term": {"agent.id": "001"}} in filters
    assert {"term": {"data.openedr_boot_id": boot}} in filters
    assert {"term": {"data.openedr_uid": 999}} in filters
    assert {"term": {"data.openedr_containment_audit_session": 17}} in filters
indexed_creation = {**legacy_creation, "openedr_containment_fork_after_ns": "1000000.000000"}
with patch.object(index, "execute", side_effect=[
    [hit(indexed_creation)], [hit(write_attempt)], [hit({"openedr_kernel_monotonic_ns": "2000000.000000"})],
    [hit({**boundary, "openedr_event": AUDIT_LOST, AUDIT_LOSS_START: 900000,
          "openedr_kernel_monotonic_ns": 2500000})],
]) as query:
    activity = index.containment_activity(launch_id)
    assert activity["status"] == "observed" and activity["coverage_interrupted"] and activity["partial"]
    assert len(activity["events"]) == 1 and not activity["truncated"]
    filters = query.call_args.args[0]["query"]["bool"]["filter"]
    for field, value in (("agent.id", "001"), ("data.openedr_host", "endpoint"),
                         ("data.openedr_boot_id", boot), ("data.openedr_uid", 999)):
        assert {"term": {field: value}} in filters
    assert filters[-1]["bool"]["minimum_should_match"] == 1
    lifecycle, loss = [clause["bool"]["filter"] for clause in filters[-1]["bool"]["should"]]
    assert {"range": {"data.openedr_kernel_monotonic_ns": {"gte": 1000000, "lte": 2000000}}} in lifecycle
    assert {"terms": {"data.openedr_event": list(AUDIT_BOUNDARIES)}} in lifecycle
    assert {"term": {"data.openedr_event": AUDIT_LOST}} in loss
    assert {"range": {"data.openedr_kernel_monotonic_ns": {"gte": 1000000}}} in loss
    assert {"range": {f"data.{AUDIT_LOSS_START}": {"gte": 1, "lte": 2000000}}} in loss
with patch.object(index, "execute", side_effect=[[hit(indexed_creation)], [hit(write_attempt)], [hit({})]]):
    assert "coverage_interrupted" not in index.containment_activity(launch_id)
for header, expected in (
    (b"#!/bin/sh\n", ("dash", ())),
    (b"#!\t/usr/bin/dash -eu\n", ("dash", ("-eu",))),
    (b"#!/usr/bin/bash -e\n", ("bash", ("-e",))),
    (b"#!/usr/bin/env sh\n", ("dash", ())),
    (b"#!/usr/bin/env -S bash -ue\n", ("bash", ("-ue",))),
    (b"#!/usr/bin/env bash -e\n", None),
    (b"#!/bin/bash -c\n", None),
    (b"#!/bin/bash\r\n", None),
    (b"#!/bin/sh\x00\n", None),
    (b"#!/usr/bin/python3\n", ("python3.13", ())),
    (b"#!/usr/bin/env python3\n", ("python3.13", ())),
    (b"#!/usr/bin/env -S python3.13 -u\n", ("python3.13", ("-u",))),
    (b"#!/usr/bin/env python3 -u\n", None),
    (b"#!/usr/bin/python3 -c\n", None),
    (b"#!/usr/bin/python3 -m\n", None),
    (b"#!/usr/local/bin/python3\n", None),
    (b"#!/usr/bin/python3.12\n", None),
    (b"#!/usr/bin/perl\n", ("perl", ())),
    (b"#!/bin/perl -w\n", ("perl", ("-w",))),
    (b"#!/usr/bin/env perl\n", ("perl", ())),
    (b"#!/usr/bin/env -S perl -w\n", ("perl", ("-w",))),
    (b"#!/usr/bin/env perl -w\n", None),
    (b"#!/usr/bin/perl -I.\n", None),
    (b"#!/usr/local/bin/perl\n", None),
    (b"#!/usr/bin/ruby\n", ("ruby", ())),
    (b"#!/usr/bin/env ruby3.3\n", ("ruby", ())),
    (b"#!/usr/bin/ruby -rfixture\n", None),
    (b"#!/usr/local/bin/ruby\n", None),
    (b"#!/usr/bin/node\n", ("node", ())),
    (b"#!/usr/bin/env nodejs\n", ("node", ())),
    (b"#!/usr/bin/node --require\n", None),
    (b"#!/usr/local/bin/node\n", None),
    (b"#!/bin/zsh\n", ("zsh", ())),
    (b"#!/usr/bin/zsh -eu\n", ("zsh", ("-eu",))),
    (b"#!/usr/bin/env zsh\n", ("zsh", ())),
    (b"#!/usr/bin/env -S zsh -u\n", ("zsh", ("-u",))),
    (b"#!/usr/bin/zsh -c\n", None),
    (b"#!/usr/local/bin/zsh\n", None),
    (b"#!/usr/bin/php\n", ("php", ())),
    (b"#!/usr/bin/php8.4 -n\n", ("php", ("-n",))),
    (b"#!/usr/bin/env php\n", ("php", ())),
    (b"#!/usr/bin/env -S php8.4 -n\n", ("php", ("-n",))),
    (b"#!/usr/bin/php -l\n", None),
    (b"#!/usr/local/bin/php\n", None),
    (b"#!/bin/sh" + b" " * 250 + b"\n", None),
    (b"#!/bin/sh", None),
):
    snapshot = BytesIO(header)
    snapshot.seek(0, 2)
    assert script_runtime(snapshot) == expected, header
policy = {
    "schema": 1, "filesystem": "/srv/execution", "uuid": "a431703b-1fb1-43c3-9344-4cfac8e9ef6c",
    "catalog": "/etc/verdicts.json",
    "applications": {"fixture": {"program": "tools/fixture", "uids": [1000], "arguments": ["fixed"]}},
}
empty_download = {"uids": [], "libraries": [], "python": False, "interactive": True, "arguments": ()}
assert parse_policy(policy) == (policy["filesystem"], policy["uuid"], policy["catalog"], policy["applications"], empty_download)
contained_policy = {**policy, "applications": {"fixture": {**policy["applications"]["fixture"], "contain_only": True}}}
assert parse_policy(contained_policy)[3]["fixture"]["contain_only"] is True
download_policy = {"schema": 1, "catalog": "/etc/verdicts.json", "download_uids": [1000]}
assert parse_policy(download_policy) == (None, None, "/etc/verdicts.json", {}, {**empty_download, "uids": [1000]})
assert parse_policy({**download_policy, "download_php_uids": [1000]})[4]["php_uids"] == [1000]
assert parse_policy({**policy, "applications": {"fixture": {**policy["applications"]["fixture"], "php": True}}})[3]["fixture"]["php"]
try:
    parse_policy({**download_policy, "download_php_uids": [1001]})
except ValueError:
    pass
else:
    raise AssertionError("PHP permission must be scoped to an enrolled account")
assert parse_policy({**download_policy, "download_node_uids": [1000]})[-1]["node_uids"] == [1000]
assert parse_policy({**policy, "applications": {"fixture": {**policy["applications"]["fixture"], "node": True}}})[3]["fixture"]["node"]
assert parse_policy({**download_policy, "download_perl_uids": [1000]})[-1]["perl_uids"] == [1000]
assert parse_policy({**policy, "applications": {"fixture": {**policy["applications"]["fixture"], "perl": True}}})[3]["fixture"]["perl"]
assert parse_policy({**download_policy, "download_ruby_uids": [1000]})[-1]["ruby_uids"] == [1000]
assert parse_policy({**download_policy, "download_java_uids": [1000]})[-1]["java_uids"] == [1000]
assert parse_policy({**download_policy, "download_zsh_uids": [1000]})[-1]["zsh_uids"] == [1000]
assert parse_policy({**policy, "applications": {"fixture": {**policy["applications"]["fixture"], "zsh": True}}})[3]["fixture"]["zsh"]
for key in ("download_node_uids", "download_perl_uids", "download_ruby_uids", "download_zsh_uids", "download_java_uids"):
    for invalid in (True, [0], [1001], [1000, 1000]):
        try:
            parse_policy({**download_policy, key: invalid})
        except ValueError:
            pass
        else:
            raise AssertionError(f"Accepted an invalid {key} grant")
library = "/usr/lib/x86_64-linux-gnu/libjq.so.1"
assert parse_policy({**download_policy, "download_libraries": [library], "download_python": True})[-1] == {
    **empty_download, "uids": [1000], "libraries": [library], "python": True,
}
python_policy = {**download_policy, "download_uids": [1000, 1001], "download_python_uids": [1000]}
assert parse_policy(python_policy)[-1]["python_uids"] == [1000]
for override in ({"download_python": True}, {"download_python_uids": [1002]},
                 {"download_python_uids": [1000, 1000]}, {"download_python_uids": [True]}):
    try:
        parse_policy({**python_policy, **override})
    except ValueError:
        pass
    else:
        raise AssertionError("Accepted invalid per-account Python permission")
assert parse_policy({**download_policy, "download_graphical": True})[-1]["graphical"] is True
intake_policy = {**policy, "download_uids": [1000], "download_intakes": {"1000": "downloads/alex"}}
assert parse_policy(intake_policy)[-1]["intakes"] == {"1000": "downloads/alex"}
native_registry = {"1000": {"a" * 64: "/usr/bin/cat"}}
native_policy = {**intake_policy, "download_graphical": True, "download_native": True,
                 "download_desktop_native": native_registry}
assert parse_policy(native_policy)[-1]["desktop_native"] == native_registry
for override in ({"download_graphical": False}, {"download_desktop_native": {"1001": native_registry["1000"]}},
                 {"download_desktop_native": {"1000": {"x" * 64: "/usr/bin/cat"}}},
                 {"download_desktop_native": {"1000": {"a" * 64: "/usr/bin/../bin/cat"}}}):
    try:
        parse_policy({**native_policy, **override})
    except ValueError:
        pass
    else:
        raise AssertionError("Accepted an invalid native desktop registry")
with TemporaryDirectory() as directory:
    installed = Path(directory) / "installed"
    installed.write_bytes(b"\x7fELF desktop fixture")
    installed.chmod(0o700)
    digest = hashlib.sha256(installed.read_bytes()).hexdigest()
    catalog_digest = "c" * 64
    approval_reply = {"decision": "approved", "reason": "catalog_trusted", "event_id": "1" * 32,
                      "exit_code": 0, "native_digest": digest, "native_catalog": catalog_digest}
    validate_reply(approval_reply, False, native_requested=True)
    for reply, requested in ((approval_reply, False), ({**approval_reply, "native_digest": "/usr/bin/cat"}, True)):
        try:
            validate_reply(reply, False, native_requested=requested)
        except ValueError:
            pass
        else:
            raise AssertionError("Accepted an invalid native desktop reply")
    selection = installed.with_name("selection")
    selection.write_bytes(installed.read_bytes())
    with selection.open("rb") as selected:
        programs = {digest: str(installed)}
        with (patch("all_os_openedr.launch_broker.trusted_location", return_value=True),
              patch("all_os_openedr.launch_broker.read_launch_catalog", return_value=(catalog_digest, {digest: "trusted"})),
              patch("all_os_openedr.launch_broker.read_local_blocks", return_value=(None, set())) as blocks):
            assert desktop_native_approval(selected, programs, "/etc/verdicts.json", None) == (digest, catalog_digest, None)
            assert desktop_native_approval(selected, {}, "/etc/verdicts.json", None) is None
            blocks.return_value = ("d" * 64, {digest})
            assert desktop_native_approval(selected, programs, "/etc/verdicts.json", None) is None
            blocks.return_value = (None, set())
            installed.write_bytes(b"\x7fELF changed fixture")
            try:
                desktop_native_approval(selected, programs, "/etc/verdicts.json", None)
            except ValueError:
                pass
            else:
                raise AssertionError("Approved a replaced installed executable")
assert parse_policy({**intake_policy, "download_pending_uids": [1000]})[-1]["pending_uids"] == [1000]
withdrawal = {**intake_policy, "download_pending_uids": [1000], "download_withdrawing_uid": 1000}
assert parse_policy(withdrawal)[-1]["pending_uids"] == [1000]
for invalid in (True, "1000", 1001):
    try:
        parse_policy({**withdrawal, "download_withdrawing_uid": invalid})
    except ValueError:
        pass
    else:
        raise AssertionError("Accepted a withdrawing UID without its pending gate")
for pending in ([1001], [1000, 1000], [True], "1000"):
    try:
        parse_policy({**intake_policy, "download_pending_uids": pending})
    except ValueError:
        pass
    else:
        raise AssertionError("Accepted invalid pending intake enrollment")
for invalid in ({"1001": "downloads/alex"}, {"1000": "../alex"}, {"1000": "/alex"},
                {"1000": "downloads//alex"}, {1000: "downloads/alex"}):
    try:
        parse_policy({**intake_policy, "download_intakes": invalid})
    except ValueError:
        pass
    else:
        raise AssertionError("Accepted invalid intake authorization")
from all_os_openedr.download_intake import file_identity, relative_intake_path
from all_os_openedr.launch_broker import (
    DESKTOP_DESCRIPTOR_REFUSED, DESKTOP_GRAPHICAL_DOCUMENT, DESKTOP_TEXT_DOCUMENT, INTAKE_NOT_ENROLLED, INTAKE_SOCKET_PATH, LAUNCH_FAILED,
    ORDINARY_DESKTOP_SCRIPT, ORDINARY_GRAPHICAL_DOWNLOAD, TERMINAL_UNENROLLED,
    ORDINARY_BASH_OPERAND, client_main, graphical_intake_directory, match_graphical_intake, open_account_download,
    run_desktop_document, run_terminal_native,
    terminal_scope_excludes,
)
from tempfile import TemporaryDirectory


def launch_client_socket():
    factory = MagicMock()
    factory.return_value.__enter__.return_value.getsockopt.return_value = PEER.pack(1, 0, 0)
    return patch("all_os_openedr.launch_broker.socket.socket", new=factory)


for credentials in (PEER.pack(123, 1000, 1000), b""):
    with (launch_client_socket() as factory,
          patch("all_os_openedr.launch_broker.open_caller_terminal"),
          patch("all_os_openedr.launch_broker.terminal_dimensions", return_value=(24, 80)),
          patch("all_os_openedr.launch_broker.send_message") as send,
          patch("all_os_openedr.launch_broker.send_snapshot") as snapshot,
          patch("all_os_openedr.launch_broker.send_descriptors") as descriptors,
          patch("all_os_openedr.launch_broker.receive_message") as receive,
          redirect_stdout(StringIO()) as output, redirect_stderr(StringIO())):
        output.fileno = lambda: 1
        connection = factory.return_value.__enter__.return_value
        connection.getsockopt.return_value = credentials
        requests = (
            ["example"],
            ["--intake-only", "--download", "/srv/selected"],
            ["--run-bash-command", "", "printf sample", "--", "openedr-test"],
            ["--run-node-repl", "", "", "--"],
            ["--query-graphical-intake"],
        )
        for arguments in requests:
            connection.getsockopt.reset_mock()
            assert client_main(arguments) == LAUNCH_FAILED
            connection.getsockopt.assert_called_once_with(socket.SOL_SOCKET, socket.SO_PEERCRED, PEER.size)
        send.assert_not_called()
        snapshot.assert_not_called()
        descriptors.assert_not_called()
        receive.assert_not_called()
        assert output.getvalue() == ""


with patch("all_os_openedr.launch_broker.read_policy", return_value=parse_policy({
    **intake_policy, "download_graphical": True,
})), patch("all_os_openedr.launch_broker.os.getuid", return_value=999):
    assert graphical_intake_directory(1000) == "/srv/execution/downloads/alex"
    assert graphical_intake_directory(1001) is None
with patch("all_os_openedr.launch_broker.read_policy", return_value=parse_policy(intake_policy)):
    assert graphical_intake_directory(1000) is None
with patch.object(sys, "argv", ["all-os-openedr-run", "--query-graphical-intake"]), \
        patch("all_os_openedr.launch_broker.query_graphical_intake", return_value=Path("/srv/Download folder")), \
        redirect_stdout(StringIO()) as output:
    assert client_main() == 0
    assert json.loads(output.getvalue()) == "/srv/Download folder"
with patch("all_os_openedr.launch_broker.grp.getgrnam") as launch_group, \
        patch("all_os_openedr.launch_broker.os.getegid", return_value=123), \
        patch("all_os_openedr.launch_broker.os.getgroups", return_value=[]), \
        patch("all_os_openedr.launch_broker.graphical_intake_directory") as configured_directory:
    launch_group.return_value.gr_gid = 123
    configured_directory.return_value = "/srv/Download folder"
    for selected, matches in (("/srv/Download folder/My app", True), ("/srv/Download folder", False),
                              ("/srv/Download folder suffix/file", False),
                              ("/srv/Download folder/../file", False), ("relative", False)):
        with patch.object(sys, "argv", ["all-os-openedr-run", "--match-graphical-intake", selected]):
            assert client_main() == (0 if matches else INTAKE_NOT_ENROLLED)
    with patch.object(sys, "argv", ["all-os-openedr-run", "--match-graphical-intake", "/srv/Download folder/My app"]):
        configured_directory.side_effect = PermissionError
        assert client_main() == LAUNCH_FAILED
        configured_directory.side_effect = FileNotFoundError
        assert client_main() == LAUNCH_FAILED
        configured_directory.reset_mock()
        launch_group.return_value.gr_gid = 124
        assert client_main() == INTAKE_NOT_ENROLLED
        configured_directory.assert_not_called()
for invalid in ({"1001": "/home/alex/Downloads"}, {"1000": "/"}, {"1000": "/home/alex/../Downloads"},
                {"1000": "home/alex/Downloads"}):
    try:
        parse_policy({**intake_policy, "download_graphical": True, "download_graphical_folders": invalid})
    except ValueError:
        pass
    else:
        raise AssertionError("Accepted an invalid ordinary graphical downloads folder")
for invalid in ({"1000": []}, {"1000": "/home/alex/Project"}, {"1001": ["/home/alex/Project"]},
                {"1000": ["/home/alex/./Project"]}, {"1000": ["/home/alex/Project"] * 2}):
    try:
        parse_policy({**intake_policy, "download_graphical": True, "download_workspace_folders": invalid})
    except ValueError:
        pass
    else:
        raise AssertionError("Accepted an invalid workspace grant")
headless_workspace = {"1000": ["/home/alex/Project"]}
assert parse_policy({**intake_policy, "download_native": True,
                     "download_workspace_folders": headless_workspace})[-1]["workspaces"] == headless_workspace
for unsupported in ({"download_workspace_folders": headless_workspace},
                    {"download_native": True, "download_graphical_folders": {"1000": "/home/alex/Downloads"}}):
    try:
        parse_policy({**intake_policy, **unsupported})
    except ValueError:
        pass
    else:
        raise AssertionError("Accepted a folder without its required intake protection")

def read_graphical_download(path, *, route=ORDINARY_GRAPHICAL_DOWNLOAD, identity=None):
    with open_account_download(path, route=route, identity=identity) as (_, selected, observed):
        assert observed == file_identity(os.fstat(selected.fileno()))
        return selected.read()

with TemporaryDirectory() as temporary:
    folder = Path(temporary) / "Downloads"
    folder.mkdir()
    executable = folder / "Extensionless app"
    executable.write_bytes(Path("/usr/bin/true").read_bytes())
    document = folder / "document.txt"
    document.write_text("sample text\n", encoding="utf-8")
    script = folder / "Shell download"
    script.write_bytes(b"#!/bin/sh\nprintf 'sandboxed output\\n'\n")
    script.chmod(0o700)
    alias = folder / "app alias"
    alias.symlink_to(executable)
    project = folder.parent / "Project"
    unpacked = folder.parent / "Unpacked app"
    project.mkdir()
    unpacked.mkdir()
    managed_script = project / "Build script"
    managed_script.write_bytes(script.read_bytes())
    managed_script.chmod(0o700)
    managed_executable = unpacked / "Native app"
    managed_executable.write_bytes(executable.read_bytes())
    plain_shell = project / "Executable text"
    plain_shell.write_text("printf '%s\\n' $1\n", encoding="utf-8")
    plain_shell.chmod(0o700)
    binary_text = project / "Binary text"
    binary_text.write_bytes(b"printf hello\0\n")
    binary_text.chmod(0o700)
    uid = os.getuid()
    if uid == 0:
        uid = 1000
        for path in (folder, executable, document, script, project, unpacked, managed_script, managed_executable,
                     plain_shell, binary_text):
            os.chown(path, uid, -1)
    selected_policy = parse_policy({**intake_policy, "download_graphical": True, "download_uids": [uid],
                                    "download_intakes": {str(uid): "downloads/alex"},
                                    "download_graphical_folders": {str(uid): str(folder)},
                                    "download_workspace_folders": {str(uid): [str(project), str(unpacked)]}})
    with (patch("all_os_openedr.launch_broker.read_policy", return_value=selected_policy),
          patch("all_os_openedr.launch_broker.os.getuid", return_value=uid),
          patch("all_os_openedr.launch_broker.os.getegid", return_value=123),
          patch("all_os_openedr.launch_broker.os.getgroups", return_value=[]),
          patch("all_os_openedr.launch_broker.grp.getgrnam") as launch_group):
        launch_group.return_value.gr_gid = 123
        for path, route in ((managed_script, ORDINARY_DESKTOP_SCRIPT), (managed_executable, ORDINARY_GRAPHICAL_DOWNLOAD)):
            with redirect_stdout(StringIO()) as selection:
                assert client_main(["--match-desktop-activation", str(path)]) == route
            assert selection.getvalue().strip() == file_identity(path.stat())
            assert match_graphical_intake(str(path), ordinary=True, scripts=True, terminal=True) == route
            assert read_graphical_download(str(path), route=route) == path.read_bytes()
        assert match_graphical_intake(str(executable), ordinary=True) == ORDINARY_GRAPHICAL_DOWNLOAD
        assert match_graphical_intake(str(executable)) == INTAKE_NOT_ENROLLED
        assert match_graphical_intake(str(document), ordinary=True) == INTAKE_NOT_ENROLLED
        assert match_graphical_intake(str(document), ordinary=True, terminal=True, bash_operand=True) == ORDINARY_BASH_OPERAND
        assert match_graphical_intake(str(document), ordinary=True, scripts=True, terminal=True) == LAUNCH_FAILED
        with patch.dict(selected_policy[-1], {"graphical": False}), redirect_stdout(StringIO()) as selection:
            assert client_main(["--match-file-manager-open", str(document)]) == INTAKE_NOT_ENROLLED
        assert selection.getvalue().strip() == file_identity(document.stat())
        assert client_main(["--match-terminal-open", str(document)]) == LAUNCH_FAILED
        assert client_main(["--match-file-manager-open", str(plain_shell)]) == LAUNCH_FAILED
        with redirect_stdout(StringIO()) as selection:
            assert client_main(["--match-file-manager-open", str(managed_script)]) == ORDINARY_DESKTOP_SCRIPT
        assert selection.getvalue().strip() == file_identity(managed_script.stat())
        with redirect_stdout(StringIO()) as inspection:
            assert client_main(["--inspect-managed-file", file_identity(managed_script.stat()), str(managed_script)]) == 0
        assert inspection.getvalue().startswith("OpenEDR read-only inspection\n#!")
        with redirect_stdout(StringIO()) as inspection:
            assert client_main(["--inspect-managed-file", file_identity(managed_executable.stat()), str(managed_executable)]) == 0
        assert "0000  7f 45 4c 46" in inspection.getvalue()
        assert client_main(["--inspect-managed-file", "0" * 64, str(managed_script)]) == LAUNCH_FAILED
        assert client_main(["--inspect-managed-file", str(document)]) == LAUNCH_FAILED
        assert match_graphical_intake(str(plain_shell), ordinary=True, scripts=True) == INTAKE_NOT_ENROLLED
        assert match_graphical_intake(str(binary_text), ordinary=True, terminal=True, shell_fallback=True) == LAUNCH_FAILED
        assert match_graphical_intake(str(document), ordinary=True, terminal=True, shell_fallback=True) == LAUNCH_FAILED
        with plain_shell.open("rb") as selected, redirect_stdout(StringIO()) as output:
            assert client_main(["--match-shell-open", str(plain_shell), str(selected.fileno())]) == 0
            identity = output.getvalue().strip()
            assert identity == file_identity(plain_shell.stat())
        with patch("all_os_openedr.launch_broker.client_main", return_value=37) as run_companion:
            from all_os_openedr.launch_broker import run_shell_selection
            assert run_shell_selection(str(plain_shell), identity, ["hello world"]) == 37
        assert "--bash-operand" in run_companion.call_args.args[0]
        assert "--ordinary-script" in run_companion.call_args.args[0]
        assert match_graphical_intake(str(alias), ordinary=True) == LAUNCH_FAILED
        descriptor = folder / "Local launcher.DESKTOP"
        assert match_graphical_intake(str(descriptor), ordinary=True) == DESKTOP_DESCRIPTOR_REFUSED
        assert match_graphical_intake(str(alias), ordinary=True, descriptor=True) == DESKTOP_DESCRIPTOR_REFUSED
        outside = folder.parent / "external selection"
        outside.write_text("#!/bin/sh\nexit 0\n")
        with patch.object(sys, "argv", ["all-os-openedr-run", "--match-desktop-descriptor",
                                        str(outside), str(executable)]):
            assert client_main() == DESKTOP_DESCRIPTOR_REFUSED
        assert match_graphical_intake(str(outside), ordinary=True, descriptor=True,
                                      activation_path=str(alias)) == DESKTOP_DESCRIPTOR_REFUSED
        assert match_graphical_intake(str(outside), ordinary=True, descriptor=True) == INTAKE_NOT_ENROLLED
        assert client_main(["--match-terminal-descriptor", str(outside), str(executable)]) == DESKTOP_DESCRIPTOR_REFUSED
        with redirect_stdout(StringIO()) as terminal_selection:
            assert client_main(["--match-terminal-open", str(outside)]) == INTAKE_NOT_ENROLLED
        assert terminal_selection.getvalue().strip() == file_identity(outside.stat())
        assert match_graphical_intake("/srv/execution/downloads/alex/launcher.desktop",
                                      ordinary=True, descriptor=True) == DESKTOP_DESCRIPTOR_REFUSED
        assert match_graphical_intake("/srv/execution/downloads/alex/Protected app", ordinary=True) == 0
        protected = "/srv/execution/downloads/alex/Protected app"
        with patch.dict(selected_policy[-1], {"graphical": False}):
            assert match_graphical_intake(protected, ordinary=True, terminal=True, shell_fallback=True) == INTAKE_NOT_ENROLLED
            with patch.dict(selected_policy[-1], {"native": True}):
                assert match_graphical_intake(protected, ordinary=True, terminal=True, shell_fallback=True) == 0
                assert match_graphical_intake(protected, ordinary=True, scripts=True) == INTAKE_NOT_ENROLLED
                assert graphical_intake_directory(uid, selected_policy) is None
                assert match_graphical_intake(str(managed_script), ordinary=True, scripts=True) == INTAKE_NOT_ENROLLED
                assert match_graphical_intake(str(managed_script), ordinary=True, scripts=True, terminal=True) == ORDINARY_DESKTOP_SCRIPT
                with patch.dict(selected_policy[-1], {"pending_uids": [uid]}):
                    assert match_graphical_intake(protected, ordinary=True, terminal=True, shell_fallback=True) == LAUNCH_FAILED
        assert read_graphical_download(str(executable)) == executable.read_bytes()
        assert match_graphical_intake(str(script), ordinary=True) == INTAKE_NOT_ENROLLED
        assert match_graphical_intake(str(script), ordinary=True, scripts=True) == ORDINARY_DESKTOP_SCRIPT
        assert match_graphical_intake(str(script), ordinary=True, scripts=True, terminal=True) == ORDINARY_DESKTOP_SCRIPT
        assert read_graphical_download(str(script), route=ORDINARY_DESKTOP_SCRIPT) == script.read_bytes()
        assert read_graphical_download(str(script), route=ORDINARY_DESKTOP_SCRIPT,
                                       identity=file_identity(script.stat())) == script.read_bytes()
        with script.open("rb") as selected, patch("all_os_openedr.launch_broker.identify_terminal_selection",
                   return_value=(ORDINARY_DESKTOP_SCRIPT, file_identity(script.stat()))), \
                launch_client_socket() as client_socket, \
                patch("all_os_openedr.launch_broker.send_message") as send, \
                patch("all_os_openedr.launch_broker.receive_message", return_value={
                    "decision": "blocked", "reason": "catalog_denied", "event_id": "a" * 32, "exit_code": 126,
                }), redirect_stdout(StringIO()) as shell_selection, redirect_stderr(StringIO()):
            assert client_main(["--match-shell-open", str(script), str(selected.fileno())]) == 0
            assert client_main(["--match-shell-open", str(script), "-1"]) == LAUNCH_FAILED
            identity = shell_selection.getvalue().strip()
            assert identity == file_identity(script.stat())
            assert client_main(["--run-shell-selection", identity, str(script), "--", "--quiet", "", "[a b]"]) == 126
            send.assert_called_once_with(client_socket.return_value.__enter__.return_value,
                                         {"download": True, "interactive": True, "split_output": True,
                                          "ordinary_kind": "script", "terminal_selection": identity,
                                          "arguments": ["--quiet", "", "[a b]"]})
            send.reset_mock()
            assert client_main(["--run-shell-selection", "0" * 64, str(script), "--"]) == LAUNCH_FAILED
            send.assert_not_called()
            connection = client_socket.return_value.__enter__.return_value
            for mode, broker in (("--ordinary-script", "local launch"), ("--intake-only", "protected intake")):
                for failure, reason in ((FileNotFoundError, "unavailable"), (PermissionError, "access denied")):
                    connection.connect.side_effect = failure
                    with redirect_stderr(StringIO()) as diagnostics:
                        assert client_main(["--interactive", "--split-output", mode,
                                            f"--terminal-selection={identity}", "--download", str(script)]) == LAUNCH_FAILED
                    assert diagnostics.getvalue() == f"OpenEDR {broker} broker {reason}\n"
                    send.assert_not_called()
        with launch_client_socket(), \
                patch("all_os_openedr.launch_broker.send_snapshot"), \
                patch("all_os_openedr.launch_broker.receive_message", return_value={"ready_for_io": True}), \
                patch("all_os_openedr.launch_broker.exchange_pipes", return_value=False), \
                redirect_stderr(StringIO()) as diagnostics:
            assert client_main(["--interactive", "--split-output", "--download", str(script)]) == LAUNCH_FAILED
            assert diagnostics.getvalue() == ""
        document.chmod(0o600)
        with document.open("rb") as selected, patch("all_os_openedr.launch_broker.identify_terminal_selection",
                   return_value=(ORDINARY_BASH_OPERAND, file_identity(document.stat()))), \
                launch_client_socket() as client_socket, \
                patch("all_os_openedr.launch_broker.send_message") as send, \
                patch("all_os_openedr.launch_broker.receive_message", return_value={
                    "decision": "blocked", "reason": "catalog_denied", "event_id": "a" * 32, "exit_code": 126,
                }), redirect_stdout(StringIO()) as operand_selection, redirect_stderr(StringIO()):
            assert client_main(["--match-bash-operand", str(document), str(selected.fileno())]) == 0
            identity = operand_selection.getvalue().strip()
            assert client_main(["--run-bash-operand", identity, str(document), "--", "arg"]) == 126
            send.assert_called_once_with(client_socket.return_value.__enter__.return_value,
                                         {"download": True, "interactive": True, "split_output": True,
                                          "bash_operand": True, "terminal_selection": identity, "arguments": ["arg"]})
            send.reset_mock()
            assert client_main(["--run-dash-operand", identity, str(document), "--", "arg"]) == 126
            send.assert_called_once_with(client_socket.return_value.__enter__.return_value,
                                         {"download": True, "interactive": True, "split_output": True,
                                          "dash_operand": True, "terminal_selection": identity, "arguments": ["arg"]})
            for interpreter in ("python", "node", "perl"):
                send.reset_mock()
                assert client_main([f"--match-{interpreter}-operand", str(document), str(selected.fileno())]) == 0
                assert client_main([f"--run-{interpreter}-operand", identity, str(document), "--", "arg"]) == 126
                send.assert_called_once_with(client_socket.return_value.__enter__.return_value,
                                             {"download": True, "interactive": True, "split_output": True,
                                              f"{interpreter}_operand": True, "terminal_selection": identity,
                                              "arguments": ["arg"]})
        with outside.open("rb") as native, redirect_stdout(StringIO()) as output, \
                patch("all_os_openedr.launch_broker.identify_terminal_selection",
                      return_value=(INTAKE_NOT_ENROLLED, file_identity(outside.stat()))), \
                patch("all_os_openedr.launch_broker.administrator_controls_path") as trusted, \
                patch("all_os_openedr.launch_broker.match_graphical_intake", return_value=0):
            for selector in ("--match-python-operand", "--match-stock-shell-operand"):
                command = [selector, str(outside), str(native.fileno())]
                trusted.return_value = False
                assert client_main(command) == LAUNCH_FAILED
                assert output.getvalue() == ""
                trusted.return_value = True
                assert client_main(command) == INTAKE_NOT_ENROLLED
                assert output.getvalue().strip() == file_identity(outside.stat())
                output.seek(0)
                output.truncate(0)
            for selector in ("--match-node-operand", "--match-perl-operand", "--match-ruby-operand"):
                assert client_main([selector, str(outside), str(native.fileno())]) == LAUNCH_FAILED
            assert output.getvalue() == ""
        with patch("all_os_openedr.launch_broker.match_graphical_intake", return_value=TERMINAL_UNENROLLED) as scope:
            command = ["--match-python-operand", str(outside.with_name("missing.py")), "-1"]
            assert client_main(command) == TERMINAL_UNENROLLED
            node_command = ["--match-node-operand", str(outside.with_name("missing.cjs")), "-1"]
            assert client_main(node_command) == TERMINAL_UNENROLLED
            perl_command = ["--match-perl-operand", str(outside.with_name("missing.pl")), "-1"]
            assert client_main(perl_command) == TERMINAL_UNENROLLED
            assert client_main(["--match-python-command", "", "-1"]) == TERMINAL_UNENROLLED
            assert client_main(["--match-stock-shell-operand", "missing", "-1"]) == TERMINAL_UNENROLLED
            scope.assert_called_with(None, ordinary=True, terminal=True, bash_operand=True)
            scope.return_value = INTAKE_NOT_ENROLLED
            assert client_main(command) == LAUNCH_FAILED
            assert client_main(node_command) == LAUNCH_FAILED
            assert client_main(perl_command) == LAUNCH_FAILED
        for mode, selection, source in (
            ("--run-python-command", {"python_command": True}, "print('cafÃ©')\nprint('line two')"),
            ("--run-node-eval", {"node_command": "eval"}, "console.log('cafÃ©');\n\n"),
            ("--run-node-module-eval", {"node_command": "eval", "node_module": True}, "import 'node:fs';\n"),
            ("--run-node-print", {"node_command": "print"}, "process.argv.slice(1)\n"),
            ("--run-ruby-command", {"ruby_command": True}, "puts 17\n\n"),
            ("--run-fish-command", {"shell_command": "fish"}, "echo fixture\n\n"),
            ("--run-php-command", {"shell_command": "php"}, "echo 'fixture';\n"),
            ("--run-zsh-command", {"shell_command": "zsh"}, "print -r -- fixture\n\n"),
            ("--run-perl-e", {"perl_command": "e"}, "print qq(cafÃ©)\n"),
            ("--run-perl-E", {"perl_command": "E"}, "say qq(cafÃ©)\n\n"),
        ):
            with launch_client_socket() as client_socket, \
                    patch("all_os_openedr.launch_broker.send_message") as send, \
                    patch("all_os_openedr.launch_broker.send_snapshot") as snapshot, \
                    patch("all_os_openedr.launch_broker.exchange_pipes", return_value=True) as streams, \
                    patch("all_os_openedr.launch_broker.receive_message", side_effect=[{"ready_for_io": True}, {
                        "decision": "isolated", "reason": "catalog_unknown", "event_id": "a" * 32, "exit_code": 17,
                    }]), redirect_stderr(StringIO()):
                assert client_main([mode, "", source, "--", "a b", ""]) == 17
                connection = client_socket.return_value.__enter__.return_value
                send.assert_called_once_with(connection, {"download": True, "interactive": True, "split_output": True,
                                                          "arguments": ["a b", ""], **selection})
                assert snapshot.call_args.args[:2] == (connection, source.encode("utf-8"))
                streams.assert_called_once_with(connection, input_enabled=True, split_output=True)
                client_socket.reset_mock()
                assert client_main([mode, "", " " * (128 * 1024), "--", "fixture"]) == LAUNCH_FAILED
                client_socket.assert_not_called()
        for mode, operand, arguments, selection in (
            ("--run-python-stdin", "-", ["a b", ""], {"python_stdin": "-"}),
            ("--run-python-stdin", "", [], {"python_stdin": ""}),
            ("--run-node-stdin", "-", ["a b", ""], {"node_stdin": "-"}),
            ("--run-node-stdin", "", [], {"node_stdin": ""}),
            ("--run-node-module-stdin", "-", ["a b", ""], {"node_stdin": "-", "node_module": True}),
            ("--run-node-module-stdin", "", [], {"node_stdin": "", "node_module": True}),
            ("--run-perl-stdin", "-", ["a b", ""], {"perl_stdin": "-"}),
            ("--run-perl-stdin", "", [], {"perl_stdin": ""}),
            ("--run-ruby-stdin", "-", ["a b", ""], {"ruby_stdin": "-"}),
            ("--run-ruby-stdin", "", [], {"ruby_stdin": ""}),
            ("--run-fish-stdin", "fish", [], {"shell_stdin": "fish", "shell_name": "fish"}),
            ("--run-php-stdin", "php", ["a b", "-x"], {"shell_stdin": "php", "shell_name": "php"}),
            ("--run-bash-stdin", "/usr/bin/bash", [], {"shell_stdin": "bash", "shell_name": "/usr/bin/bash"}),
            ("--run-dash-stdin", "sh", ["a b", ""], {"shell_stdin": "dash", "shell_name": "sh"}),
            ("--run-zsh-stdin", "/usr/bin/zsh", ["a b", ""], {"shell_stdin": "zsh", "shell_name": "/usr/bin/zsh"}),
        ):
            stdin_source = b"# coding: latin1\n# \xe9\n" if mode == "--run-python-stdin" else b"printf 'source\n'\n"
            with launch_client_socket() as client_socket, \
                    patch("all_os_openedr.launch_broker.send_message") as send, \
                    patch("all_os_openedr.launch_broker.read_stdin_source", return_value=stdin_source), \
                    patch("all_os_openedr.launch_broker.send_snapshot") as snapshot, \
                    patch("all_os_openedr.launch_broker.exchange_pipes", return_value=True) as streams, \
                    patch("all_os_openedr.launch_broker.receive_message", side_effect=[{"ready_for_io": True}, {
                        "decision": "isolated", "reason": "catalog_unknown", "event_id": "a" * 32, "exit_code": 17,
                    }]), redirect_stderr(StringIO()):
                assert client_main([mode, "", operand, "--", *arguments]) == 17
                connection = client_socket.return_value.__enter__.return_value
                send.assert_called_once_with(connection, {"download": True, "interactive": True, "split_output": True,
                                                          "arguments": arguments, **selection})
                assert snapshot.call_args.args[:2] == (connection, stdin_source)
                streams.assert_called_once_with(connection, input_enabled=False, split_output=True)
        with patch("all_os_openedr.launch_broker.sys.stdin") as terminal, \
                launch_client_socket() as client_socket, \
                patch("all_os_openedr.launch_broker.send_message") as send, \
                patch("all_os_openedr.launch_broker.send_snapshot") as snapshot, \
                patch("all_os_openedr.launch_broker.exchange_pipes", return_value=True) as streams, \
                patch("all_os_openedr.launch_broker.receive_message", side_effect=[{"ready_for_io": True}, {
                    "decision": "isolated", "reason": "catalog_unknown", "event_id": "a" * 32, "exit_code": 17,
                }]), redirect_stderr(StringIO()):
            args = ["--run-python-repl", "", "-", "--", "a b", ""]
            terminal.isatty.return_value = False
            assert client_main(args) == LAUNCH_FAILED
            client_socket.assert_not_called()
            terminal.isatty.return_value = True
            assert client_main(args) == 17
            connection = client_socket.return_value.__enter__.return_value
            send.assert_called_once_with(connection, {"download": True, "interactive": True, "split_output": True,
                                                      "python_repl": "-", "arguments": ["a b", ""]})
            snapshot.assert_not_called()
            streams.assert_called_once_with(connection, input_enabled=True, split_output=True)
        for mode in ("source", "startup"):
            check = f"--match-bash-{mode}"
            with document.open("rb") as selected, outside.open("rb") as native, \
                    patch("all_os_openedr.launch_broker.identify_terminal_selection",
                          side_effect=((ORDINARY_BASH_OPERAND, file_identity(document.stat())),
                                       (ORDINARY_BASH_OPERAND, file_identity(document.stat())),
                                       (INTAKE_NOT_ENROLLED, file_identity(outside.stat())))), \
                    patch("all_os_openedr.launch_broker.syslog.openlog"), \
                    patch("all_os_openedr.launch_broker.syslog.syslog") as audit, redirect_stdout(StringIO()) as output:
                assert client_main([check, str(document), str(selected.fileno())]) == LAUNCH_FAILED
                refusal = json.loads(audit.call_args.args[1])
                assert refusal["openedr_event"] == f"bash.{mode}_decision"
                assert refusal["openedr_selection_identity"] == file_identity(document.stat())
                assert refusal["openedr_containment_reason"] == f"managed_{mode}_requires_isolation"
                assert client_main([check, str(document), str(native.fileno())]) == LAUNCH_FAILED
                assert json.loads(audit.call_args.args[1])["openedr_containment_reason"] == f"{mode}_selection_refused"
                assert output.getvalue() == ""
                assert client_main([check, str(outside), str(native.fileno())]) == INTAKE_NOT_ENROLLED
                assert output.getvalue().strip() == file_identity(outside.stat())
                assert audit.call_count == 2
            with outside.open("rb") as native, redirect_stdout(StringIO()) as output, \
                    patch("all_os_openedr.launch_broker.identify_terminal_selection",
                          return_value=(INTAKE_NOT_ENROLLED, file_identity(outside.stat()))), \
                    patch("all_os_openedr.launch_broker.pwd.getpwuid") as passwd, \
                    patch("all_os_openedr.launch_broker.administrator_controls_path", return_value=False) as trusted:
                arguments = [check, str(outside), str(native.fileno())]
                for shell in ("/usr/bin/all-os-openedr-bash", "/bin/all-os-openedr-bash"):
                    passwd.return_value = SimpleNamespace(pw_shell=shell)
                    assert client_main(arguments) == LAUNCH_FAILED
                    assert output.getvalue() == ""
                trusted.return_value = True
                assert client_main(arguments) == INTAKE_NOT_ENROLLED
                assert output.getvalue().strip() == file_identity(outside.stat())
        try:
            read_graphical_download(str(script), route=ORDINARY_DESKTOP_SCRIPT, identity="a" * 64)
        except ValueError:
            pass
        else:
            raise AssertionError("Accepted a terminal selection from another file version")
        with patch("all_os_openedr.launch_broker.os.access", return_value=False):
            assert match_graphical_intake(str(script), ordinary=True, scripts=True) == INTAKE_NOT_ENROLLED
        script.chmod(0o600)
        assert match_graphical_intake(str(script), ordinary=True, scripts=True) == INTAKE_NOT_ENROLLED
        assert match_graphical_intake(str(script), ordinary=True, scripts=True, terminal=True) == LAUNCH_FAILED
        try:
            read_graphical_download(str(script), route=ORDINARY_DESKTOP_SCRIPT)
        except ValueError:
            pass
        else:
            raise AssertionError("Ran a script after its executable mode was removed")
        for invalid in (alias, document, folder.parent / "other"):
            try:
                read_graphical_download(str(invalid))
            except (OSError, ValueError):
                pass
            else:
                raise AssertionError("Accepted a changed or out-of-scope file for automatic containment")
with TemporaryDirectory() as directory, patch("all_os_openedr.launch_broker.grp.getgrnam", side_effect=KeyError):
    launch_policy = Path(directory) / "launch.json"
    intake_catalog = Path(directory) / "intake-catalog.json"
    with patch("all_os_openedr.launch_broker.POLICY_PATH", launch_policy), \
            patch("all_os_openedr.launch_broker.INTAKE_CATALOG_PATH", intake_catalog), \
            patch("all_os_openedr.launch_broker.TERMINAL_SCOPE_PATH", Path(directory) / "scope.json"):
        assert match_graphical_intake("/home/test/download.sh", ordinary=True, terminal=True) == TERMINAL_UNENROLLED
        launch_policy.write_text("{}")
        assert match_graphical_intake("/home/test/download.sh", ordinary=True, terminal=True) == LAUNCH_FAILED
        launch_policy.unlink()
        intake_catalog.write_text("{}")
        assert match_graphical_intake("/home/test/download.sh", ordinary=True, terminal=True) == LAUNCH_FAILED
with patch("all_os_openedr.launch_broker.grp.getgrnam", return_value=SimpleNamespace(gr_gid=995, gr_mem=["enrolled"])), \
        patch("all_os_openedr.launch_broker.os.getgroups", return_value=[]), \
        patch("all_os_openedr.launch_broker.os.getegid", return_value=1000), \
        patch("all_os_openedr.launch_broker.read_policy", side_effect=PermissionError), \
        patch("all_os_openedr.launch_broker.pwd.getpwuid") as find_account, \
        patch("all_os_openedr.launch_broker.terminal_scope_excludes", return_value=True) as scope:
    find_account.return_value = SimpleNamespace(pw_gid=1000, pw_name="enrolled")
    assert match_graphical_intake("/home/test/download.sh", ordinary=True, terminal=True) == LAUNCH_FAILED
    scope.assert_not_called()
    find_account.return_value = SimpleNamespace(pw_gid=1000, pw_name="other")
    assert match_graphical_intake("/home/test/download.sh", ordinary=True, terminal=True) == TERMINAL_UNENROLLED
    scope.return_value = False
    assert match_graphical_intake("/home/test/download.sh", ordinary=True, terminal=True) == LAUNCH_FAILED
    scope.side_effect = ValueError
    assert match_graphical_intake("/home/test/download.sh", ordinary=True, terminal=True) == LAUNCH_FAILED
with TemporaryDirectory() as directory:
    launch_policy = Path(directory) / "launch.json"
    launch_policy.write_text("{}")
    scope = Path(directory) / "scope.json"
    scope.write_text(json.dumps({"policy": file_identity(launch_policy.lstat()), "uids": [1000]}))
    with patch("all_os_openedr.launch_broker.POLICY_PATH", launch_policy), \
            patch("all_os_openedr.launch_broker.TERMINAL_SCOPE_PATH", scope), \
            patch("all_os_openedr.launch_broker.trusted_file"), \
            patch("all_os_openedr.launch_broker.os.fstat", return_value=SimpleNamespace(st_mode=0o100644, st_uid=0)):
        assert terminal_scope_excludes(1001)
        assert not terminal_scope_excludes(1000)
        launch_policy.write_text("{\n}\n")
        try:
            terminal_scope_excludes(1000)
        except ValueError:
            pass
        else:
            raise AssertionError("Accepted terminal enrollment data from a different launch policy")
with TemporaryDirectory() as directory:
    script = Path(directory) / "scripts" / "local.sh"
    script.parent.mkdir()
    script.write_text("#!/bin/sh\nexit 0\n")
    with patch("all_os_openedr.launch_broker.os.getcwd", return_value=directory), \
            patch("all_os_openedr.launch_broker.os.fchdir") as set_directory, \
            patch("all_os_openedr.launch_broker.terminal_route", return_value=TERMINAL_UNENROLLED), \
            patch("all_os_openedr.launch_broker.os.execve", side_effect=SystemExit) as run_native:
        try:
            run_terminal_native(file_identity(script.stat()), "scripts/local.sh")
        except SystemExit:
            pass
        else:
            raise AssertionError("Native execution did not preserve the checked relative selection")
        set_directory.assert_called_once()
        run_native.assert_called_once_with(str(script), [str(script)], os.environ)
with patch.object(sys, "argv", ["all-os-openedr-run", "--intake-only", "--download", "/srv/Download file"]), \
        patch("all_os_openedr.launch_broker.read_local_file") as source, \
        launch_client_socket() as client, \
        patch("all_os_openedr.launch_broker.send_message") as send, \
        patch("all_os_openedr.launch_broker.receive_message", return_value={
            "decision": "isolated", "reason": "catalog_unknown", "event_id": "a" * 32, "exit_code": 0,
        }), redirect_stdout(StringIO()):
    assert client_main() == 0
    source.assert_not_called()
    connection = client.return_value.__enter__.return_value
    connection.connect.assert_called_once_with(INTAKE_SOCKET_PATH)
    send.assert_called_once_with(connection, {"download": True, "intake_path": "/srv/Download file"})
assert relative_intake_path("/srv/execution", "downloads/alex", "/srv/execution/downloads/alex/example") == b"downloads/alex/example"
for request_path in ("/etc/example", "/srv/execution/downloads/alexander/example",
                     "/srv/execution/downloads/alex/../example", "/srv/execution/downloads/alex"):
    try:
        relative_intake_path("/srv/execution", "downloads/alex", request_path)
    except ValueError:
        pass
    else:
        raise AssertionError("Accepted a path outside the configured intake")
for invalid in ({"download_uids": [True]}, {"download_uids": [0]}, {"filesystem": "/srv/execution"},
                {"download_python": "true"}, {"download_graphical": "true"},
                {"download_libraries": [library, library]}, {"download_libraries": library},
                {"download_libraries": ["/etc/libsecret.so.1"]},
                {"download_libraries": ["/usr/lib/x86_64-linux-gnu/libc.so.6"]}):
    try:
        parse_policy({**download_policy, **invalid})
    except ValueError:
        pass
    else:
        raise AssertionError("Accepted invalid download policy")
for fields in ({"program": "../outside"}, {"program": "/bin/sh"}, {"uids": [True]}, {"contain_only": "true"},
               {"arguments": ["x" * 257]}, {"interactive": 1}, {"document": "yes"}, {"export": 1}, {"python": 1},
               {"libraries": ["/usr/lib/x86_64-linux-gnu/../x86_64-linux-gnu/libjq.so.1"]},
               {"libraries": ["libjq.so.1"]}, {"libraries": ["/usr/lib/x86_64-linux-gnu"]},
               {"libraries": [f"/usr/lib/x86_64-linux-gnu/libexample{i}.so.1" for i in range(17)]}):
    application = {**policy["applications"]["fixture"], **fields}
    try:
        parse_policy({**policy, "applications": {"fixture": application}})
    except ValueError:
        pass
    else:
        raise AssertionError(f"Invalid launch policy was accepted: {fields}")
with TemporaryDirectory() as directory:
    selected = Path(directory) / "selected document"
    selected.write_bytes(b"example\0document\xff")
    assert read_local_file(selected, DOCUMENT_LIMIT) == b"example\0document\xff"
    with selected.open("wb") as stream:
        stream.truncate(DOCUMENT_LIMIT + 1)
    for invalid in (selected, Path("/dev/zero")):
        try:
            read_local_file(invalid, DOCUMENT_LIMIT)
        except ValueError:
            pass
        else:
            raise AssertionError(f"Accepted invalid document {invalid}")
for payload in (b"", b"example\0document\xff"):
    with ExitStack() as stack:
        peer, worker = socket.socketpair()
        stack.enter_context(peer)
        stack.enter_context(worker)
        peer.sendall(DOCUMENT_LENGTH.pack(len(payload)) + payload)
        with receive_snapshot(worker, limit=DOCUMENT_LIMIT, name="test-document", timeout=3) as snapshot:
            assert snapshot.read() == payload
            assert fcntl.fcntl(snapshot.fileno(), fcntl.F_GET_SEALS) & IMMUTABLE_SEALS == IMMUTABLE_SEALS
        for invalid in (DOCUMENT_LENGTH.pack(DOCUMENT_LIMIT + 1), DOCUMENT_LENGTH.pack(1)):
            peer.sendall(invalid)
            if invalid == DOCUMENT_LENGTH.pack(1):
                peer.shutdown(socket.SHUT_WR)
            try:
                with receive_snapshot(worker, limit=DOCUMENT_LIMIT, name="test-document", timeout=3):
                    raise AssertionError("Accepted oversized or truncated document upload")
            except ValueError:
                pass
real_export_open = os.open

def reject_anonymous_export(path, flags, *args, **kwargs):
    if flags & os.O_TMPFILE == os.O_TMPFILE:
        raise OSError(errno.EOPNOTSUPP, "anonymous temporary files unavailable")
    return real_export_open(path, flags, *args, **kwargs)

for anonymous_unavailable in (False, True):
    open_hook = patch("all_os_openedr.launch_broker.os.open", side_effect=reject_anonymous_export)
    mount_hook = patch("all_os_openedr.launch_broker.supports_named_export", return_value=True)
    with ExitStack() as export_patches:
        if anonymous_unavailable:
            export_patches.enter_context(open_hook)
            export_patches.enter_context(mount_hook)
        with TemporaryDirectory() as directory:
            destination = Path(directory) / "edited document"
            payload = b"edited\0bytes\xff"
            peer, worker = socket.socketpair()
            with peer, worker:
                peer.sendall(payload)
                save_export(worker, destination, len(payload))
                assert peer.recv(1) == b"E"
                assert destination.read_bytes() == payload
                assert destination.stat().st_mode & 0o777 == 0o600
                assert read_export(destination) == payload
                staged = destination.with_name("staged output")
                replacement = destination.with_name("temporary output")
                staged.touch()
                replacement.write_bytes(payload)
                replacement.replace(staged)
                assert read_export(staged) == payload
                fifo = destination.with_name("output fifo")
                os.mkfifo(fifo)
                linked = destination.with_name("output hard link")
                os.link(staged, linked)
                alias = destination.with_name("linked document")
                alias.symlink_to(destination)
                for unsafe in (fifo, alias, linked, Path(directory)):
                    try:
                        read_export(unsafe)
                    except (OSError, ValueError):
                        pass
                    else:
                        raise AssertionError(f"Accepted non-regular or linked export: {unsafe}")
                for existing in (destination, alias):
                    peer.sendall(b"changed")
                    try:
                        save_export(worker, existing, 7)
                    except FileExistsError:
                        pass
                    else:
                        raise AssertionError("Export overwrote an existing path")
                    assert peer.recv(1) == b"E"
                    assert destination.read_bytes() == payload and alias.is_symlink()
                absent = destination.with_name("missing document")
                peer.sendall(b"partial")
                peer.shutdown(socket.SHUT_WR)
                try:
                    save_export(worker, absent, 8)
                except ValueError:
                    pass
                else:
                    raise AssertionError("Export accepted truncated data")
                assert not absent.exists()
            assert not list(Path(directory).glob(".openedr-export-*"))
            if anonymous_unavailable:
                Path(directory).chmod(0o755)
                connection = Mock()
                try:
                    save_export(connection, absent, 8)
                except PermissionError:
                    pass
                else:
                    raise AssertionError("Export accepted a nonprivate outbox on a filesystem without anonymous files")
                connection.sendall.assert_not_called()
                assert not absent.exists()
                assert not list(Path(directory).glob(".openedr-export-*"))
                Path(directory).chmod(0o700)
                with patch("all_os_openedr.launch_broker.supports_named_export", return_value=False):
                    try:
                        save_export(connection, absent, 8)
                    except OSError as error:
                        assert error.errno == errno.EOPNOTSUPP
                    else:
                        raise AssertionError("Used named staging on an unqualified filesystem")
                connection.sendall.assert_not_called()
                assert not list(Path(directory).glob(".openedr-export-*"))
    reply = {"decision": "isolated", "reason": "catalog_unknown", "event_id": "a" * 32, "exit_code": 0}
    validate_reply({**reply, "export_size": len(payload)}, True)
    for invalid in (reply, {**reply, "export_size": True}, {**reply, "export_size": DOCUMENT_LIMIT + 1}):
        try:
            validate_reply(invalid, True)
        except ValueError:
            pass
        else:
            raise AssertionError("Accepted an invalid export result")
with ExitStack() as stack:
    input_read, input_write = os.pipe()
    output_read, output_write = os.pipe()
    for fd in (input_read, input_write, output_read, output_write):
        stack.callback(os.close, fd)
    peer, worker = socket.socketpair()
    stack.enter_context(peer)
    stack.enter_context(worker)
    for fds in ((input_write, output_write), (input_read, input_write), (peer.fileno(), output_write),
                (input_read,), (input_read, output_write, peer.fileno()), (input_read, output_write)):
        fd_count = len(os.listdir("/proc/self/fd"))
        assert peer.sendmsg([b"I"], [(socket.SOL_SOCKET, socket.SCM_RIGHTS, array.array("i", fds))]) == 1
        try:
            with receive_pipes(worker) as (received_input, received_output):
                assert fds == (input_read, output_write)
                assert not any(os.get_inheritable(fd) for fd in (received_input, received_output))
                os.write(input_write, b"input")
                assert os.read(received_input, 5) == b"input"
                os.write(received_output, b"output")
                assert os.read(output_read, 6) == b"output"
        except ValueError:
            assert fds != (input_read, output_write)
        assert len(os.listdir("/proc/self/fd")) == fd_count
client, display = socket.socketpair()
assert not display_cancelled(lambda: False, lambda: False)
backend_closed = Mock(return_value=True)
assert display_cancelled(lambda: True, backend_closed)
backend_closed.assert_not_called()
try:
    display_cancelled(lambda: False, backend_closed)
except DisplayDisconnected:
    pass
else:
    raise AssertionError("A closed graphics backend must signal a display disconnect")
with client, display:
    try:
        validate_host_display(client.fileno(), os.getuid())
    except ValueError:
        assert client.getpeername() == ""
    else:
        raise AssertionError("Accepted an unnamed socket as the host display")
    display.sendall(struct.pack("=6I", 2, 12 << 16, 4, 1, (12 << 16) | 1, 2))
    wait_for_display(client)
    assert display.recv(12) == struct.pack("=3I", 1, 12 << 16, 2)
slow_display = Mock()
slow_display.recv.return_value = struct.pack("=6I", 2, 12 << 16, 4, 1, (12 << 16) | 1, 2)
with patch("all_os_openedr.nested_display.time.monotonic", side_effect=[0, 6]):
    wait_for_display(slow_display)
assert slow_display.settimeout.call_args_list[-2].args == (6,)
assert slow_display.settimeout.call_args_list[-1].args == (None,)
unresponsive_display = Mock()
with patch("all_os_openedr.nested_display.time.monotonic", side_effect=[0, 12]):
    try:
        wait_for_display(unresponsive_display)
    except TimeoutError:
        pass
    else:
        raise AssertionError("Accepted a nested Wayland display after its startup deadline")
unresponsive_display.recv.assert_not_called()
invalid_display = Mock()
invalid_display.recv.return_value = bytes(24)
try:
    wait_for_display(invalid_display)
except ValueError:
    pass
else:
    raise AssertionError("Accepted a malformed nested Wayland startup response")
with redirect_stdout(StringIO()) as rendered:
    print_output("cafÃ©\t\x1b]0;title\x07\r\n")
assert rendered.getvalue() == "cafÃ©\t?]0;title??\n"
peer, worker = socket.socketpair()
with peer, worker:
    send_message(peer, {"application": "fixture", "uid": 1000})
    with patch("all_os_openedr.launch_broker.emit"), patch("all_os_openedr.launch_broker.read_policy") as read:
        service(worker)
        assert receive_message(peer, 1)["reason"] == "invalid_request"
        read.assert_not_called()
peer, worker = socket.socketpair()
with peer, worker:
    send_message(peer, {"application": "fixture"})
    empty_policy = (*parse_policy(policy)[:3], {}, empty_download)
    with patch("all_os_openedr.launch_broker.read_policy", return_value=empty_policy), \
            patch("all_os_openedr.launch_broker.emit") as emit, patch("all_os_openedr.launch_broker.launch") as launch_app:
        service(worker)
        assert receive_message(peer, 1)["reason"] == "request_not_authorized"
        assert emit.call_args.args[0]["openedr_requester_uid"] == os.getuid()
        launch_app.assert_not_called()
requester = os.getuid()
staged_policy = ("/srv/execution", "uuid", None, {
    "fixture": {"program": "fixture", "uids": [requester], "arguments": []},
}, {})
for graphical in (False, True):
    app = {**staged_policy[3]["fixture"], "graphical": True, "graphical_session_seconds": 70}
    configured = (*staged_policy[:3], {"fixture": app}, {})
    peer, worker = socket.socketpair()
    with (peer, worker, patch("all_os_openedr.launch_broker.read_policy", return_value=configured),
          patch("all_os_openedr.launch_broker.os.getuid", return_value=requester + 1),
          patch("all_os_openedr.launch_broker.emit"),
          patch("all_os_openedr.launch_broker.receive_descriptors", return_value=nullcontext((3,))),
          patch("all_os_openedr.launch_broker.validate_host_display"),
          patch("all_os_openedr.launch_broker.launch", return_value=0) as launch_app):
        send_message(peer, {"application": "fixture", **({"graphical": True} if graphical else {})})
        service(worker)
        with peer.makefile("rb") as messages:
            if graphical:
                assert json.loads(messages.readline()) == {"ready_for_io": True}
            assert json.loads(messages.readline())["exit_code"] == 0
        assert launch_app.call_args.args[0].timeout == (70 if graphical else 30)
for outcome in ("isolated", "client_disconnected", "launch_policy_changed", "launch_policy_unavailable"):
    peer, worker = socket.socketpair()
    with peer, worker:
        send_message(peer, {"application": "fixture"})

        def run_staged(options, event, *, delegated, reporter, cancelled, libraries):
            assert delegated and not cancelled()
            try:
                options.check_launch_policy()
            except LaunchAuthorizationRejected as error:
                reporter(event, "blocked", str(error))
                return LAUNCH_FAILED
            if outcome == "client_disconnected":
                peer.close()
                assert cancelled()
                reporter(event, "blocked", "client_disconnected")
                return 125
            reporter(event, "isolated", "catalog_unknown")
            return 37

        current_policy = {
            "launch_policy_changed": (*staged_policy[:3], {}, {}),
            "launch_policy_unavailable": FileNotFoundError(),
        }.get(outcome, staged_policy)
        with patch("all_os_openedr.launch_broker.read_policy", side_effect=[staged_policy, current_policy]), \
                patch("all_os_openedr.launch_broker.os.getuid", return_value=requester + 1), \
                patch("all_os_openedr.launch_broker.emit") as emit, \
                patch("all_os_openedr.launch_broker.launch", side_effect=run_staged) as launch_app:
            service(worker)
            launch_app.assert_called_once()
            if outcome == "client_disconnected":
                assert emit.call_args.args[1:] == ("blocked", outcome)
            elif outcome == "isolated":
                assert receive_message(peer, 1)["exit_code"] == 37
            else:
                reply = receive_message(peer, 1)
                assert (reply["decision"], reply["reason"], reply["exit_code"]) == ("blocked", outcome, LAUNCH_FAILED)
export_policy = (*staged_policy[:3], {"fixture": {**staged_policy[3]["fixture"], "export": True}}, {})
export_revoked = (*staged_policy[:3], {"fixture": {**staged_policy[3]["fixture"], "export": False}}, {})
for current, catalog, blocks, reason in (
    (export_policy, "approved", (None, set()), None),
    (export_revoked, "approved", (None, set()), "launch_policy_changed"),
    (ValueError("invalid policy"), "approved", (None, set()), "launch_policy_unavailable"),
    (export_policy, "newer", (None, set()), "catalog_changed"),
    (export_policy, None, (None, set()), "catalog_unavailable"),
    (export_policy, "approved", ("new-blocks", {"sha256"}), "local_blocks_changed"),
    (export_policy, "approved", ValueError("invalid local blocks"), "local_blocks_unavailable"),
):
    peer, worker = socket.socketpair()
    with TemporaryDirectory() as temporary, peer, worker:
        records = []

        def finish_export(options, event, *, reporter, export, **kwargs):
            options.check_launch_policy()
            (Path(export) / "export").write_bytes(b"test export")
            event["openedr_executable_catalog_sha256"] = "approved"
            reporter(event, "isolated", "catalog_unknown")
            return 0

        with (patch("all_os_openedr.launch_broker.read_policy",
                    side_effect=[export_policy, export_policy, current]) as read_policy,
              patch("all_os_openedr.launch_broker.os.getuid", return_value=requester + 1),
              patch("all_os_openedr.launch_broker.EXPORT_DIRECTORY", temporary),
              patch("all_os_openedr.launch_broker.launch", side_effect=finish_export),
              patch("all_os_openedr.containment.read_launch_catalog", return_value=(catalog, {})),
              patch("all_os_openedr.containment.read_local_blocks", side_effect=[blocks]),
              ThreadPoolExecutor(max_workers=1) as executor):
            send_message(peer, {"application": "fixture", "export": True})
            result = executor.submit(service, worker, audit_sink=lambda raw: records.append(json.loads(raw)))
            assert receive_message(peer, 1) == {"ready_for_io": True}
            reply = receive_message(peer, 2)
            validate_reply(reply, True)
            if reason is None:
                assert reply["decision"] == "isolated" and reply["export_size"] == len(b"test export")
                peer.sendall(b"E")
                peer.settimeout(2)
                assert peer.recv(16) == b"test export"
            else:
                assert (reply["decision"], reply["reason"], reply["exit_code"]) == ("blocked", reason, LAUNCH_FAILED)
                assert "export_size" not in reply
                denied = records[-1]
                assert denied["openedr_event"] == "executable.export_denied"
                assert denied["openedr_event_id"] == reply["event_id"] != records[-2]["openedr_event_id"]
                assert denied["openedr_containment_launch_id"] == records[-2]["openedr_containment_launch_id"]
                assert records[-2]["openedr_containment_decision"] == "isolated"
            result.result(3)
            assert read_policy.call_count == 3 and not list(Path(temporary).iterdir())

terminal_output = TerminalOutput()
assert terminal_output.feed(b"\x1b[2") == b""
assert terminal_output.feed(b"Kline\r\n\x1b]52;ignored") == b"\x1b[2Kline\r\n"
assert terminal_output.feed(b"\x1b\\\x1bPignored\x1b\\\x1b[?25l\x1b[99999G\xe2\x82") == b""
assert terminal_output.feed(b"\xac", final=True) == "\u20ac".encode("utf-8")
assert terminal_output.feed(b"\x1b[2J\x1b[1;2H\x1b[3A\x1b[8m\x1b[81G\x1b[0J\x1b[33m") == b"\x1b[0K\x1b[33m"
assert terminal_output.feed(b"\x1b(") == b""
assert terminal_output.feed(b"Bvisible\x1b%G text") == b"visible text"
assert terminal_output.feed(b"\x1b(\x1b[31mred") == b"\x1b[31mred"
assert valid_dimensions(24, 80)
assert not valid_dimensions(True, 80)
assert not valid_dimensions(24, 1001)
for request in ({"download": "path"}, {"download": True, "application": "fixture"},
                {"download": True, "interactive": True, "graphical": True},
                {"download": True, "split_output": True},
                {"download": True, "interactive": True, "split_output": 1},
                {"application": "fixture", "interactive": True, "split_output": True},
                {"download": True, "interactive": True, "bash_operand": True},
                {"download": True, "interactive": True, "split_output": True, "bash_operand": "bash"},
                {"download": True, "interactive": True, "split_output": True, "bash_operand": True},
                {"download": True, "interactive": True, "split_output": True, "python_operand": True},
                {"download": True, "interactive": True, "split_output": True, "node_operand": True},
                {"download": True, "interactive": True, "split_output": True, "node_command": True},
                {"download": True, "interactive": True, "split_output": True, "node_stdin": "", "arguments": ["extra"]},
                {"download": True, "interactive": True, "split_output": True, "node_stdin": "-", "node_command": "eval"},
                {"download": True, "interactive": True, "split_output": True, "shell_stdin": "php", "shell_name": "other"},
                {"download": True, "interactive": True, "split_output": True, "shell_command": "php", "document": True},
                {"download": True, "interactive": True, "split_output": True, "perl_command": "eval"},
                {"download": True, "interactive": True, "split_output": True, "perl_stdin": "", "arguments": ["extra"]},
                {"download": True, "interactive": True, "split_output": True, "perl_stdin": "-", "perl_command": "e"},
                {"download": True, "interactive": True, "split_output": True, "perl_command": "E", "export": True},
                {"download": True, "interactive": True, "split_output": True, "ruby_command": 1},
                {"download": True, "interactive": True, "split_output": True, "ruby_stdin": "", "arguments": ["extra"]},
                {"download": True, "interactive": True, "split_output": True, "ruby_stdin": "-", "ruby_command": True},
                {"download": True, "interactive": True, "split_output": True, "ruby_command": True, "perl_command": "e"},
                {"download": True, "interactive": True, "split_output": True, "node_command": "print", "node_module": True},
                {"download": True, "interactive": True, "split_output": True, "node_command": "eval", "node_module": 1},
                {"download": True, "interactive": True, "split_output": True, "node_project": 1},
                {"download": True, "interactive": True, "split_output": True, "ruby_project": True},
                {"download": True, "interactive": True, "split_output": True, "ruby_project": True, "ruby_stdin": "-"},
                {"download": True, "interactive": True, "split_output": True, "node_project": True, "node_stdin": "-"},
                {"download": True, "interactive": True, "node_repl": True, "rows": False, "columns": 80},
                {"download": True, "interactive": True, "node_repl": True, "rows": 24, "columns": 80, "arguments": []},
                {"download": True, "interactive": True, "node_repl": True, "rows": 24, "columns": 1001},
                {"download": True, "interactive": True, "ruby_repl": True, "rows": False, "columns": 80},
                {"download": True, "interactive": True, "ruby_repl": True, "rows": 24, "columns": 80, "arguments": []},
                {"download": True, "interactive": True, "ruby_repl": True, "node_repl": True, "rows": 24, "columns": 80},
                {"download": True, "interactive": True, "zsh_repl": True, "rows": False, "columns": 80},
                {"download": True, "interactive": True, "zsh_repl": True, "rows": 24, "columns": 80, "arguments": []},
                {"download": True, "interactive": True, "zsh_repl": True, "ruby_repl": True, "rows": 24, "columns": 80},
                {"download": True, "interactive": True, "split_output": True, "node_operand": True,
                 "python_operand": True, "terminal_selection": "a" * 64},
                {"download": True, "interactive": True, "split_output": True, "python_operand": True,
                 "bash_operand": True, "terminal_selection": "a" * 64},
                {"download": True, "interactive": True, "python_command": True},
                {"download": True, "interactive": True, "split_output": True, "python_command": 1},
                {"download": True, "interactive": True, "split_output": True, "python_command": True, "export": True},
                {"download": True, "interactive": True, "python_stdin": "-"},
                {"download": True, "interactive": True, "split_output": True, "python_stdin": True},
                {"download": True, "interactive": True, "split_output": True, "python_stdin": "-", "python_command": True},
                {"download": True, "interactive": True, "split_output": True, "python_stdin": "", "arguments": ["extra"]},
                {"download": True, "interactive": True, "python_repl": "-"},
                {"download": True, "interactive": True, "split_output": True, "python_repl": True},
                {"download": True, "interactive": True, "split_output": True, "python_repl": "-", "python_stdin": "-"},
                {"download": True, "interactive": True, "split_output": True, "python_repl": "", "arguments": ["extra"]},
                {"download": True, "interactive": True, "python_module": "fixture"},
                {"download": True, "interactive": True, "split_output": True, "python_module": "fixture", "python_repl": "-"},
                {"download": True, "interactive": True, "split_output": True, "python_module": "../fixture"},
                {"download": True, "interactive": True, "split_output": True, "shell_command": "ksh", "arguments": ["test"]},
                {"download": True, "interactive": True, "split_output": True, "shell_command": "dash"},
                {"download": True, "interactive": True, "split_output": True, "shell_command": "bash",
                 "python_command": True, "arguments": ["test"]},
                {"download": True, "interactive": True, "split_output": True, "shell_stdin": "bash"},
                {"download": True, "interactive": True, "split_output": True, "shell_stdin": "dash", "shell_name": "-sh"},
                {"download": True, "interactive": True, "split_output": True, "shell_stdin": "ksh", "shell_name": "sh"},
                {"download": True, "interactive": True, "split_output": True, "shell_stdin": "dash", "shell_name": "sh",
                 "shell_command": "dash", "arguments": ["sh"]},
                {"download": True, "interactive": True, "split_output": True, "terminal_selection": "a" * 64},
                {"application": "fixture", "graphical": False}, {"application": "fixture", "graphical": "bad:1"},
                {"download": True, "export": "host-file"}, {"download": True, "path": "/host/file"},
                {"download": True, "intake_path": "/srv/execution/downloads/alex/test"},
                {"download": True, "libraries": [library]}, {"application": "fixture", "libraries": [library]},
                {"download": True, "python": True}, {"application": "fixture", "python": True},
                {"application": "fixture", "arguments": ["override"]},
                *({"download": True, "arguments": value} for value in
                  (None, "literal", [1], ["a\0b"], ["\udcff"], ["Ã©" * 129], [""] * 17))):
    peer, worker = socket.socketpair()
    with peer, worker:
        send_message(peer, request)
        with patch("all_os_openedr.launch_broker.emit"), patch("all_os_openedr.launch_broker.read_policy") as read:
            service(worker)
            assert receive_message(peer, 1)["reason"] == "invalid_request"
            read.assert_not_called()
with TemporaryDirectory() as temporary:
    root = Path(temporary)
    package = root / "workspace_fixture"
    package.mkdir()
    (package / "__init__.py").touch()
    (package / "__main__.py").write_text("from .helper import value\n", encoding="utf-8")
    helper = package / "helper.py"
    helper.write_text("value = 1\n", encoding="utf-8")
    (package / "caf\u00e9.txt").write_text("resource", encoding="utf-8")
    (root / "workspace_standalone").mkdir()
    (root / "workspace_standalone.py").write_text("print('standalone')\n", encoding="utf-8")
    previous = Path.cwd()
    try:
        os.chdir(root)
        contents = workspace_module_archive("workspace_fixture", (root,))
        assert contents == workspace_module_archive("workspace_fixture", (root,))
        assert contents != workspace_module_archive("workspace_fixture.helper", (root,))
        with sealed_snapshot("module-preview", (contents,)) as snapshot, \
                patch("all_os_openedr.containment.load_launch_catalog", return_value={}), \
                patch("all_os_openedr.containment.contain_snapshot", return_value=17) as contain:
            members = verify_workspace_module(snapshot, "workspace_fixture")
            assert members["workspace_fixture/helper.py"] == hashlib.sha256(helper.read_bytes()).hexdigest()
            options = SimpleNamespace(catalog=None, script_operand="python3.13", script_input=("module", "workspace_fixture"))
            event = {}
            assert launch_download(snapshot, options, event, reporter=lambda *_: None) == 17
            assert event["openedr_executable_format"] == "script"
            contain.assert_called_once()
            assert contain.call_args.kwargs["member_digests"] == set(members.values())
            with patch("all_os_openedr.containment.load_launch_catalog", return_value={
                    hashlib.sha256(contents).hexdigest(): "trusted",
                    members["workspace_fixture/helper.py"]: "untrusted",
            }), patch("all_os_openedr.containment.emit") as report:
                contain.reset_mock()
                assert launch_download(snapshot, options, {}, reporter=report) == LAUNCH_FAILED
                contain.assert_not_called()
                assert report.call_args.args[1:] == ("blocked", "catalog_denied")
                assert report.call_args.kwargs == {
                    "openedr_python_module_denied_member": "workspace_fixture/helper.py",
                    "openedr_python_module_denied_sha256": members["workspace_fixture/helper.py"],
                }
        with tempfile.TemporaryFile() as snapshot:
            snapshot.write(contents)
            snapshot.flush()
            verify_workspace_module(snapshot, "workspace_fixture")
            try:
                verify_workspace_module(snapshot, "workspace_fixture.helper")
            except ValueError:
                pass
            else:
                raise AssertionError("Accepted a module archive for the wrong entry point")
        helper.write_text("value = 2\n", encoding="utf-8")
        assert contents != workspace_module_archive("workspace_fixture", (root,))
        with tempfile.TemporaryFile() as snapshot:
            snapshot.write(workspace_module_archive("workspace_standalone", (root,)))
            snapshot.flush()
            verify_workspace_module(snapshot, "workspace_standalone")
        assert workspace_module_archive("workspace_fixture", ()) is None
    finally:
        os.chdir(previous)
with TemporaryDirectory() as directory:
    root = Path(directory)
    (root / "__main__.py").write_text("from example import value\nprint(value)\n", encoding="utf-8")
    (root / "example").mkdir()
    helper = root / "example/__init__.py"
    helper.write_text("value = 'ordinary archive'\n", encoding="utf-8")
    helper_digest = hashlib.sha256(helper.read_bytes()).hexdigest()
    for compressed, interpreter in ((False, None), (True, "/usr/bin/env python3")):
        archive = BytesIO()
        zipapp.create_archive(root, archive, interpreter=interpreter, compressed=compressed)
        with sealed_snapshot("zipapp-preview", (archive.getvalue(),)) as snapshot:
            offset = python_zipapp_start(snapshot, explicit=interpreter is None)
            assert offset == (0 if interpreter is None else len(b"#!/usr/bin/env python3\n"))
            members = verify_zipapp(snapshot, offset)
            assert set(members) == {"__main__.py", "example/__init__.py"}
            assert members["example/__init__.py"] == helper_digest
            options = SimpleNamespace(catalog=None, script_operand="python3.13" if interpreter is None else None)
            with patch("all_os_openedr.containment.load_launch_catalog", return_value={}), \
                    patch("all_os_openedr.containment.contain_snapshot", return_value=17) as contain:
                assert launch_download(snapshot, options, {}, reporter=Mock()) == 17
                assert contain.call_args.kwargs["member_digests"] == set(members.values())
                assert contain.call_args.kwargs["python_source_only"] is False
            with patch("all_os_openedr.containment.load_launch_catalog", return_value={helper_digest: "untrusted"}), \
                    patch("all_os_openedr.containment.contain_snapshot") as contain:
                report = Mock()
                assert launch_download(snapshot, options, {}, reporter=report) == LAUNCH_FAILED
                contain.assert_not_called()
                assert report.call_args.args[1:] == ("blocked", "catalog_denied")
                assert report.call_args.kwargs["openedr_python_archive_denied_sha256"] == helper_digest
    with sealed_snapshot("python-source-preview", (b"print('ordinary script')\n",)) as snapshot, \
            patch("all_os_openedr.containment.load_launch_catalog", return_value={}), \
            patch("all_os_openedr.containment.contain_snapshot", return_value=17) as contain:
        options = SimpleNamespace(catalog=None, script_operand="python3.13")
        assert launch_download(snapshot, options, {}, reporter=Mock()) == 17
        assert contain.call_args.kwargs["python_source_only"] is True
        assert contain.call_args.kwargs["member_digests"] == set()
    for entry in ("readme.txt", "__main__.pyc"):
        archive = BytesIO()
        with zipfile.ZipFile(archive, "w") as output:
            output.writestr(entry, "fixture")
        with sealed_snapshot("zipapp-preview", (archive.getvalue(),)) as snapshot:
            try:
                verify_zipapp(snapshot, 0)
            except ValueError:
                pass
            else:
                raise AssertionError("Accepted an unsupported Python application archive")
member_data = b"ordinary Python application resource"
encoder = zlib.compressobj(wbits=-zlib.MAX_WBITS)
encoded_member = encoder.compress(member_data) + encoder.flush()
assert inflate_zipapp_member(encoded_member, len(member_data)) == member_data
for size in (len(member_data) - 1, len(member_data) + 1):
    try:
        inflate_zipapp_member(encoded_member, size)
    except ValueError:
        pass
    else:
        raise AssertionError("Accepted a compressed member of a different length")
with TemporaryDirectory() as directory:
    root = Path(directory)
    entry = root / "entry.js"
    entry.write_bytes(b"import './local.mjs';\n")
    (root / "package.json").write_bytes(b'{"type":"module"}')
    dependency = root / "local.mjs"
    dependency.write_bytes(b"export const value = 1;\n")
    (root / ".env").write_bytes(b"hidden fixture")
    previous = Path.cwd()
    descriptor = os.open(root, os.O_PATH | os.O_DIRECTORY | os.O_CLOEXEC)
    sources = ExitStack()
    try:
        os.chdir(root)
        identity = file_identity(entry.stat())
        archive, members = capture_project(root, descriptor, entry.name, identity, sources)
        assert archive == capture_project(root, descriptor, entry.name, identity, sources)[0]
        with sealed_snapshot("node-project", (archive,)) as snapshot:
            name, files = read_project(snapshot)
            assert name == "entry.js" and set(files) == {"entry.js", "local.mjs", "package.json"}
            client, broker = socket.socketpair()
            with client, broker:
                send_descriptors(client, b"F", *members)
                verify_project_members(broker, descriptor, directory, os.getuid(), name, identity, files)
                altered = {**files, "local.mjs": b"export const value = 9;\n"}
                send_descriptors(client, b"F", *members)
                try:
                    verify_project_members(broker, descriptor, directory, os.getuid(), name, identity, altered)
                except ValueError:
                    pass
                else:
                    raise AssertionError("Accepted Node.js archive bytes different from the workspace file")
            options = SimpleNamespace(catalog=None, script_operand="node", script_input=("project", name, files))
            denied = hashlib.sha256(files["local.mjs"]).hexdigest()
            with patch("all_os_openedr.containment.load_launch_catalog", return_value={denied: "untrusted"}), \
                    patch("all_os_openedr.containment.contain_snapshot") as contain, \
                    patch("all_os_openedr.containment.emit") as report:
                assert launch_download(snapshot, options, {}, reporter=report) == LAUNCH_FAILED
                contain.assert_not_called()
                assert report.call_args.kwargs["openedr_node_project_denied_member"] == "local.mjs"
        for invalid in (archive[:-1], archive + b"x", archive.replace(b"entry.js", b"../x.mjs", 1)):
            with sealed_snapshot("invalid-node-project", (invalid,)) as snapshot:
                try:
                    read_project(snapshot)
                except ValueError:
                    pass
                else:
                    raise AssertionError("Accepted malformed Node.js project snapshot")
        dependency.write_bytes(b"export const value = 2;\n")
        assert capture_project(root, descriptor, entry.name, identity, sources)[0] != archive
        (root / "linked.mjs").symlink_to(dependency)
        try:
            capture_project(root, descriptor, entry.name, identity, sources)
        except OSError:
            pass
        else:
            raise AssertionError("Accepted symlink in Node.js project")
    finally:
        sources.close()
        os.close(descriptor)
        os.chdir(previous)

with TemporaryDirectory() as directory:
    root = Path(directory)
    entry = root / "main.rb"
    entry.write_bytes(b"#!/usr/bin/env ruby\nrequire_relative 'lib/helper'\n")
    (root / "lib").mkdir()
    helper = root / "lib/helper.rb"
    helper.write_bytes(b"VALUE = 42\n")
    (root / ".local.rb").write_bytes(b"hidden fixture")
    (root / "secret.txt").write_bytes(b"unselected fixture")
    descriptor = os.open(root, os.O_PATH | os.O_DIRECTORY | os.O_CLOEXEC)
    try:
        identity = file_identity(entry.stat())
        with ExitStack() as sources:
            archive, members = capture_project(root, descriptor, entry.name, identity, sources, runtime="ruby")
            grants = {"uids": [os.getuid()], "ruby_projects": {str(os.getuid()): [str(root)]}}
            with entry.open("rb") as stream, patch("all_os_openedr.launch_broker.read_policy", return_value=(grants,)):
                assert capture_ruby_selection(entry, descriptor, stream, identity, sources, direct=True)[0] == archive
                grants["ruby_projects"].clear()
                assert capture_ruby_selection(entry, descriptor, stream, identity, sources, direct=True) is None
                grants["ruby_projects"][str(os.getuid())] = [str(root)]
            with helper.open("rb") as stream, patch("all_os_openedr.launch_broker.read_policy", return_value=(grants,)):
                assert capture_ruby_selection(helper, descriptor, stream, file_identity(helper.stat()),
                                              sources, direct=True) is None
            with sealed_snapshot("ruby-project", (archive,)) as snapshot:
                name, files = read_project(snapshot, runtime="ruby")
                assert name == "main.rb" and set(files) == {"main.rb", "lib/helper.rb"}
                try:
                    read_project(snapshot)
                except ValueError:
                    pass
                else:
                    raise AssertionError("Accepted a Ruby archive as a Node.js project")
                client, broker = socket.socketpair()
                with client, broker:
                    send_descriptors(client, b"F", *members)
                    verify_project_members(broker, descriptor, directory, os.getuid(), name, identity, files)
                options = SimpleNamespace(catalog=None, script_operand="ruby", script_input=("project", name, files))
                dependency_digest = hashlib.sha256(files["lib/helper.rb"]).hexdigest()
                with patch("all_os_openedr.containment.load_launch_catalog", return_value={dependency_digest: "untrusted"}), \
                        patch("all_os_openedr.containment.contain_snapshot") as contain, \
                        patch("all_os_openedr.containment.emit") as report:
                    assert launch_download(snapshot, options, {}, reporter=report) == LAUNCH_FAILED
                    contain.assert_not_called()
                    assert report.call_args.args[1:] == ("blocked", "catalog_denied")
                    assert report.call_args.kwargs["openedr_ruby_project_denied_member"] == "lib/helper.rb"
                files["main.rb"] = b"#!/usr/bin/ruby -rfoo\n"
                with patch("all_os_openedr.containment.load_launch_catalog", return_value={}), \
                        patch("all_os_openedr.containment.contain_snapshot") as contain, \
                        patch("all_os_openedr.containment.emit") as report:
                    assert launch_download(snapshot, options, {}, reporter=report) == LAUNCH_FAILED
                    contain.assert_not_called()
                    assert report.call_args.args[1:] == ("blocked", "unsupported_program")
    finally:
        os.close(descriptor)


intake_path = f"{policy['filesystem']}/downloads/alex/test"
intake_request = {"download": True, "intake_path": intake_path}
with patch("all_os_openedr.launch_broker.PEER", SimpleNamespace(size=struct.calcsize("=iII"),
                                                              unpack=lambda _: (42, 1000, 1000))), \
        patch("all_os_openedr.launch_broker.os.getuid", return_value=999), \
        patch("all_os_openedr.launch_broker.emit"), \
        patch("all_os_openedr.launch_broker.read_policy", return_value=parse_policy(intake_policy)), \
        patch("all_os_openedr.launch_broker.intake_snapshot", return_value=nullcontext("sealed")) as snapshot, \
        patch("all_os_openedr.launch_broker.launch_download", return_value=0) as run_download:
    peer, worker = socket.socketpair()
    with peer, worker:
        send_message(peer, {"download": True})
        service(worker, intake_only=True)
        assert receive_message(peer, 1)["reason"] == "invalid_request"
        snapshot.assert_not_called()
    peer, worker = socket.socketpair()
    with peer, worker:
        send_message(peer, intake_request)
        service(worker, intake_only=True)
        assert receive_message(peer, 1)["exit_code"] == 0
        snapshot.assert_called_once_with(policy["filesystem"], policy["uuid"], "downloads/alex", intake_path, 1000,
                                         identity=None, require_executable=False, appimage_limit=MAX_EXECUTABLE_SIZE)
        assert run_download.call_args.args[0] == "sealed"
    shell_request = {**intake_request, "intake_shell": True, "interactive": True, "split_output": True,
                     "terminal_selection": "a" * 64}
    for change in ({"terminal_selection": None}, {"split_output": False}, {"bash_operand": True}):
        peer, worker = socket.socketpair()
        with peer, worker:
            send_message(peer, {**shell_request, **change})
            service(worker, intake_only=True)
            assert receive_message(peer, 1)["reason"] == "invalid_request"
    for data, interpreter in ((b"printf hello\n", "bash"), (b"#!/bin/dash\nexit 0\n", None),
                              (b"\x7fELF example", None), (b"printf binary\0", "blocked")):
        peer, worker = socket.socketpair()
        with (peer, worker, sealed_snapshot("intake-shell-test", (data,)) as sealed,
              patch("all_os_openedr.launch_broker.intake_snapshot", return_value=nullcontext(sealed)) as opened,
              patch("all_os_openedr.launch_broker.receive_pipes", return_value=nullcontext((3, 4, 5)))):
            run_download.reset_mock()
            send_message(peer, shell_request)
            service(worker, intake_only=True)
            opened.assert_called_once_with(policy["filesystem"], policy["uuid"], "downloads/alex", intake_path, 1000,
                                           identity="a" * 64, require_executable=True, appimage_limit=MAX_EXECUTABLE_SIZE)
            if interpreter == "blocked":
                assert receive_message(peer, 1)["reason"] == "invalid_download_intake"
                run_download.assert_not_called()
            else:
                ready = b'{"ready_for_io":true}\n'
                assert peer.recv(len(ready)) == ready
                assert receive_message(peer, 1)["exit_code"] == 0
                assert run_download.call_args.args[1].script_operand == interpreter
    for grants, graphical, expected in (([1000], True, True), ([1001], True, False), ([1000], False, False)):
        configured = parse_policy({**intake_policy, "download_uids": [1000, 1001],
                                   "download_graphical": True, "download_x11_uids": grants,
                                   "download_graphical_session_seconds": 90})
        peer, worker = socket.socketpair()
        with peer, worker, patch("all_os_openedr.launch_broker.read_policy", return_value=configured), \
                patch("all_os_openedr.launch_broker.receive_descriptors", return_value=nullcontext((3,))), \
                patch("all_os_openedr.launch_broker.validate_host_display"):
            send_message(peer, {**intake_request, **({"graphical": True} if graphical else {})})
            service(worker, intake_only=True)
            if graphical:
                assert peer.recv(len(b'{"ready_for_io":true}\n')) == b'{"ready_for_io":true}\n'
            assert receive_message(peer, 1)["exit_code"] == 0
            assert run_download.call_args.args[1].x11 is expected
            assert run_download.call_args.args[1].timeout == (90 if graphical else 30)
    for source in (b"printf hello\0\n", b"printf '\xe9'\n"):
        peer, worker = socket.socketpair()
        def upload_shell_source(connection, **options):
            assert receive_message(peer, 1) == {"ready_for_io": True}
            peer.sendall(DOCUMENT_LENGTH.pack(len(source)) + source)
            return receive_snapshot(connection, **options)

        with peer, worker, patch("all_os_openedr.launch_broker.receive_snapshot", side_effect=upload_shell_source):
            run_download.reset_mock()
            send_message(peer, {"download": True, "interactive": True, "split_output": True,
                                "shell_stdin": "dash", "shell_name": "sh"})
            service(worker)
            assert receive_message(peer, 1)["reason"] == "invalid_download"
            run_download.assert_not_called()
    arguments = ["--mode=batch", "words with spaces", "", "cafÃ©", "$(literal)"]
    for protected in (False, True):
        peer, worker = socket.socketpair()
        def receive_download(*args, **kwargs):
            assert receive_message(peer, 1) == {"ready_for_io": True}
            return nullcontext("uploaded")

        with peer, worker, patch("all_os_openedr.launch_broker.receive_snapshot", side_effect=receive_download):
            request = intake_request if protected else {"download": True}
            send_message(peer, {**request, "arguments": arguments})
            service(worker, intake_only=protected)
            assert receive_message(peer, 1)["exit_code"] == 0
            assert run_download.call_args.args[0] == ("sealed" if protected else "uploaded")
            assert run_download.call_args.args[1].arguments == arguments
    for key in ("document", "export"):
        for protected in (False, True):
            peer, worker = socket.socketpair()
            with peer, worker:
                snapshot.reset_mock()
                run_download.reset_mock()
                request = intake_request if protected else {"download": True}
                send_message(peer, {**request, key: True})
                service(worker, intake_only=protected)
                assert receive_message(peer, 1)["reason"] == f"{key}_not_allowed"
                snapshot.assert_not_called()
                run_download.assert_not_called()
with TemporaryDirectory() as directory:
    from all_os_openedr.launch_broker import PROTECTED_INTAKE_SCRIPT, select_terminal
    source_file = Path(directory) / "selected"
    protected_policy = parse_policy({**intake_policy, "download_graphical": True})
    with Path(sys.executable).open("rb") as program:
        elf_header = program.read(32)
    for payload, expected in ((b"#!/bin/sh\nexit 0\n", "script"), (elf_header, "elf"), (b"ordinary text", None)):
        source_file.write_bytes(payload)
        identity = file_identity(source_file.stat())
        with (source_file.open("rb") as source,
              patch("all_os_openedr.launch_broker.PEER", SimpleNamespace(size=struct.calcsize("=iII"),
                                                                        unpack=lambda _: (42, 1000, 1000))),
              patch("all_os_openedr.launch_broker.os.getuid", return_value=999),
              patch("all_os_openedr.launch_broker.read_policy", return_value=protected_policy),
              patch("all_os_openedr.launch_broker.intake_source",
                    return_value=nullcontext((source, source_file.stat()))) as opened,
              patch("all_os_openedr.launch_broker.launch_download") as launch):
            for token, kind in (("0"*64, None), (identity, expected)):
                source.seek(0)
                peer, worker = socket.socketpair()
                with peer, worker:
                    send_message(peer, {"intake_file_kind": intake_path, "terminal_selection": token})
                    service(worker, intake_only=True)
                    assert receive_message(peer, 1) == {"kind": kind}
            opened.assert_called_with(policy["filesystem"], policy["uuid"], "downloads/alex", intake_path, 1000)
            opened.reset_mock()
            with patch("all_os_openedr.launch_broker.os.getuid", return_value=1000):
                peer, worker = socket.socketpair()
                with peer, worker:
                    send_message(peer, {"intake_file_kind": intake_path, "terminal_selection": identity})
                    service(worker, intake_only=True)
                    assert receive_message(peer, 1) == {"kind": None}
            opened.assert_not_called()
            launch.assert_not_called()
        with (patch("all_os_openedr.launch_broker.identify_terminal_selection", return_value=(0, identity)),
              patch("all_os_openedr.launch_broker.query_intake_file_kind", return_value="script") as query,
              redirect_stdout(StringIO()) as selection):
            assert select_terminal(intake_path, file_manager=True) == PROTECTED_INTAKE_SCRIPT
        query.assert_called_once_with(intake_path, identity)
        assert selection.getvalue().strip() == identity

viewer = {**policy["applications"]["fixture"], "document": True, "contain_only": True, "intake_document": "text"}
for duration in (30, 70, 600):
    application = {**policy["applications"]["fixture"], "graphical": True, "graphical_session_seconds": duration}
    assert parse_policy({**policy, "applications": {"fixture": application}})[3]["fixture"] == application
for overrides in ({"graphical": False, "graphical_session_seconds": 70},
                  *({"graphical": True, "graphical_session_seconds": value} for value in (True, 29, 601, "70"))):
    try:
        parse_policy({**policy, "applications": {"fixture": {**policy["applications"]["fixture"], **overrides}}})
    except ValueError:
        pass
    else:
        raise AssertionError("Accepted an invalid named graphical session")
for overrides in ({"document": False}, {"contain_only": False}, {"intake_document": "html"}, {"uids": [1001]},
                  {"graphical": True, "graphical_session_seconds": 120},
                  {"viewer_session_seconds": 120}, {"x11": True}, {"graphical": True, "x11": "true"},
                  *({"graphical": True, "viewer_session_seconds": value} for value in (True, 29, 601, "120"))):
    try:
        parse_policy({**intake_policy, "applications": {"viewer": {**viewer, **overrides}}})
    except ValueError:
        pass
    else:
        raise AssertionError("Accepted an invalid intake viewer")
viewer_policy = {**intake_policy, "applications": {"viewer": viewer}}
default_viewer = {**viewer, "desktop_default": True, "interactive": True}
assert parse_policy({**viewer_policy, "applications": {"viewer": default_viewer}})[3]["viewer"]["desktop_default"]
for applications in ({"viewer": {**default_viewer, "interactive": False}},
                     {"one": default_viewer, "two": default_viewer}):
    try:
        parse_policy({**viewer_policy, "applications": applications})
    except ValueError:
        pass
    else:
        raise AssertionError("Accepted an invalid default desktop viewer configuration")
with TemporaryDirectory() as temporary:
    root = Path(temporary)
    folder = root / "intake"
    folder.mkdir()
    text_file = folder / "selected.txt"
    text_file.write_text("Selected document", encoding="utf-8")
    pdf_file = folder / "selected.pdf"
    pdf_file.write_bytes(b"%PDF-1.7\n")
    uid = os.getuid()
    chosen_viewers = {
        "read-text": {**default_viewer, "uids": [uid]},
        "read-pdf": {**default_viewer, "uids": [uid], "intake_document": "pdf", "graphical": True},
    }
    downloads = {**empty_download, "uids": [uid], "intakes": {str(uid): "intake"}, "graphical": True}
    selected_policy = (str(root), policy["uuid"], policy["catalog"], chosen_viewers, downloads)
    with patch("all_os_openedr.launch_broker.read_policy", return_value=selected_policy), \
            patch("all_os_openedr.launch_broker.grp.getgrnam", return_value=SimpleNamespace(gr_gid=os.getegid())):
        assert client_main(["--match-desktop-activation", str(root / "outside.txt")]) == INTAKE_NOT_ENROLLED
        assert client_main(["--match-desktop-open", str(text_file)]) == 0
        for document, route, action, viewer_name in (
            (text_file, DESKTOP_TEXT_DOCUMENT, "--interactive", "read-text"),
            (pdf_file, DESKTOP_GRAPHICAL_DOCUMENT, "--graphical", "read-pdf"),
        ):
            with redirect_stdout(StringIO()) as selector_output:
                assert client_main(["--match-desktop-activation", str(document)]) == route
            token = selector_output.getvalue().strip()
            with patch("all_os_openedr.launch_broker.client_main", return_value=0) as launch_document:
                assert run_desktop_document(token, str(document)) == 0
                launch_document.assert_called_once_with([action, f"--intake-document={document}", viewer_name],
                                                        input_enabled=False, expected_document=file_identity(document.stat()),
                                                        report_success=False, announce_viewer=False)
                launch_document.reset_mock()
                if action == "--graphical":
                    chosen_viewers[viewer_name]["x11"] = True
                    with redirect_stderr(StringIO()):
                        assert run_desktop_document(token, str(document)) == LAUNCH_FAILED
                    launch_document.assert_not_called()
                    chosen_viewers[viewer_name].pop("x11")
                document.write_bytes(b"replacement selection")
                with redirect_stderr(StringIO()) as diagnostic:
                    assert run_desktop_document(token, str(document)) == LAUNCH_FAILED
                assert "could not verify the selected document" in diagnostic.getvalue()
                launch_document.assert_not_called()
document_request = {"application": "viewer", "intake_document": f"{intake_path}.txt",
                    "document_selection": "a" * 64, "document": True}
with TemporaryDirectory() as temporary:
    viewer_input = Path(temporary) / "report.txt"
    viewer_input.write_bytes(b"Selected document")
    with viewer_input.open("rb") as document:
        def run_viewer(options, event, *, reporter, **io):
            assert options.require_trusted
            assert options.arguments == viewer["arguments"]
            assert len(io["documents"]) == 1
            assert os.pread(io["documents"][0], DOCUMENT_LIMIT, 0) == b"Selected document"
            assert "export" not in io
            assert options.timeout == (120 if "display" in io else 30)
            if "display" in io:
                options.announce_ready()
            reporter(event, "isolated", "delegated_launch")
            return 0

        with patch("all_os_openedr.launch_broker.PEER", SimpleNamespace(size=struct.calcsize("=iII"),
                                                                      unpack=lambda _: (42, 1000, 1000))), \
                patch("all_os_openedr.launch_broker.os.getuid", return_value=999), \
                patch("all_os_openedr.launch_broker.emit"), \
                patch("all_os_openedr.launch_broker.intake_snapshot", return_value=nullcontext(document)) as snapshot, \
                patch("all_os_openedr.launch_broker.launch", side_effect=run_viewer) as launch_viewer, \
                patch("all_os_openedr.launch_broker.receive_snapshot") as upload:
            for request, protected, configured, result in (
                (document_request, True, viewer_policy, "delegated_launch"),
                (document_request, False, viewer_policy, "invalid_request"),
                ({"application": "viewer", "document": True}, False, viewer_policy, "intake_document_not_allowed"),
                ({**document_request, "document_count": 2}, True, viewer_policy, "invalid_request"),
                ({"application": "viewer", "document_count": 2}, False, viewer_policy, "invalid_request"),
                ({"application": "viewer", "document": True, "document_count": 3}, False, viewer_policy, "invalid_request"),
                ({"application": "viewer", "document": True, "document_count": 2.0}, False, viewer_policy, "invalid_request"),
                ({**document_request, "viewer_ready": True}, True, viewer_policy, "invalid_request"),
                ({**document_request, "graphical": True, "viewer_ready": False}, True, viewer_policy, "invalid_request"),
                ({**document_request, "graphical": True, "viewer_session_seconds": 120}, True, viewer_policy, "invalid_request"),
                ({**document_request, "export": True}, True, viewer_policy, "invalid_request"),
                ({**document_request, "document_selection": None}, True, viewer_policy, "invalid_request"),
                (document_request, True, {**viewer_policy, "download_pending_uids": [1000]}, "request_not_authorized"),
                (document_request, True, {**viewer_policy, "applications": {"viewer": {**viewer, "intake_document": "pdf"}}},
                 "invalid_document"),
            ):
                peer, worker = socket.socketpair()
                with peer, worker, patch("all_os_openedr.launch_broker.read_policy", return_value=parse_policy(configured)):
                    send_message(peer, request)
                    service(worker, intake_only=protected)
                    assert receive_message(peer, 1)["reason"] == result
            launch_viewer.assert_called_once()
            upload.assert_not_called()
            snapshot.assert_called_with(policy["filesystem"], policy["uuid"], "downloads/alex", document_request["intake_document"],
                                        1000, identity="a" * 64, limit=DOCUMENT_LIMIT)

            def establish_viewer_audit_session(uid):
                snapshot.assert_not_called()
                assert uid == 999
                return 17

            for x11 in (False, True):
                snapshot.reset_mock()
                graphical_viewer = {**viewer, "graphical": True, "viewer_session_seconds": 120, "x11": x11}
                configured = parse_policy({**viewer_policy, "applications": {"viewer": graphical_viewer}})
                peer, worker = socket.socketpair()
                with peer, worker, patch("all_os_openedr.launch_broker.read_policy", return_value=configured), \
                        patch("all_os_openedr.launch_broker.receive_descriptors", return_value=nullcontext((3,))), \
                        patch("all_os_openedr.launch_broker.validate_host_display"), \
                        patch.dict(os.environ, {"OPENEDR_CONTAINMENT_AUDIT": "1"}), \
                        patch("all_os_openedr.launch_broker.start_audit_session", side_effect=establish_viewer_audit_session):
                    send_message(peer, {**document_request, "graphical": True, "viewer_ready": True})
                    service(worker, intake_only=True)
                    assert peer.recv(len(b'{"ready_for_io":true}\n')) == b'{"ready_for_io":true}\n'
                    assert peer.recv(1) == b"R"
                    assert receive_message(peer, 1, prefix=peer.recv(1))["reason"] == "delegated_launch"
                    assert launch_viewer.call_args.args[0].x11 is x11
                    assert launch_viewer.call_args.args[1]["openedr_containment_audit_session"] == 17
for duration in (30, 600):
    assert parse_policy({**download_policy, "download_graphical": True,
                         "download_graphical_session_seconds": duration})[-1]["graphical_session_seconds"] == duration
for invalid in (True, "120", 29, 601):
    try:
        parse_policy({**download_policy, "download_graphical": True, "download_graphical_session_seconds": invalid})
    except ValueError:
        pass
    else:
        raise AssertionError("Accepted an invalid graphical download session limit")
try:
    parse_policy({**download_policy, "download_graphical_session_seconds": 90})
except ValueError:
    pass
else:
    raise AssertionError("Accepted a session limit without graphical download permission")
for key in ("document", "export", "shell_tools"):
    assert parse_policy({**download_policy, f"download_{key}_uids": [1000]})[-1][f"{key}_uids"] == [1000]
    for invalid in (True, [True], [1001], [1000, 1000]):
        try:
            parse_policy({**download_policy, f"download_{key}_uids": invalid})
        except ValueError:
            pass
        else:
            raise AssertionError("Accepted invalid download grant")
peer, worker = socket.socketpair()
with peer, worker:
    try:
        send_message(peer, {"download": True, "arguments": ["Ã©" * 128] * 16})
    except ValueError:
        pass
    else:
        raise AssertionError("An oversized launch request was sent")
    peer.sendall(b" " * MAX_MESSAGE + b"\n")
    try:
        receive_message(worker, 1)
    except ValueError:
        pass
    else:
        raise AssertionError("An oversized launch request was accepted")
health_report = {"broker": "ready", "ima": "enforcing"}
with patch("all_os_openedr.launch_broker.receive_message", return_value={"health": True}), \
        patch("all_os_openedr.launch_broker.send_message") as send, \
        patch("all_os_openedr.launch_broker.emit"), \
        patch("all_os_openedr.launch_broker.probe_broker", return_value=health_report) as probe:
    service(SimpleNamespace(getsockopt=lambda *_: PEER.pack(100, 1000, 1000)))
    assert send.call_args.args[1]["reason"] == "request_not_authorized"
    probe.assert_not_called()
    service(SimpleNamespace(getsockopt=lambda *_: PEER.pack(100, 0, 0)))
    assert send.call_args.args[1] == health_report
    probe.assert_called_once_with()
with patch("all_os_openedr.launch_broker.receive_message", return_value={"intake_health": True}), \
        patch("all_os_openedr.launch_broker.send_message") as send, patch("all_os_openedr.launch_broker.emit"), \
        patch("all_os_openedr.launch_broker.probe_broker", return_value=health_report) as probe:
    service(SimpleNamespace(getsockopt=lambda *_: PEER.pack(100, 1000, 1000)), intake_only=True)
    assert send.call_args.args[1]["reason"] == "request_not_authorized"
    probe.assert_not_called()
    service(SimpleNamespace(getsockopt=lambda *_: PEER.pack(100, 0, 0)), intake_only=True)
    assert send.call_args.args[1] == health_report
    probe.assert_called_once_with(intake_only=True)
for intake_only in (False, True):
    health_key = "intake_health" if intake_only else "health"
    root_peer = SimpleNamespace(getsockopt=lambda *_: PEER.pack(100, 0, 0))
    user_peer = SimpleNamespace(getsockopt=lambda *_: PEER.pack(100, 1000, 1000))
    enrollment = {"uids": [1000], "arguments": [], "intakes": {"1000": "intake-1000"}}
    with patch("all_os_openedr.launch_broker.receive_message", side_effect=(
                {health_key: True}, {"download": True, **({"intake_path": "sample"} if intake_only else {})},
            )), patch("all_os_openedr.launch_broker.send_message") as send, \
            patch("all_os_openedr.launch_broker.read_policy", return_value=(
                "/srv/execution", "uuid", "/etc/catalog.json", {}, enrollment,
            )), patch("all_os_openedr.launch_broker.os.getuid", return_value=900), \
            patch("all_os_openedr.launch_broker.write_record", side_effect=OSError("Audit sink full")) as audit, \
            patch("all_os_openedr.launch_broker.emit", side_effect=OSError("Audit sink full")), \
            patch("all_os_openedr.launch_broker.probe_broker") as probe, \
            patch("all_os_openedr.launch_broker.launch_download") as launch_attempt:
        service(root_peer, intake_only=intake_only)
        assert send.call_args.args[1] == {"broker": "audit_unavailable", "ima": "unknown"}
        assert audit.call_args.args[0]["openedr_event"] == "executable.broker_audit_probe"
        probe.assert_not_called()
        send.reset_mock()
        service(user_peer, intake_only=intake_only)
        send.assert_called_once()
        assert send.call_args.args[1]["decision"] == "blocked"
        assert send.call_args.args[1]["reason"] == "audit_unavailable"
        assert send.call_args.args[1]["exit_code"] == 125
        assert audit.call_args.args[0]["openedr_event"] == "executable.launch_requested"
        launch_attempt.assert_not_called()
with patch("all_os_openedr.launch_broker.read_policy", return_value=(
            "/srv/execution", "uuid", None, {}, {"intakes": {"1000": "intake-1000", "1001": "intake-1001"}})), \
        patch("all_os_openedr.launch_broker.select_filesystem", return_value=(Path("/srv/execution"), 2, "uuid")), \
        patch("all_os_openedr.launch_broker.intake_mount_flags", side_effect=(os.ST_NOEXEC, 0)) as flags, \
        patch("all_os_openedr.launch_broker.read_launch_catalog", return_value=("digest", {})) as catalog_check, \
        patch("all_os_openedr.launch_broker.read_local_blocks", return_value=(None, set())) as block_check, \
        patch("all_os_openedr.launch_broker.stop_control") as control_check, \
        patch("all_os_openedr.launch_broker.sandbox", return_value=(37, "isolated", 99)) as canary:
    assert probe_broker(intake_only=True)["broker"] == "intake_executable"
    canary.assert_not_called()
    flags.side_effect = OSError
    assert probe_broker(intake_only=True)["broker"] == "intake_unavailable"
    flags.side_effect = None
    flags.return_value = os.ST_NOEXEC
    catalog_check.return_value = (None, {})
    assert probe_broker(intake_only=True)["broker"] == "catalog_invalid"
    canary.assert_not_called()
    catalog_check.return_value = ("digest", {})
    block_check.side_effect = ValueError("required_local_executable_blocks_missing")
    assert probe_broker(intake_only=True)["broker"] == "local_blocks_unavailable"
    canary.assert_not_called()
    block_check.side_effect = None
    control_check.return_value.__enter__.return_value = None
    assert probe_broker(intake_only=True)["broker"] == "control_unavailable"
    canary.assert_not_called()
    control_check.return_value.__enter__.return_value = object()
    assert probe_broker(intake_only=True)["broker"] == "ready"
    canary.assert_called_once()
    assert canary.call_args.args[3] == ("python3.13", ())
    marker, = canary.call_args.args[1]
    assert Path(marker).parent == Path("/tmp") and Path(marker).name.startswith("openedr-health-")
    assert not Path(marker).exists()
    for code, state in ((38, "network_isolation_failed"), (39, "process_isolation_failed"),
                        (40, "filesystem_isolation_failed"), (1, "canary_failed")):
        canary.return_value = (code, "isolated", 99)
        assert probe_broker(intake_only=True)["broker"] == state
from all_os_openedr.launch_broker import HEALTH_CANARY

health_program = "/run/openedr/program"
health_marker = "/tmp/openedr-health-fixture"
for visible, readonly in (
        ({"/etc/passwd"}, {"/", health_program}),
        ({health_marker}, {"/", health_program}),
        (set(), {health_program}),
        (set(), {"/"})):
    with (patch.object(sys, "argv", [health_program, health_marker]),
          patch.object(os.path, "lexists", side_effect=visible.__contains__),
          patch.object(os, "statvfs", side_effect=lambda path:
                       SimpleNamespace(f_flag=os.ST_RDONLY if path in readonly else 0)),
          patch("builtins.open") as scratch):
        try:
            exec(HEALTH_CANARY, {})
        except SystemExit as result:
            assert result.code == 40
        else:
            raise AssertionError("The broker health canary accepted an invalid filesystem layout")
        scratch.assert_not_called()

isolation_denied = PermissionError(errno.EPERM, "sandbox denied")
for socket_result, pidfd_result, code in (
    (isolation_denied, isolation_denied, 37),
    (OSError(errno.EAFNOSUPPORT, "family unavailable"), isolation_denied, 38),
    (Mock(), isolation_denied, 38),
    (isolation_denied, 17, 39),
):
    with patch.object(sys, "argv", [health_program, health_marker]), \
            patch.object(os, "statvfs", return_value=SimpleNamespace(f_flag=os.ST_RDONLY)), \
            patch("os.path.lexists", return_value=False), patch("builtins.open", return_value=StringIO()), \
            patch("socket.socket", side_effect=[isolation_denied, socket_result]) as open_socket, \
            patch.object(os, "pidfd_open", side_effect=[pidfd_result]) as open_pidfd, patch("os.close") as close_fd:
        try:
            exec(HEALTH_CANARY, {})
        except SystemExit as result:
            assert result.code == code
        else:
            raise AssertionError("The broker health canary did not produce a result")
        assert open_socket.call_args_list == [call(socket.AF_INET), call(socket.AF_INET6)]
        if code == 38:
            open_pidfd.assert_not_called()
        else:
            open_pidfd.assert_called_once_with(os.getpid())
        if isinstance(socket_result, Mock):
            socket_result.close.assert_called_once_with()
        if code == 39:
            close_fd.assert_called_once_with(17)
record = b'{"openedr_source":"all-os-openedr","openedr_event":"executable.launch_requested"}\n'
launch_record_stat = SimpleNamespace(st_mode=0o100640, st_uid=0, st_nlink=1, st_size=0)
with patch("all_os_openedr.launch_records.exclusive_log"), \
        patch("all_os_openedr.launch_records.os.open", side_effect=(10, 11)), \
        patch("all_os_openedr.launch_records.os.fstat", return_value=launch_record_stat), \
        patch("all_os_openedr.launch_records.os.write", return_value=len(record)), \
        patch("all_os_openedr.launch_records.os.close"), \
        patch("all_os_openedr.launch_records.os.fsync") as sync:
    append_launch_record(Path("launches.jsonl"), record)
    assert sync.call_args_list == [call(10), call(11)]
with patch("all_os_openedr.launch_broker.read_policy", return_value=(
            None, "None", "/var/lib/openedr/verdicts.json", {}, {"catalog_target": "a" * 32})), \
        patch("all_os_openedr.containment.trusted_file", side_effect=ValueError("unsafe catalog path")) as catalog_check, \
        patch("all_os_openedr.launch_broker.sandbox") as canary:
    assert probe_broker()["broker"] == "catalog_invalid"
    catalog_check.assert_called_once_with(Path("/var/lib/openedr/verdicts.json"))
    canary.assert_not_called()
with patch("all_os_openedr.endpoint_health.socket.socket") as client, \
        patch("all_os_openedr.endpoint_health.receive_message") as receive, \
        patch("all_os_openedr.endpoint_health.send_message") as send:
    connection = client.return_value.__enter__.return_value
    connection.getsockopt.return_value = PEER.pack(1, 1000, 1000)
    assert broker_health() == ("broker_peer_untrusted", "unknown")
    receive.assert_not_called()
    connection.getsockopt.return_value = PEER.pack(1, 0, 0)
    receive.return_value = {"broker": [], "ima": "enforcing"}
    assert broker_health() == ("broker_protocol_error", "unknown")
    receive.return_value = {"broker": "ready", "ima": "unknown"}
    assert broker_health(intake=True) == ("ready", "unknown")
    for state in ("network_isolation_failed", "process_isolation_failed", "filesystem_isolation_failed"):
        receive.return_value = {"broker": state, "ima": "unknown"}
        assert broker_health(intake=True) == (state, "unknown")
    connection.connect.assert_called_with(INTAKE_SOCKET_PATH)
    send.assert_called_with(connection, {"intake_health": True})
with patch("all_os_openedr.endpoint_health.read_policy", return_value=(None, "None", None, {}, {})), \
        patch("all_os_openedr.endpoint_health.broker_health") as broker:
    assert intake_broker_health() == "not_configured"
    assert native_health() == "not_configured"
    broker.assert_not_called()
with TemporaryDirectory() as temporary:
    path = Path(temporary) / "ima-policy"
    volume = "30c11f3f-3966-4df6-aa4b-053e47ccd02a"
    intake = {"intakes": {"1000": "intake-1000", "1001": "intake-1001"}}
    with (patch("all_os_openedr.endpoint_health.read_policy", return_value=(temporary, volume, "", {}, intake)),
          patch("all_os_openedr.endpoint_health.BOOT_POLICY", path),
          patch("all_os_openedr.endpoint_health.trusted_file"),
          patch("all_os_openedr.endpoint_health.pwd.getpwnam", return_value=SimpleNamespace(pw_uid=900)),
          patch("all_os_openedr.endpoint_health.pwd.getpwuid", side_effect=lambda uid: SimpleNamespace(pw_uid=uid)),
          patch("all_os_openedr.endpoint_health.native_canaries") as canaries,
          patch("all_os_openedr.endpoint_health.observe_native") as run_probe):
        canaries.return_value.__enter__.return_value = (path.with_name("approved"), path.with_name("unsigned"))
        path.write_bytes(boot_policy_bytes(volume, 900))
        assert native_health() == "not_configured"
        intake["native"] = True
        intake["pending_uids"] = [1001]
        assert native_health() == "pending_activation"
        intake.pop("pending_uids")
        run_probe.side_effect = [NATIVE_ALLOWED, NATIVE_ALLOWED, NATIVE_ALLOWED]
        assert native_health() == "not_enforced"
        run_probe.side_effect = [NATIVE_ALLOWED, NATIVE_ALLOWED, NATIVE_DENIED, NATIVE_ALLOWED, NATIVE_DENIED]
        assert native_health() == "boot_policy_mismatch"
        path.write_bytes(boot_policy_bytes(volume, 900, (1000, 1001)))
        intake.pop("native")
        run_probe.reset_mock()
        run_probe.side_effect = [NATIVE_ALLOWED, NATIVE_ALLOWED, NATIVE_DENIED, NATIVE_ALLOWED, NATIVE_DENIED]
        assert native_health() == "enforcing"
        assert [entry.args[1].pw_uid for entry in run_probe.call_args_list] == [900, 1000, 1000, 1001, 1001]
        run_probe.side_effect = subprocess.TimeoutExpired("native probe", 1)
        assert native_health() == "checks_incomplete"
    with (patch("all_os_openedr.endpoint_health.read_policy", return_value=(temporary, volume, "", {}, intake)),
          patch("all_os_openedr.endpoint_health.select_filesystem", return_value=(Path(temporary), 1, volume)),
          patch("all_os_openedr.endpoint_health.verify_probes", return_value=Path(temporary)),
          patch("all_os_openedr.endpoint_health.intake_mount_flags", return_value=os.ST_NOEXEC),
          patch("all_os_openedr.endpoint_health.pwd.getpwnam", return_value=SimpleNamespace(pw_uid=900)),
          patch("all_os_openedr.endpoint_health.pwd.getpwuid", side_effect=lambda uid: SimpleNamespace(pw_uid=uid)),
          patch("all_os_openedr.endpoint_health.observe_read") as read_probe):
        read_probe.side_effect = ("allowed", "allowed", "denied", "allowed", "denied")
        assert intake_read_health() == "intake_read_enforcing"
        read_probe.side_effect = ("allowed", "allowed", "denied", "allowed", "allowed")
        assert intake_read_health() == "intake_read_not_enforced"
with TemporaryDirectory() as temporary:
    state_file = Path(temporary) / "wazuh-agentd.state"
    state_file.write_bytes(b"status='connected'\n")
    state_mtime = 1_767_225_600_500_000_000  # 2026-01-01 00:00:00.500000 UTC
    os.utime(state_file, ns=(state_mtime, state_mtime))
    with patch("all_os_openedr.endpoint_health.WAZUH_STATE", state_file), \
            patch("all_os_openedr.endpoint_health.pwd.getpwnam", return_value=SimpleNamespace(pw_uid=os.getuid())), \
            patch("all_os_openedr.endpoint_health.time.time", return_value=state_file.stat().st_mtime + 31):
        assert forwarder_health() == "state_stale"
        state_mtime += 20_000_000_000
        os.utime(state_file, ns=(state_mtime, state_mtime))
        systemd_runtime = Path(temporary) / "systemd"
        with patch("all_os_openedr.endpoint_health.SYSTEMD_RUNTIME", systemd_runtime):
            assert forwarder_health() == "connected"
            systemd_runtime.mkdir()
            with patch("all_os_openedr.endpoint_health.subprocess.run") as unit:
                for state, expected in {
                    "active": "connected",
                    "inactive": "service_inactive",
                    "failed": "service_inactive",
                    "activating": "service_unavailable",
                }.items():
                    unit.side_effect = [
                        SimpleNamespace(stdout=f"LoadState=loaded\nActiveState={state}\n"),
                        SimpleNamespace(stdout=f"t {state_mtime // 1000 - 1}\n"),
                    ]
                    assert forwarder_health() == expected
                active_unit = SimpleNamespace(stdout="LoadState=loaded\nActiveState=active\n")
                for timestamp, expected in (
                    (f"t {state_mtime // 1000 + 1}", "state_stale"),
                    (f"t {state_mtime // 1000}", "connected"),
                    ("t 0", "service_unavailable"),
                    ("", "service_unavailable"),
                    ("s unknown", "service_unavailable"),
                ):
                    unit.side_effect = [active_unit, SimpleNamespace(stdout=timestamp)]
                    assert forwarder_health() == expected
                unit.side_effect = [active_unit, subprocess.TimeoutExpired("busctl", 3)]
                assert forwarder_health() == "service_unavailable"
                unit.side_effect = [SimpleNamespace(stdout="LoadState=not-found\nActiveState=inactive\n")]
                assert forwarder_health() == "service_unavailable"
                unit.side_effect = subprocess.TimeoutExpired("systemctl", 3)
                assert forwarder_health() == "service_unavailable"
        state_file.chmod(0o666)
        assert forwarder_health() == "state_invalid"
with tempfile.TemporaryDirectory() as directory:
    policy = Path(directory) / "all-os-openedr-workspace"
    root = "all_os_openedr.endpoint_health"
    with (patch(f"{root}.WORKSPACE_POLICY", policy), patch(f"{root}.trusted_file"),
          patch(f"{root}.active_workspace_profiles", return_value=set()) as profiles,
          patch(f"{root}.kernel_restricts_folder_reads", return_value=True) as query,
          patch(f"{root}.read_policy", return_value=(None, None, None, {}, {})) as launch_policy):
        assert workspace_health() == "not_configured"
        policy.write_text(render_workspace_interpreters(["/home/test/Workspace"]) + "\n")
        assert workspace_health() == "profile_not_enforced"
        profiles.return_value = workspace_profile_labels()
        assert workspace_health() == "enforcing"
        launch_policy.return_value[-1].update({
            "folders": {
                "1000": ["/home/test/Downloads", "/home/test/Workspace/nested"],
                "1001": ["/home/pending/Workspace"],
            },
            "pending_uids": [1001],
        })
        assert workspace_health() == "workspace_not_covered"
        policy.write_text(render_workspace_interpreters(["/home/test/Workspace", "/home/test/Downloads"]) + "\n")
        launch_policy.return_value[-1].update(node_uids=[1001, 1002], perl_uids=[1001])
        assert workspace_health() == "enforcing"
        launch_policy.return_value[-1].update(node_uids=[1000], perl_uids=[1000])
        assert workspace_health() == "interpreter_not_covered"
        policy.write_text(render_workspace_interpreters(["/home/test/Workspace", "/home/test/Downloads"], include_node=True) + "\n")
        assert workspace_health() == "interpreter_not_covered"
        policy.write_text(render_workspace_interpreters(
            ["/home/test/Workspace", "/home/test/Downloads"], include_node=True, include_perl=True
        ) + "\n")
        assert workspace_health() == "enforcing"
        del launch_policy.return_value[-1]["node_uids"]
        del launch_policy.return_value[-1]["perl_uids"]
        launch_policy.return_value[-1]["folders"]["1000"].append("/home/test/Workspace-other")
        assert workspace_health() == "workspace_not_covered"
        policy.write_text(render_workspace_interpreters(
            ["/home/test/Workspace", "/home/test/Workspace-other", "/home/test/Downloads", "/home/test/Retired"]
        ) + "\n")
        assert workspace_health() == "enforcing"
        query.assert_called_with({Path("/home/test/Downloads"), Path("/home/test/Workspace/nested"),
                                  Path("/home/test/Workspace-other")}, standalone=True)
        query.return_value = False
        assert workspace_health() == "kernel_rule_mismatch"
        query.side_effect = OSError("AppArmor policy queries unavailable")
        assert workspace_health() == "profile_unverified"
        query.side_effect = None
        query.return_value = True
        profiles.return_value = {label.replace("(enforce)", "(complain)") for label in profiles.return_value}
        assert workspace_health() == "profile_not_enforced"
        profiles.return_value = workspace_profile_labels()
        marker = policy.parent / "disable" / policy.name
        marker.parent.mkdir()
        marker.symlink_to(policy)
        assert workspace_health() == "profile_not_enforced"
        marker.unlink()
        profiles.side_effect = PermissionError()
        assert workspace_health() == "profile_unverified"
        profiles.side_effect = None
        policy.write_text("invalid profile")
        assert workspace_health() == "policy_unverified"
        policy.unlink()
        assert workspace_health() == "policy_unverified"
        profiles.return_value = set()
        assert workspace_health() == "workspace_not_covered"
        profiles.side_effect = FileNotFoundError()
        assert workspace_health() == "workspace_not_covered"
        del launch_policy.return_value[-1]["folders"]["1000"]
        assert workspace_health() == "not_configured"
        launch_policy.side_effect = ValueError("Invalid launch policy")
        assert workspace_health() == "policy_unverified"
with patch("all_os_openedr.endpoint_health.broker_health", return_value=("ready", "enforcing")), \
        patch("all_os_openedr.endpoint_health.intake_broker_health", return_value="not_configured"), \
        patch("all_os_openedr.endpoint_health.native_health", return_value="not_configured"), \
        patch("all_os_openedr.endpoint_health.signed_stop_health", return_value="clear"), \
        patch("all_os_openedr.endpoint_health.workspace_health", return_value="not_configured"), \
        patch("all_os_openedr.endpoint_health.forwarder_health", return_value="connected"), \
        patch("all_os_openedr.endpoint_health.sensor_health",
              side_effect=({"tcp": "active"}, {"tcp": "active", "dns": "disabled"},
                           {"tcp": "inactive", "dns": "disabled"}, {"tcp": "not_installed", "dns": "masked"})):
    with patch("all_os_openedr.endpoint_health.forwarder_health", return_value="disconnected"):
        degraded = sample()
    assert degraded["openedr_health_status"] == "degraded" and degraded["openedr_health_ima"] == "enforcing"
    assert degraded["openedr_health_local"] == "ready" and degraded["openedr_health_forwarder"] == "disconnected"
    healthy = sample()
    assert healthy["openedr_health_status"] == healthy["openedr_health_local"] == "ready"
    sensor_failure = sample()
    assert sensor_failure["openedr_health_status"] == sensor_failure["openedr_health_sensors"] == "degraded"
    assert sensor_failure["openedr_health_local"] == "degraded"
    assert sensor_failure["openedr_health_forwarder"] == "connected"
    assert sensor_failure["openedr_health_sensor_tcp"] == "inactive"
    assert sensor_failure["openedr_health_sensor_dns"] == "disabled"
    missing_sensor = sample()
    assert missing_sensor["openedr_health_sensors"] == "degraded"
    assert missing_sensor["openedr_health_sensor_tcp"] == "not_installed"
    with (patch("all_os_openedr.endpoint_health.sensor_health", return_value={"tcp": "active"}),
          patch("all_os_openedr.endpoint_health.forwarder_health", return_value="disconnected"),
          patch("all_os_openedr.endpoint_health.workspace_health", return_value="workspace_not_covered")):
        workspace_failure = sample()
    assert workspace_failure["openedr_health_workspace"] == "workspace_not_covered"
    assert workspace_failure["openedr_health_local"] == "degraded"
    with (patch("all_os_openedr.endpoint_health.sensor_health", return_value={"process": "active"}),
          patch("all_os_openedr.endpoint_health.forwarder_health", return_value="disconnected")):
        for socket_field, check, response in (
                ("broker", "broker_health", ("filesystem_isolation_failed", "enforcing")),
                ("intake", "intake_broker_health", "filesystem_isolation_failed")):
            with patch(f"all_os_openedr.endpoint_health.{check}", return_value=response):
                isolation_failure = sample()
            assert isolation_failure[f"openedr_health_{socket_field}"] == "filesystem_isolation_failed"
            assert isolation_failure["openedr_health_local"] == "degraded"
            assert isolation_failure["openedr_health_forwarder"] == "disconnected"
    with (patch("all_os_openedr.endpoint_health.sensor_health", return_value={"process": "active"}),
          patch("all_os_openedr.endpoint_health.approval_health", return_value="denied_approval_present")):
        approval_failure = sample()
    assert approval_failure["openedr_health_ima_approvals"] == "denied_approval_present"
    assert approval_failure["openedr_health_local"] == "degraded"
    with (patch("all_os_openedr.endpoint_health.sensor_health", return_value={"process": "active"}),
          patch("all_os_openedr.endpoint_health.forwarder_health", return_value="disconnected"),
          patch("all_os_openedr.endpoint_health.signed_stop_health", return_value="pending")):
        pending_stop = sample()
    assert pending_stop["openedr_health_signed_stops"] == "pending"
    assert pending_stop["openedr_health_local"] == "degraded"
with patch("all_os_openedr.endpoint_health.broker_health", return_value=("ready", "enforcing")), \
        patch("all_os_openedr.endpoint_health.intake_broker_health", side_effect=("broker_unavailable", "ready")), \
        patch("all_os_openedr.endpoint_health.native_health", return_value="enforcing"), \
        patch("all_os_openedr.endpoint_health.workspace_health", return_value="not_configured"), \
        patch("all_os_openedr.endpoint_health.forwarder_health", return_value="connected"), \
        patch("all_os_openedr.endpoint_health.sensor_health", return_value={"process": "active"}):
    intake_failure = sample()
    assert intake_failure["openedr_health_status"] == intake_failure["openedr_health_local"] == "degraded"
    assert intake_failure["openedr_health_broker"] == "ready"
    assert intake_failure["openedr_health_intake"] == "broker_unavailable"
    assert sample()["openedr_health_status"] == "ready"
with (patch("all_os_openedr.endpoint_health.broker_health", return_value=("ready", "intake_read_required")),
      patch("all_os_openedr.endpoint_health.intake_broker_health", return_value="ready"),
      patch("all_os_openedr.endpoint_health.intake_read_health", return_value="intake_read_enforcing"),
      patch("all_os_openedr.endpoint_health.native_health", side_effect=("not_enforced", "enforcing")),
      patch("all_os_openedr.endpoint_health.workspace_health", return_value="not_configured"),
      patch("all_os_openedr.endpoint_health.forwarder_health", return_value="connected"),
      patch("all_os_openedr.endpoint_health.sensor_health", return_value={"process": "active"})):
    failed = sample()
    assert failed["openedr_health_ima"] == "intake_read_enforcing"
    assert failed["openedr_health_native"] == "not_enforced"
    assert failed["openedr_health_status"] == failed["openedr_health_local"] == "degraded"
    assert sample()["openedr_health_status"] == "ready"
sensor_cases = {
    "process": ("loaded", "disabled", "inactive", "dead"),
    "file_provenance": ("loaded", "enabled", "active", "running"),
    "dns": ("loaded", "disabled", "inactive", "dead"),
    "protocol": ("loaded", "enabled", "activating", "auto-restart"),
    "executable": ("masked", "masked", "inactive", "dead"),
    "lifecycle": ("not-found", "", "inactive", "dead"),
    "removable_copies": ("loaded", "enabled", "failed", "failed"),
}
sensor_output = "\n\n".join(
    f"Id={SENSORS[name]}\nLoadState={load}\nUnitFileState={enabled}\nActiveState={active}\nSubState={sub}"
    for name, (load, enabled, active, sub) in sensor_cases.items()
)
with patch("all_os_openedr.endpoint_health.subprocess.run", return_value=SimpleNamespace(stdout=sensor_output)):
    states = sensor_health()
    assert list(states) == list(SENSORS)
    assert states["process"] == "disabled"
    assert (states["file_provenance"], states["dns"], states["protocol"], states["executable"],
            states["lifecycle"], states["removable_copies"], states["containment_audit"]) == (
                "active", "disabled", "restarting", "masked", "not_installed", "failed", "unavailable",
            )
packaged_profiles = {}
for name, unit in SENSORS.items():
    for line in (Path("packaging/debian") / unit).read_text().splitlines():
        if line.startswith("AppArmorProfile="):
            packaged_profiles[name] = line.split("=", 1)[1].removeprefix("-")
assert SENSOR_PROFILES == packaged_profiles

for name, profile in packaged_profiles.items():
    service = (
        f"Id={SENSORS[name]}\nLoadState=loaded\nUnitFileState=enabled\n"
        "ActiveState=active\nSubState=running\nMainPID=123"
    )
    for label, status in (
        (f"{profile} (enforce)\n", "active"),
        (f"{profile} (complain)\n", "profile_not_enforced"),
        ("unconfined\n", "profile_not_enforced"),
        ("other-profile (enforce)\n", "profile_not_enforced"),
        ("", "profile_unverified"),
        (PermissionError("unreadable proc attr"), "profile_unverified"),
    ):
        labels = {"side_effect": label} if isinstance(label, Exception) else {"return_value": label}
        with patch("all_os_openedr.endpoint_health.subprocess.run", return_value=SimpleNamespace(stdout=service)), \
                patch("all_os_openedr.endpoint_health.Path.read_text", **labels) as read_label:
            states = sensor_health()
            assert states[name] == status
            assert states["process"] == "unavailable"
            assert read_label.call_count == 1
with patch("all_os_openedr.endpoint_health.pwd.getpwnam", side_effect=lambda name: SimpleNamespace(
        pw_uid={"tester": 1000, "openedr-broker": 999, "outside": 1001}[name])) as users, \
        patch("all_os_openedr.endpoint_health.read_policy", return_value=(
            "/srv/execution", "uuid", None, {}, {"intakes": {"1000": "downloads"}})), \
        patch("all_os_openedr.endpoint_health.select_filesystem", return_value=(Path("/srv/execution"), 2, "uuid")) as fs, \
        patch("all_os_openedr.endpoint_health.intake_mount_flags", return_value=os.ST_NOEXEC) as mount, \
        patch("all_os_openedr.endpoint_health.verify_probes", return_value=Path("/srv/execution/.openedr-health")) as probes, \
        patch("all_os_openedr.endpoint_health.observe_read") as read:
    read.side_effect = ("allowed", "denied", "allowed")
    assert intake_health("tester") == {
        "status": "ready", "noexec": True, "probe_status": "checked", "account_approved_read": "allowed",
        "account_unsigned_read": "denied", "broker_unsigned_read": "allowed",
    }
    assert [call.args[1].pw_uid for call in read.call_args_list] == [1000, 1000, 999]
    read.side_effect = ("allowed", "allowed", "allowed")
    assert intake_health("tester")["status"] == "degraded"
    read.side_effect = ("allowed", "denied", "denied")
    assert intake_health("tester")["status"] == "degraded"
    mount.assert_called_with(Path("/srv/execution"), 2, "downloads")
    mount.return_value = 0
    read.side_effect = ("allowed", "denied", "allowed")
    assert intake_health("tester")["status"] == "degraded"
    probes.side_effect = FileNotFoundError
    missing = intake_health("tester")
    assert missing["status"] == "degraded" and missing["probe_status"] == "probes_unavailable"
    assert missing["account_unsigned_read"] == "not_checked"
    mount.side_effect = OSError
    assert intake_health("tester")["probe_status"] == "intake_unavailable"
    mount.side_effect = None
    users.side_effect = (SimpleNamespace(pw_uid=1000), KeyError("openedr-broker"))
    assert intake_health("tester")["probe_status"] == "broker_unavailable"
    fs.side_effect = ValueError
    users.side_effect = (SimpleNamespace(pw_uid=1000), SimpleNamespace(pw_uid=1001))
    assert intake_health("tester")["probe_status"] == "volume_unavailable"
    try:
        intake_health("outside")
    except ValueError:
        pass
    else:
        raise AssertionError("Intake health accepted an unenrolled account")
containment = ElementTree.parse(integration / "containment-localfile.xml")
containment_activity = ElementTree.parse(integration / "containment-audit-localfile.xml")
for feed in (containment, containment_activity):
    assert feed.findtext("only-future-events") == "no"
    assert feed.find("only-future-events").get("max-size") == "16MB"
assert containment.findtext("location") == "/var/log/all-os-openedr-containment/launches.jsonl"
assert containment.findtext("log_format") == "json"
launch_rules = ElementTree.parse(integration / "110100-openedr_rules.xml")
assert re.fullmatch(launch_rules.findtext("rule[@id='110129']/field"), policy_receipt["openedr_event"])
assert launch_rules.findtext("rule[@id='110130']/if_sid") == "110129"
assert launch_rules.findtext("rule[@id='110141']/if_sid") == "110129"
assert re.fullmatch(launch_rules.findtext("rule[@id='110141']/field[@name='openedr_policy_reason']"),
                    "ima_reconciliation_failed")
assert re.fullmatch(launch_rules.findtext("rule[@id='110131']/field"), mounted["openedr_event"])
assert re.fullmatch(launch_rules.findtext("rule[@id='110127']/field"), degraded["openedr_event"])
assert re.fullmatch(launch_rules.findtext("rule[@id='110128']/field"), degraded["openedr_health_status"])
assert re.fullmatch(launch_rules.findtext("rule[@id='110128']/field"), sensor_failure["openedr_health_status"])
assert launch_rules.findtext("rule[@id='110128']/if_sid") == "110127"
for rule_id, record in (("110142", degraded), ("110143", sensor_failure),
                        ("110143", intake_failure), ("110143", workspace_failure)):
    health_rule = launch_rules.find(f"rule[@id='{rule_id}']")
    assert health_rule.findtext("if_sid") == "110128"
    assert all(re.fullmatch(field.text, record[field.attrib["name"]]) for field in health_rule.findall("field"))
workspace_rules = launch_rules.find("rule[@id='110144']")
assert workspace_rules.findtext("if_sid") == "110143"
assert re.fullmatch(workspace_rules.findtext("field[@name='openedr_health_workspace']"), "kernel_rule_mismatch")
assert not re.fullmatch(workspace_rules.findtext("field[@name='openedr_health_workspace']"), "workspace_not_covered")
health_feed = ElementTree.parse(integration / "health-localfile.xml")
assert health_feed.findtext("location") == "/var/log/all-os-openedr-health/checks.jsonl"
assert health_feed.findtext("log_format") == "json"
assert health_feed.findtext("only-future-events") == "no"
assert health_feed.find("only-future-events").get("max-size") == "2MB"
assert launch_rules.find("rule[@id='110120']/field").attrib["name"] == "openedr_event"
assert launch_rules.findtext("rule[@id='110121']/if_sid") == "110120"
assert launch_rules.findtext("rule[@id='110122']/if_sid") == "110120"
assert re.fullmatch(launch_rules.findtext("rule[@id='110123']/field"), creation["openedr_event"])
assert re.fullmatch(launch_rules.findtext("rule[@id='110145']/field"), "executable.export_denied")
assert re.fullmatch(launch_rules.findtext("rule[@id='110124']/field"), network["openedr_event"])
samba_feed = ElementTree.parse(integration / "samba-localfile.xml")
assert samba_feed.findtext("location") == "/var/log/samba/openedr-share-audit.log"
assert samba_feed.findtext("log_format") == "syslog"
samba_rules = ElementTree.parse(integration / "110114-openedr-samba_rules.xml")
mutation_mask = re.compile(samba_rules.findtext("rule[@id='110117']/field[@name='openedr_samba.access']"))
write_access = 0x2 | 0x4 | 0x10 | 0x40 | 0x100 | 0x10000 | 0x40000 | 0x80000 | 0x10000000 | 0x40000000
for bit in range(32):
    assert bool(mutation_mask.fullmatch(f"{1 << bit:#x}")) == bool(write_access & (1 << bit))
assert not mutation_mask.fullmatch("0x120089")
assert mutation_mask.fullmatch("0x12019f")
dedicated_indices = ["openedr-alerts-v1-*"]
template = json.loads((integration / "openedr-index-template.json").read_text())
assert template["index_patterns"] == dedicated_indices
assert template["template"]["mappings"]["dynamic"] is False
assert template["version"] >= 2
fields = template["template"]["mappings"]["properties"]["data"]["properties"]
assert fields["openedr_health_sensors"]["type"] == "keyword"
assert fields["openedr_health_intake"]["type"] == "keyword"
assert fields["openedr_health_native"]["type"] == "keyword"
assert fields["openedr_health_workspace"]["type"] == "keyword"
assert all(fields[f"openedr_health_sensor_{name}"]["type"] == "keyword" for name in SENSORS)
for key, field_type in (
    ("openedr_network_socket_id", "keyword"),
    ("openedr_network_namespace", "long"),
    ("openedr_network_local_ip", "ip"),
    ("openedr_network_remote_ip", "ip"),
    ("openedr_network_remote_port", "integer"),
    ("openedr_network_transport", "keyword"),
    ("openedr_network_attribution", "keyword"),
    ("openedr_application_protocol", "keyword"),
    ("openedr_request_path", "keyword"),
    ("openedr_dns_name", "keyword"),
    ("openedr_dns_type", "keyword"),
    ("openedr_process_id", "keyword"),
    ("openedr_parent_process_id", "keyword"),
    ("openedr_stream_id", "keyword"),
    ("openedr_kernel_monotonic_ns", "long"),
    ("openedr_wait_status", "long"),
    ("openedr_thread_group_leader", "boolean"),
    ("openedr_missing_events", "long"),
    ("openedr_response_lease", "keyword"),
    ("openedr_response_deadline_ms", "long"),
    ("openedr_response_file_sha256", "keyword"),
    ("openedr_response_volume_uuid", "keyword"),
    ("openedr_response_process_pid", "long"),
    ("openedr_response_process_uid", "long"),
    ("openedr_response_process_boot_id", "keyword"),
    ("openedr_response_process_actor_id", "keyword"),
    ("openedr_response_process_unit", "keyword"),
    ("openedr_health_status", "keyword"),
    ("openedr_health_local", "keyword"),
    ("openedr_health_broker", "keyword"),
    ("openedr_health_ima", "keyword"),
    ("openedr_health_forwarder", "keyword"),
    ("openedr_policy_revision", "long"),
    ("openedr_policy_signer", "keyword"),
    ("openedr_policy_result", "keyword"),
    ("openedr_policy_ima_revoked", "integer"),
    ("openedr_policy_target", "keyword"),
    ("openedr_policy_reason", "keyword"),
    ("openedr_file_mount_device", "keyword"),
    ("openedr_file_filesystem_uuid", "keyword"),
    ("openedr_device_id", "keyword"),
    ("openedr_device_number", "keyword"),
    ("openedr_device_mount_id", "long"),
    ("openedr_device_mount_number", "keyword"),
    ("openedr_copy_direction", "keyword"),
    ("openedr_copy_bytes", "long"),
    ("openedr_copy_source_id", "keyword"),
    ("openedr_copy_destination_offset", "long"),
    ("openedr_file_actor_id", "keyword"),
    ("openedr_file_object_id", "keyword"),
    ("openedr_file_mask", "long"),
    ("openedr_file_notification_id", "keyword"),
    ("openedr_file_observed_uid", "long"),
    ("openedr_file_old_path", "keyword"),
    ("openedr_executable_sha256", "keyword"),
    ("openedr_executable_verdict", "keyword"),
    ("openedr_executable_size", "long"),
    ("openedr_executable_volume_uuid", "keyword"),
    ("openedr_ima_auid", "long"),
    ("openedr_ima_cause", "keyword"),
    ("openedr_containment_decision", "keyword"),
    ("openedr_containment_reason", "keyword"),
    ("openedr_containment_interpreter", "keyword"),
    ("openedr_containment_exit_code", "integer"),
    ("openedr_containment_pid", "long"),
    ("openedr_containment_application", "keyword"),
    ("openedr_containment_launch_id", "keyword"),
    ("openedr_containment_pid_namespace", "long"),
    ("openedr_containment_monitor_pid", "long"),
    ("openedr_containment_fork_after_ns", "long"),
    ("openedr_containment_fork_before_ns", "long"),
    ("openedr_containment_audit_session", "long"),
    ("openedr_containment_activity_class", "keyword"),
    ("openedr_containment_activity_operation", "keyword"),
    ("openedr_containment_activity_result", "keyword"),
    ("openedr_containment_activity_errno", "integer"),
    ("openedr_containment_activity_file_access", "keyword"),
    ("openedr_containment_activity_socket_family", "keyword"),
    ("openedr_requester_uid", "long"),
):
    assert fields[key]["type"] == field_type
for role in ("reader", "writer"):
    policy = json.loads((integration / f"openedr-{role}-role.json").read_text())
    assert [permission["index_patterns"] for permission in policy["index_permissions"]] == [dedicated_indices]
retention = json.loads((integration / "openedr-retention-policy.json").read_text())
assert [entry["index_patterns"] for entry in retention["policy"]["ism_template"]] == [dedicated_indices]
PY
if sh packaging/macos/install.sh; then
    printf 'The macOS stub unexpectedly reported success.\n' >&2
    exit 1
else
    test "$?" -eq 2
fi
sh packaging/debian/build.sh 0.1.0-ci "$work"
package="$work/all-os-openedr_0.1.0-ci_all.deb"
test "$(dpkg-deb --field "$package" Version)" = '0.1.0~ci'
selector_version=$(sh packaging/debian/nautilus-intake/build-local.sh --selector-version)
bash_selector_version=$(sh packaging/debian/bash-containment/build-local.sh --selector-version)
bash_operand_version=$(sh packaging/debian/bash-containment/build-local.sh --operand-version)
bash_source_policy_version=$(sh packaging/debian/bash-containment/build-local.sh --source-policy-version)
bash_startup_policy_version=$(sh packaging/debian/bash-containment/build-local.sh --startup-policy-version)
bash_python_operand_version=$(sh packaging/debian/bash-containment/build-local.sh --python-operand-version)
bash_node_operand_version=$(sh packaging/debian/bash-containment/build-local.sh --node-operand-version)
bash_perl_operand_version=$(sh packaging/debian/bash-containment/build-local.sh --perl-operand-version)
bash_ruby_operand_version=$(sh packaging/debian/bash-containment/build-local.sh --ruby-operand-version)
bash_zsh_operand_version=$(sh packaging/debian/bash-containment/build-local.sh --zsh-operand-version)
bash_zsh_source_version=$(sh packaging/debian/bash-containment/build-local.sh --zsh-source-version)
bash_java_operand_version=$(sh packaging/debian/bash-containment/build-local.sh --java-operand-version)
bash_fish_operand_version=$(sh packaging/debian/bash-containment/build-local.sh --fish-operand-version)
bash_php_operand_version=$(sh packaging/debian/bash-containment/build-local.sh --php-operand-version)
bash_zsh_console_version=$(sh packaging/debian/bash-containment/build-local.sh --zsh-console-version)
bash_ruby_source_version=$(sh packaging/debian/bash-containment/build-local.sh --ruby-source-version)
bash_ruby_console_version=$(sh packaging/debian/bash-containment/build-local.sh --ruby-console-version)
bash_perl_source_version=$(sh packaging/debian/bash-containment/build-local.sh --perl-source-version)
bash_node_source_version=$(sh packaging/debian/bash-containment/build-local.sh --node-source-version)
bash_python_command_version=$(sh packaging/debian/bash-containment/build-local.sh --python-command-version)
bash_python_stdin_version=$(sh packaging/debian/bash-containment/build-local.sh --python-stdin-version)
bash_python_console_version=$(sh packaging/debian/bash-containment/build-local.sh --python-console-version)
bash_python_module_version=$(sh packaging/debian/bash-containment/build-local.sh --python-module-version)
bash_shell_command_version=$(sh packaging/debian/bash-containment/build-local.sh --shell-command-version)
bash_shell_stdin_version=$(sh packaging/debian/bash-containment/build-local.sh --shell-stdin-version)
stock_shell_operand_version=$(sh packaging/debian/bash-containment/build-local.sh --stock-shell-operand-version)
login_shell_version=$(sh packaging/debian/bash-containment/build-local.sh --login-shell-version)
test "$(dpkg-deb --field "$package" Provides)" = \
    "all-os-openedr-graphical-intake-selector (= $selector_version), all-os-openedr-shell-selector (= $bash_selector_version), all-os-openedr-shell-operands (= $bash_operand_version), all-os-openedr-shell-source-policy (= $bash_source_policy_version), all-os-openedr-shell-startup-policy (= $bash_startup_policy_version), all-os-openedr-shell-python-operand (= $bash_python_operand_version), all-os-openedr-shell-node-operand (= $bash_node_operand_version), all-os-openedr-shell-perl-operand (= $bash_perl_operand_version), all-os-openedr-shell-ruby-operand (= $bash_ruby_operand_version), all-os-openedr-shell-zsh-operand (= $bash_zsh_operand_version), all-os-openedr-shell-zsh-source (= $bash_zsh_source_version), all-os-openedr-shell-zsh-console (= $bash_zsh_console_version), all-os-openedr-shell-java-operand (= $bash_java_operand_version), all-os-openedr-shell-fish-operand (= $bash_fish_operand_version), all-os-openedr-shell-php-operand (= $bash_php_operand_version), all-os-openedr-shell-ruby-source (= $bash_ruby_source_version), all-os-openedr-shell-ruby-console (= $bash_ruby_console_version), all-os-openedr-shell-perl-source (= $bash_perl_source_version), all-os-openedr-shell-node-source (= $bash_node_source_version), all-os-openedr-shell-python-command (= $bash_python_command_version), all-os-openedr-shell-python-stdin (= $bash_python_stdin_version), all-os-openedr-shell-python-console (= $bash_python_console_version), all-os-openedr-shell-python-module (= $bash_python_module_version), all-os-openedr-shell-command (= $bash_shell_command_version), all-os-openedr-shell-stdin (= $bash_shell_stdin_version), all-os-openedr-stock-shell-operand (= $stock_shell_operand_version), all-os-openedr-login-shell (= $login_shell_version), all-os-openedr-file-manager-selector (= 3)"
previous=
for version in 0.1.0-nightly.20260101.gffffffffffff 0.1.0-nightly.20260101.r.9.gffffffffffff \
    0.1.0-nightly.20260101.r.10.g000000000000 0.1.0; do
    sh packaging/debian/build.sh "$version" "$work"
    installed=$(dpkg-deb --field "$work/all-os-openedr_${version}_all.deb" Version)
    if [ -n "$previous" ]; then
        dpkg --compare-versions "$previous" lt "$installed"
    fi
    previous=$installed
done
dpkg-deb --extract "$package" "$work/package"
cmp NOTICE.md "$work/package/usr/share/doc/all-os-openedr/NOTICE.md"
cmp LICENSE.md "$work/package/usr/share/doc/all-os-openedr/copyright"
test -f "$work/package/usr/lib/systemd/system/all-os-openedr.service"
cmp packaging/debian/all-os-openedr-lifecycle.service \
    "$work/package/usr/lib/systemd/system/all-os-openedr-lifecycle.service"
cmp packaging/debian/all-os-openedr-file-provenance.service \
    "$work/package/usr/lib/systemd/system/all-os-openedr-file-provenance.service"
cmp packaging/debian/all-os-openedr-executable.service \
    "$work/package/usr/lib/systemd/system/all-os-openedr-executable.service"
test -x "$work/package/usr/bin/all-os-openedr-audit-rules"
test -x "$work/package/usr/bin/all-os-openedr-systemd-config-diff"
python3 scripts/test-systemd-config-diff.py "$work/package/usr/lib/all-os-openedr/all_os_openedr/systemd_config_diff.py"
test -x "$work/package/usr/bin/all-os-openedr-ima"
test -x "$work/package/usr/bin/all-os-openedr-launch"
test -x "$work/package/usr/bin/all-os-openedr-run"
test -f "$work/package/usr/share/applications/all-os-openedr-inspect.desktop"
grep -Fxq 'Exec=/usr/lib/all-os-openedr/all-os-openedr-desktop-download --inspect-file %f' \
    "$work/package/usr/share/applications/all-os-openedr-inspect.desktop"
test -f "$work/package/usr/share/applications/all-os-openedr-contain-download.desktop"
grep -Fxq 'Exec=/usr/lib/all-os-openedr/all-os-openedr-desktop-download %f' \
    "$work/package/usr/share/applications/all-os-openedr-contain-download.desktop"
grep -q 'text/x-python;' "$work/package/usr/share/applications/all-os-openedr-contain-download.desktop"
graphical_desktop="$work/package/usr/share/applications/all-os-openedr-contain-graphical-download.desktop"
grep -Fxq 'Exec=/usr/lib/all-os-openedr/all-os-openedr-desktop-download --graphical %f' "$graphical_desktop"
grep -Fxq 'Terminal=false' "$graphical_desktop"
grep -Fxq 'MimeType=application/x-executable;application/x-pie-executable;' "$graphical_desktop"
x11_desktop="$work/package/usr/share/applications/all-os-openedr-contain-x11-download.desktop"
grep -Fxq 'Exec=/usr/lib/all-os-openedr/all-os-openedr-desktop-download --graphical-x11 --ordinary-download %f' "$x11_desktop"
grep -Fxq 'Terminal=false' "$x11_desktop"
grep -Fxq 'MimeType=application/x-executable;application/x-pie-executable;' "$x11_desktop"
test -f "$work/package/usr/share/nautilus-python/extensions/all-os-openedr-nautilus.py"
test -x "$work/package/usr/lib/all-os-openedr/all-os-openedr-desktop-download"
test -f "$work/package/usr/lib/all-os-openedr/all_os_openedr/desktop_script.py"
python3 - <<'PY'
import array
import fcntl
import os
import select
import socket
import sys
from concurrent.futures import ThreadPoolExecutor
from contextlib import redirect_stderr, redirect_stdout, suppress
from io import StringIO
from pathlib import Path
from tempfile import TemporaryDirectory, TemporaryFile
from unittest.mock import patch

from all_os_openedr import desktop_script
from all_os_openedr.containment import IMMUTABLE_SEALS
from all_os_openedr.download_intake import file_identity
from all_os_openedr.launch_broker import (
    OUTPUT_LIMIT, OutputPipeClosed, exchange_pipes, forward_input, open_graphical_download, receive_ordinary_selection,
    receive_pipes, send_descriptors,
)

input_read, input_write = os.pipe()
os.close(input_read)
with patch("all_os_openedr.launch_broker.os.read", side_effect=(b"unread input", b"")):
    forward_input(input_write)

with TemporaryDirectory() as directory:
    path = Path(directory) / "script"
    path.write_bytes(b"exit 0\n")
    with open_graphical_download(directory, b"script") as (folder_fd, operand):
        identity = file_identity(os.fstat(operand.fileno()))
        sender, receiver = socket.socketpair()
        with sender, receiver:
            send_descriptors(sender, b"B", folder_fd, operand.fileno())
            with receive_ordinary_selection(receiver, folders=(directory,), uid=os.getuid(), identity=identity) as (snapshot, path):
                assert snapshot.read() == b"exit 0\n"
                assert path == f"{directory}/script"
                assert fcntl.fcntl(snapshot, fcntl.F_GET_SEALS) & IMMUTABLE_SEALS == IMMUTABLE_SEALS
        for folder, expected in ((directory, "0" * 64), (f"{directory}/elsewhere", identity)):
            sender, receiver = socket.socketpair()
            with sender, receiver:
                send_descriptors(sender, b"B", folder_fd, operand.fileno())
                try:
                    with receive_ordinary_selection(receiver, folders=(folder,), uid=os.getuid(), identity=expected):
                        raise AssertionError("Accepted an out-of-scope Bash operand")
                except ValueError:
                    pass
        sender, receiver = socket.socketpair()
        with sender, receiver, patch("all_os_openedr.launch_broker.fd_field", side_effect=("3", "4")):
            send_descriptors(sender, b"B", folder_fd, operand.fileno())
            try:
                with receive_ordinary_selection(receiver, folders=(directory,), uid=os.getuid(), identity=identity):
                    raise AssertionError("Accepted a Bash operand from a different mount")
            except ValueError as error:
                assert "mount" in str(error)

def client(args, *, input_enabled):
    assert args == ["--interactive", "--ordinary-script", "--download", "fixture"]
    assert input_enabled is False
    print("Example contained output")
    print("blocked catalog_denied", file=sys.stderr)
    return 125

with patch.object(desktop_script, "client_main", client), redirect_stdout(StringIO()) as output:
    assert desktop_script.main("fixture") == 0
    assert output.getvalue() == "Example contained output\nblocked catalog_denied\n\nScript exit status 125\n"

for payload, success in ((b"caf\xc3\xa9\x1b\xff\n", True), (b"A" * OUTPUT_LIMIT + b"X", False)):
    reader, writer = socket.socketpair()
    with reader, writer, ThreadPoolExecutor(max_workers=1) as pool, redirect_stdout(StringIO()) as output:
        writer.settimeout(5)
        capture = pool.submit(exchange_pipes, reader, input_enabled=False)
        with receive_pipes(writer) as (input_fd, output_fd):
            assert os.read(input_fd, 1) == b""
            assert os.write(output_fd, payload) == len(payload)
        assert capture.result(timeout=5) is success
        if success:
            assert output.getvalue() == "caf\u00e9?\ufffd\n"
        else:
            assert len(output.getvalue()) <= OUTPUT_LIMIT
            assert "X" not in output.getvalue()
            assert writer.recv(1) == b""

for stdout, stderr, success in ((b"caf\xc3\xa9\n", b"warning\x1b\n", True),
                                (b"A" * (OUTPUT_LIMIT // 2), b"B" * (OUTPUT_LIMIT // 2) + b"X", False)):
    reader, writer = socket.socketpair()
    with (reader, writer, ThreadPoolExecutor(max_workers=1) as pool,
          TemporaryFile(mode="w+", encoding="utf-8") as output, TemporaryFile(mode="w+", encoding="utf-8") as errors,
          redirect_stdout(output), redirect_stderr(errors)):
        capture = pool.submit(exchange_pipes, reader, input_enabled=False, split_output=True)
        with receive_pipes(writer, split_output=True) as (input_fd, output_fd, error_fd):
            assert os.read(input_fd, 1) == b""
            assert os.write(output_fd, stdout) == len(stdout)
            with suppress(BrokenPipeError):
                os.write(error_fd, stderr)
        assert capture.result(timeout=5) is success
        output.seek(0)
        errors.seek(0)
        if success:
            assert output.read() == "caf\u00e9\n"
            assert errors.read() == "warning?\n"
        else:
            combined = output.read() + errors.read()
            assert len(combined) <= OUTPUT_LIMIT and "X" not in combined

blocked_read, blocked_write = os.pipe()
diagnostic_read, diagnostic_write = os.pipe()
reader, writer = socket.socketpair()
with (reader, writer, ThreadPoolExecutor(max_workers=1) as pool,
      os.fdopen(blocked_write, "w") as output, os.fdopen(diagnostic_write, "w") as errors,
      redirect_stdout(output), redirect_stderr(errors)):
    available = fcntl.fcntl(blocked_write, fcntl.F_GETPIPE_SZ)
    assert os.write(blocked_write, b"A" * available) == available
    capture = pool.submit(exchange_pipes, reader, input_enabled=False, split_output=True)
    try:
        with receive_pipes(writer, split_output=True) as (_, output_fd, error_fd):
            os.write(output_fd, b"waiting\n")
            os.write(error_fd, b"independent\n")
            assert select.select([diagnostic_read], [], [], 3)[0]
            assert os.read(diagnostic_read, 32) == b"independent\n"
    finally:
        os.close(blocked_read)
        os.close(diagnostic_read)
    try:
        capture.result(timeout=5)
        raise AssertionError("Did not report the closed output pipe")
    except OutputPipeClosed:
        assert writer.recv(1) == b""

reader, writer = socket.socketpair()
input_read, input_write = os.pipe()
output_read, output_write = os.pipe()
try:
    with reader, writer:
        duplicated = array.array("i", [input_read, output_write, output_write])
        writer.sendmsg([b"S"], [(socket.SOL_SOCKET, socket.SCM_RIGHTS, duplicated)])
        try:
            with receive_pipes(reader, split_output=True):
                raise AssertionError("Accepted duplicated stream pipe")
        except ValueError:
            pass
finally:
    for fd in (input_read, input_write, output_read, output_write):
        os.close(fd)
PY
test -x "$work/package/usr/lib/all-os-openedr/all-os-openedr-launch-broker"
test -x "$work/package/usr/lib/all-os-openedr/all-os-openedr-containment-audit"
cmp packaging/debian/containment-decisions.bt \
    "$work/package/usr/share/all-os-openedr/containment/decisions.bt"
cmp packaging/debian/containment-openat2.bt \
    "$work/package/usr/lib/all-os-openedr/all_os_openedr/containment-openat2.bt"
cmp packaging/debian/all-os-openedr-containment-audit.service \
    "$work/package/usr/lib/systemd/system/all-os-openedr-containment-audit.service"
cmp packaging/debian/all-os-openedr-launch.socket \
    "$work/package/usr/lib/systemd/system/all-os-openedr-launch.socket"
cmp packaging/debian/all-os-openedr-intake.socket \
    "$work/package/usr/lib/systemd/system/all-os-openedr-intake.socket"
cmp packaging/debian/all-os-openedr-intake@.service \
    "$work/package/usr/lib/systemd/system/all-os-openedr-intake@.service"
grep -Fxq 'CapabilityBoundingSet=CAP_SETUID' \
    "$work/package/usr/lib/systemd/system/all-os-openedr-intake@.service"
if grep -q '^AmbientCapabilities=' "$work/package/usr/lib/systemd/system/all-os-openedr-launch@.service"; then
    echo "The ordinary broker must retain its unprivileged configuration" >&2
    exit 1
fi
cmp packaging/debian/all-os-openedr-launch@.service \
    "$work/package/usr/lib/systemd/system/all-os-openedr-launch@.service"
grep -Fxq 'RuntimeMaxSec=630s' "$work/package/usr/lib/systemd/system/all-os-openedr-launch@.service"
for broker in launch intake; do
    grep -Fxq 'CPUQuota=100%' "$work/package/usr/lib/systemd/system/all-os-openedr-$broker@.service"
done
test -x "$work/package/usr/lib/all-os-openedr/all-os-openedr-ima-audit"
test -x "$work/package/usr/bin/all-os-openedr-apparmor-policy"
cmp packaging/debian/all-os-openedr-bpftrace "$work/package/etc/apparmor.d/abstractions/all-os-openedr-bpftrace"
for sensor in tcp dns containment-audit removable-copies; do
    profile="all-os-openedr-$sensor-sensor"
    cmp "packaging/debian/$profile" "$work/package/etc/apparmor.d/$profile"
    grep -Fx "AppArmorProfile=$profile" "$work/package/usr/lib/systemd/system/all-os-openedr-$sensor.service"
done
cmp packaging/debian/all-os-openedr-executable-sensor "$work/package/etc/apparmor.d/all-os-openedr-executable-sensor"
grep -Fx 'AppArmorProfile=-all-os-openedr-executable-sensor' \
    "$work/package/usr/lib/systemd/system/all-os-openedr-executable.service"
test -x "$work/package/usr/bin/all-os-openedr-samba-policy"
test -x "$work/package/usr/bin/all-os-openedr-nfs-policy"
test -x "$work/package/usr/bin/all-os-openedr-response"
test -x "$work/package/usr/bin/all-os-openedr-executable-policy"
sed "s|/usr/lib/all-os-openedr|$work/package/usr/lib/all-os-openedr|g" \
    "$work/package/usr/bin/all-os-openedr-executable-policy" | sh -s -- apply --help >/dev/null
sed "s|/usr/lib/all-os-openedr|$work/package/usr/lib/all-os-openedr|g" \
    "$work/package/usr/bin/all-os-openedr-executable-policy" | sh -s -- recover --help >/dev/null
python3 - <<'PY'
import hashlib
import json
import os
from contextlib import contextmanager
from pathlib import Path
from tempfile import TemporaryDirectory
from uuid import UUID
from unittest.mock import Mock, call, patch

from all_os_openedr import executable_policy as policy
from all_os_openedr import ima_policy as ima

target = "1" * 32
new = {"schema": 2, "target": target, "revision": 4, "signer": "lab", "verdicts": {}}
old = {**new, "revision": 3}
payload = json.dumps(new).encode()
with patch.object(policy, "read_catalog_record", side_effect=FileNotFoundError), \
        patch.object(policy, "read_catalog_target", return_value=target):
    try:
        policy.current_catalog(target)
    except policy.Rejected as error:
        assert str(error) == "active_catalog_missing"
    else:
        raise AssertionError("a missing enrolled catalog reset the revision floor")

with patch.object(policy, "local_enrollment", return_value=(target, None)), \
        patch.object(policy, "read_input", side_effect=[payload, b"signature"]), \
        patch.object(policy, "restricted_file"), patch.object(policy, "verify_ssh_signature", return_value=True), \
        patch.object(policy, "read_checkpoint", return_value=(payload, new)), \
        patch.object(policy, "current_catalog", return_value=(None, {"revision": 0})), \
        patch.object(policy, "update_catalog") as write, patch.object(policy, "emit") as receipt:
    assert policy.apply(None, None, None) == 1
    write.assert_not_called()
    assert receipt.call_args.args[0]["openedr_policy_reason"] == "stale_or_replayed_revision"

with (patch.object(policy, "local_enrollment", return_value=(target, None)),
      patch.object(policy, "read_input", side_effect=[payload, b"signature"]),
      patch.object(policy, "restricted_file"),
      patch.object(policy, "verify_ssh_signature", return_value=True),
      patch.object(policy, "read_checkpoint", return_value=(b"", {"revision": new["revision"] - 1})),
      patch.object(policy, "current_catalog", return_value=(None, {"revision": 0})),
      patch.object(policy, "update_catalog") as write, patch.object(policy, "emit") as receipt):
    assert policy.apply(None, None, None) == 1
    write.assert_not_called()
    assert receipt.call_args.args[0]["openedr_policy_reason"] == "recover_pending_checkpoint_first"

with patch.object(policy, "local_enrollment", return_value=(target, None)), \
        patch.object(policy, "read_input", side_effect=[payload, b"signature"]), \
        patch.object(policy, "restricted_file"), patch.object(policy, "verify_ssh_signature", return_value=True), \
        patch.object(policy, "read_checkpoint", return_value=(None, None)), \
        patch.object(policy, "current_catalog", return_value=(None, old)), patch.object(policy, "check_sensor_target"), \
        patch.object(policy, "update_catalog") as write, patch.object(policy, "sync_directory") as sync, \
        patch.object(policy, "activate_catalog", return_value=0) as activate, \
        patch.object(policy, "require_signed_launch_policy") as launch_policy, \
        patch.object(policy, "save_pending_stop") as remember, \
        patch.object(policy, "finish_pending_stops", return_value=1) as stop, \
        patch.object(policy, "queue_policy_recovery") as retry, \
        patch.object(policy, "emit") as receipt:
    order = Mock()
    for name, method in (("write", write), ("sync", sync), ("activate", activate),
                         ("launch_policy", launch_policy), ("remember", remember), ("stop", stop), ("retry", retry)):
        order.attach_mock(method, name)
    assert policy.apply(None, None, None) == 0
    digest = hashlib.sha256(payload).hexdigest()
    publication = [
        call.write(payload, destination=policy.CHECKPOINT),
        call.sync(policy.CHECKPOINT.parent),
        call.write((digest + "\n").encode("ascii"), destination=policy.SIGNED_CATALOG_EXPECTED),
        call.sync(policy.SIGNED_CATALOG_EXPECTED.parent),
        call.activate(payload, target, new, digest, None, ima_scope=None),
    ]
    assert order.method_calls == publication
    with patch.object(policy, "read_input", side_effect=[payload, b"signature"] * 3):
        order.reset_mock()
        assert policy.apply(None, None, None, stop_running=True) == 1
        assert order.method_calls == [
            call.launch_policy(target), call.remember(digest, None), *publication, call.stop(), call.retry(),
        ]

        order.reset_mock()
        activate.return_value = 2
        assert policy.apply(None, None, None, stop_running=True) == 2
        assert order.method_calls == [call.launch_policy(target), call.remember(digest, None), *publication]

        order.reset_mock()
        launch_policy.side_effect = policy.Rejected("wrong broker catalog")
        assert policy.apply(None, None, None, stop_running=True) == 1
        assert order.method_calls == [call.launch_policy(target)]
        assert receipt.call_args.args[0]["openedr_policy_reason"] == "wrong broker catalog"

old_payload = json.dumps(old).encode()
old_digest = hashlib.sha256(old_payload).hexdigest()
with (patch.object(policy, "read_pending_stops", return_value={old_digest, "0" * 64}),
      patch.object(policy, "update_catalog") as write, patch.object(policy, "sync_directory") as sync):
    policy.save_pending_stop(digest, old_payload)
    assert set(write.call_args.args[0].decode().splitlines()) == {old_digest, digest}
    assert write.call_args.kwargs["destination"] == policy.PENDING_STOPS
    sync.assert_called_once_with(policy.PENDING_STOPS.parent)

with (patch.object(policy, "read_pending_stops", return_value={old_digest}),
      patch.object(policy, "local_target", return_value=target),
      patch.object(policy, "active_signed_catalog", return_value=(old_digest, old)) as latest,
      patch.object(policy, "report_signed_stops", return_value=1) as stop,
      patch.object(Path, "unlink") as remove, patch.object(policy, "sync_directory")):
    assert policy.finish_pending_stops() == 1
    stop.assert_called_once_with()
    remove.assert_not_called()
    latest.return_value = (digest, new)
    assert policy.finish_pending_stops() == 0
    stop.assert_called_once_with()
    remove.assert_called_once_with()

with (patch.object(policy, "local_enrollment", return_value=(target, None)),
      patch.object(policy, "read_checkpoint", return_value=(payload, new)),
      patch.object(policy, "current_catalog", return_value=(digest, new)) as active,
      patch.object(policy, "check_sensor_target", return_value=target),
      patch.object(policy, "read_catalog_payload", return_value=(digest + "\n").encode("ascii")) as expected,
      patch.object(policy, "publish_expected_catalog") as publish,
      patch.object(policy, "activate_catalog", return_value=0) as activate):
    assert policy.recover(None, if_pending=True) == 0
    publish.assert_not_called()
    activate.assert_not_called()
    expected.return_value = b"0" * 64 + b"\n"
    try:
        policy.recover(None, if_pending=True)
    except policy.Rejected as error:
        assert str(error) == "checkpoint_does_not_match_expected_digest"
    else:
        raise AssertionError("Unattended recovery accepted an unexpected checkpoint")
    publish.assert_not_called()
    activate.assert_not_called()
    expected.return_value = (digest + "\n").encode("ascii")
    active.return_value = ("old-digest", old)
    assert policy.recover(None, if_pending=True) == 0
    publish.assert_called_once_with(digest)
    activate.assert_called_once_with(payload, target, new, digest, None,
                                     reason="recovered_from_checkpoint", ima_scope=None)
    publish.reset_mock()
    activate.reset_mock()
    prior_digest = "a" * 64
    active.return_value = (prior_digest, {**new, "revision": new["revision"] - 1})
    expected.return_value = (prior_digest + "\n").encode("ascii")
    assert policy.recover(None, if_pending=True) == 0
    publish.assert_called_once_with(digest)
    activate.assert_called_once_with(payload, target, new, digest, None,
                                     reason="recovered_from_checkpoint", ima_scope=None)

scope = {"filesystem": "/srv/ima", "uuid": "4252d14c-4487-4872-a607-18fc50d19498", "paths": ["bin/tool"]}
assert ima.approval_scope(scope) == scope
from all_os_openedr.endpoint_health import approval_health, signed_stop_health
denied = {"b" * 64}
state = (scope, "a" * 64, None, denied)
with (patch("all_os_openedr.endpoint_health.signed_approval_policy", return_value=state) as policy_state,
      patch("all_os_openedr.endpoint_health.has_denied_approval", side_effect=[True, False, True]) as scan):
    assert approval_health() == "denied_approval_present"
    scan.assert_called_once_with(scope, denied)
    assert approval_health() == "consistent"
    policy_state.side_effect = [state, (scope, "c" * 64, None, denied)]
    assert approval_health() == "policy_unverified"
with (patch.object(policy, "read_pending_stops", return_value=set()) as pending,
      patch.object(policy, "local_target", return_value=target),
      patch.object(policy, "active_signed_catalog", return_value=(digest, new)) as signed):
    assert signed_stop_health() == "clear"
    signed.assert_not_called()
    pending.return_value = {digest}
    assert signed_stop_health() == "pending"
    pending.return_value = {old_digest}
    assert signed_stop_health() == "superseded"
    pending.side_effect = [{digest}, set()]
    assert signed_stop_health() == "policy_unverified"
    pending.side_effect = ValueError("invalid pending request")
    assert signed_stop_health() == "policy_unverified"
denied_catalog = {**new, "verdicts": {"b" * 64: "untrusted"}}
with (patch.object(policy, "local_enrollment", return_value=(target, scope)),
      patch.object(policy, "read_checkpoint", return_value=(payload, denied_catalog)),
      patch.object(policy, "current_catalog", return_value=(digest, denied_catalog)),
      patch.object(policy, "check_sensor_target", return_value=target),
      patch.object(policy, "read_catalog_payload", return_value=(digest + "\n").encode("ascii")),
      patch.object(policy, "publish_expected_catalog") as publish,
      patch.object(policy, "activate_catalog") as activate,
      patch.object(policy, "revoke_denied_approvals", side_effect=(1, 0, OSError("volume unavailable"))) as revoke,
      patch.object(policy, "emit") as receipt):
    assert policy.recover(None, if_pending=True) == 0
    revoke.assert_called_once_with(scope, denied_catalog["verdicts"])
    assert receipt.call_args.args[0]["openedr_policy_reason"] == "active_ima_reconciled"
    assert receipt.call_args.args[0]["openedr_policy_ima_revoked"] == 1
    receipt.reset_mock()
    assert policy.recover(None, if_pending=True) == 0
    receipt.assert_not_called()
    assert policy.recover(None, if_pending=True) == 2
    assert receipt.call_args.args[0]["openedr_policy_reason"] == "ima_reconciliation_failed"
    publish.assert_not_called()
    activate.assert_not_called()
for invalid in ("/", "bin//tool", "..", "bin/.openedr-health/test", "bin/../tool", "/absolute"):
    try:
        ima.approval_scope({**scope, "paths": [invalid]})
    except ValueError:
        pass
    else:
        raise AssertionError("Invalid registered approval path")
with patch.object(policy, "update_catalog") as update, patch.object(policy, "sync_directory"), \
        patch.object(policy, "publish_sensor_target"), patch.object(policy, "emit") as receipt, \
        patch.object(policy, "revoke_denied_approvals", side_effect=OSError("volume unavailable")) as revoke:
    assert policy.activate_catalog(payload, target, new, "sha", None, ima_scope=scope) == 2
    update.assert_not_called()
    revoke.assert_called_once_with(scope, new["verdicts"])
    assert receipt.call_args.args[0]["openedr_policy_reason"] == "ima_reconciliation_failed"
    assert receipt.call_args.args[0]["openedr_policy_result"] == "incomplete"
    revoke.side_effect = None
    revoke.return_value = 2
    assert policy.activate_catalog(payload, target, new, "sha", None, ima_scope=scope) == 0
    update.assert_called_once_with(payload)
    assert receipt.call_args.args[0]["openedr_policy_ima_revoked"] == 2

@contextmanager
def fixture_descriptor(root, device, path):
    with path.open("rb") as source:
        yield source.fileno(), os.fstat(source.fileno())


with TemporaryDirectory() as temporary:
    root = Path(temporary).resolve()
    digests = {name: hashlib.sha256(name.encode()).hexdigest() for name in ("deny", "keep")}
    approvals = {}
    for name in ("deny", "keep", "unlisted", "signed"):
        path = root / name
        path.write_bytes(name.encode())
        digest = digests["deny"] if name in {"deny", "unlisted"} else digests["keep"]
        approvals[path.stat().st_ino] = (b"other-approval-format" if name == "signed" else
                                         ima.IMA_SHA256_PREFIX + bytes.fromhex(digest))
    tested = {**scope, "filesystem": str(root), "paths": ["deny", "keep", "signed"]}
    inode = lambda fd: os.fstat(fd).st_ino
    with (patch.object(ima, "select_filesystem", return_value=(root, root.stat().st_dev, UUID(scope["uuid"]))),
          patch.object(ima, "open_candidate", side_effect=fixture_descriptor),
          patch.object(ima, "read_approval", side_effect=lambda fd: approvals.get(inode(fd))),
          patch.object(ima.os, "removexattr", side_effect=lambda fd, name: approvals.pop(inode(fd))) as remove):
        assert ima.revoke_denied_approvals(tested, {digests["deny"]: "untrusted"}) == 1
        assert ima.revoke_denied_approvals(tested, {digests["deny"]: "untrusted"}) == 0
        remove.assert_called_once()
        assert (root / "deny").read_bytes() == b"deny"
        for name in ("keep", "signed", "unlisted"):
            assert approvals[(root / name).stat().st_ino]

from all_os_openedr import executable

with TemporaryDirectory() as directory, \
        patch.object(executable, "LOCAL_BLOCKS_REQUIRED", Path(directory) / "required") as required, \
        patch.object(executable, "read_catalog_payload", side_effect=FileNotFoundError) as block_payload:
    assert executable.read_local_blocks() == (None, set())
    required.touch()
    try:
        executable.read_local_blocks()
    except ValueError as error:
        assert str(error) == "required_local_executable_blocks_missing"
    else:
        raise AssertionError("Accepted a missing required local list")
    block_payload.side_effect = None
    block_payload.return_value = b""
    assert executable.read_local_blocks() == (hashlib.sha256(b"").hexdigest(), set())

with (patch.object(policy, "read_local_blocks", return_value=(None, set())) as local_blocks,
      patch.object(policy, "read_pending_local_stops", return_value=set()),
      patch.object(policy.os.path, "lexists", side_effect=[False, True, True, True]),
      patch.object(policy, "update_catalog") as publish_local,
      patch.object(policy, "sync_directory") as sync_local,
      patch.object(policy, "reconcile_local_blocks", side_effect=[OSError("volume unavailable"), 1, 0]) as reconcile,
      patch.object(policy, "emit") as receipt):
    digest = "d" * 64
    publication = Mock()
    publication.attach_mock(publish_local, "write")
    publication.attach_mock(sync_local, "sync")
    assert policy.update_local_blocks("local-block", digest, None) == 2
    assert publication.mock_calls == [
        call.write(b"required\n", destination=policy.LOCAL_BLOCKS_REQUIRED),
        call.sync(policy.LOCAL_BLOCKS_REQUIRED.parent),
        call.write((digest + "\n").encode(), destination=policy.LOCAL_BLOCKS),
        call.sync(policy.LOCAL_BLOCKS.parent),
    ]
    assert receipt.call_args.args[0]["openedr_policy_result"] == "incomplete"
    local_blocks.return_value = ("published", {digest})
    assert policy.update_local_blocks("local-block", digest, None) == 0
    assert receipt.call_args.args[0]["openedr_policy_ima_revoked"] == 1
    assert policy.update_local_blocks("local-block", digest, None) == 0
    assert receipt.call_args.args[0]["openedr_policy_result"] == "unchanged"
    assert policy.update_local_blocks("local-unblock", digest, None) == 0
    assert reconcile.call_count == 3
    assert publish_local.call_args.args == (b"",)

with (patch.object(policy, "read_local_blocks", return_value=("previous", {digest})),
      patch.object(policy, "read_pending_local_stops", return_value=set()),
      patch.object(policy.os.path, "lexists", return_value=False),
      patch.object(policy, "update_catalog") as publish_local,
      patch.object(policy, "sync_directory"),
      patch.object(policy, "reconcile_local_blocks", return_value=0),
      patch.object(policy, "emit")):
    assert policy.update_local_blocks("local-block", digest, None) == 0
    publish_local.assert_called_once_with(b"required\n", destination=policy.LOCAL_BLOCKS_REQUIRED)

stale_digest = "e" * 64
with (patch.object(policy, "read_local_blocks", return_value=("previous", set())),
      patch.object(policy, "read_pending_local_stops", return_value={stale_digest}),
      patch.object(policy.os.path, "lexists", return_value=True),
      patch.object(policy, "update_catalog") as publish,
      patch.object(policy, "sync_directory"),
      patch.object(policy, "reconcile_local_blocks"),
      patch.object(policy, "emit")):
    assert policy.update_local_blocks("local-block", digest, None, stop_running=True) == 0
    payload = (digest + "\n").encode("ascii")
    assert publish.call_args_list == [
        call(payload, destination=policy.PENDING_LOCAL_STOPS),
        call(payload, destination=policy.LOCAL_BLOCKS),
    ]

with (patch.object(policy, "read_pending_local_stops", return_value={digest, stale_digest}),
      patch.object(policy, "stop_containment_digests", side_effect=[
          {"stopped": [], "unconfirmed": ["fixture"]}, {"stopped": ["fixture"], "unconfirmed": []},
      ]) as stop_local,
      patch.object(policy, "write_pending_local_stops") as persist):
    assert policy.finish_pending_local_stops({digest}) == 1
    stop_local.assert_called_once_with({digest})
    persist.assert_called_once_with({digest})
    assert policy.finish_pending_local_stops({digest}) == 0
    persist.assert_called_with(set())

with (patch.object(policy.os.path, "lexists", return_value=True) as checkpoint_exists,
      patch.object(policy, "protected_directory"),
      patch.object(policy, "catalog_lock"),
      patch.object(policy, "local_blocks_lock"),
      patch.object(policy, "read_pending_local_stops", return_value=set()),
      patch.object(policy, "read_local_blocks", return_value=("local", {"d" * 64, "e" * 64})),
      patch.object(policy, "recover", side_effect=ValueError("invalid signed checkpoint")) as signed_recovery,
      patch.object(policy, "reconcile_local_blocks", side_effect=[2, OSError("volume unavailable"), 0]) as local,
      patch.object(policy, "emit") as receipt):
    assert policy.recover_pending(None) == 2
    signed_recovery.assert_called_once_with(None, if_pending=True)
    local.assert_called_once_with({"d" * 64, "e" * 64})
    assert receipt.call_args.args[0]["openedr_policy_ima_revoked"] == 2
    checkpoint_exists.return_value = False
    assert policy.recover_pending(None) == 2
    assert signed_recovery.call_count == 1
    assert receipt.call_args.args[0]["openedr_policy_reason"] == "ima_reconciliation_failed"
    receipt.reset_mock()
    assert policy.recover_pending(None) == 0
    receipt.assert_not_called()

with (patch.object(ima.os.path, "lexists", return_value=True),
      patch.object(ima, "trusted_file"),
      patch.object(policy, "catalog_lock") as lock,
      patch.object(policy, "local_enrollment", return_value=(target, scope)),
      patch.object(policy, "read_checkpoint", return_value=(None, new)) as checkpoint,
      patch.object(policy, "current_catalog", return_value=("digest", old))):
    try:
        with ima.approval_verdicts(policy.CATALOG, Path(scope["filesystem"]), UUID(scope["uuid"])):
            raise AssertionError("Approved from the old catalog during pending revocation")
    except ValueError as error:
        assert "Recover the pending signed policy" in str(error)
    lock.return_value.__enter__.assert_called_once()
    checkpoint.return_value = (None, None)
    try:
        with ima.approval_verdicts("/etc/old-verdicts.json", Path(scope["filesystem"]), UUID(scope["uuid"])):
            raise AssertionError("Approved from a stale file on a signed IMA volume")
    except ValueError as error:
        assert "active signed catalog" in str(error)
    with ima.approval_verdicts(policy.CATALOG, Path(scope["filesystem"]), UUID(scope["uuid"])) as verdicts:
        assert verdicts == old["verdicts"]
PY
units="$work/package/usr/lib/systemd/system"
cmp packaging/debian/system-openedr.slice "$units/system-openedr.slice"
cmp packaging/debian/all-os-openedr-policy-recovery.service "$units/all-os-openedr-policy-recovery.service"
for broker in launch intake; do
    grep -qx 'Slice=system-openedr.slice' "$units/all-os-openedr-$broker@.service"
    grep -qx 'OOMPolicy=kill' "$units/all-os-openedr-$broker@.service"
done
test -x "$work/package/usr/bin/all-os-openedr-health"
test -x "$work/package/usr/bin/all-os-openedr-containment-evidence"
python3 - <<'PY'
import io
import json
from contextlib import nullcontext, redirect_stderr
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest.mock import patch

from all_os_openedr import endpoint_health as health

lines = [json.dumps({"openedr_source": "all-os-openedr", "openedr_event": "endpoint.protection_health",
                     "openedr_event_id": str(number)}) for number in range(5)]
with TemporaryDirectory() as temporary:
    active = Path(temporary) / "checks.jsonl"
    with patch.object(health, "HEALTH_LOG", active), patch.object(health, "HEALTH_LOG_BYTES", len(lines[0]) + 1), \
            patch.object(health, "exclusive_log", return_value=nullcontext()), patch.object(health, "check_health_log"):
        for line in lines:
            health.record_health(line)
        assert len(list(active.parent.glob("checks.jsonl*"))) == 4
        exported = io.BytesIO()
        assert health.export_health(exported) == 0
        assert exported.getvalue().decode().splitlines() == lines[1:]
        active.write_bytes(b"{\n" + lines[-1].encode() + b"\n")
        with redirect_stderr(io.StringIO()) as warning:
            exported = io.BytesIO()
            assert health.export_health(exported) == 2
        assert "last" in warning.getvalue() and exported.getvalue().decode().splitlines() == lines[1:]
        active.write_bytes(b"{incomplete")
        with redirect_stderr(io.StringIO()) as warning:
            assert health.export_health(io.BytesIO()) == 2
        assert "incomplete or invalid" in warning.getvalue()
PY
test -x "$work/package/usr/bin/all-os-openedr-enroll-intake"
sed "s|/usr/lib/all-os-openedr|$work/package/usr/lib/all-os-openedr|g" \
    "$work/package/usr/bin/all-os-openedr-enroll-intake" | sh -s -- stage --help >/dev/null
sed "s|/usr/lib/all-os-openedr|$work/package/usr/lib/all-os-openedr|g" \
    "$work/package/usr/bin/all-os-openedr-enroll-intake" | sh -s -- withdraw --help >/dev/null
sed "s|/usr/lib/all-os-openedr|$work/package/usr/lib/all-os-openedr|g" \
    "$work/package/usr/bin/all-os-openedr-enroll-intake" | sh -s -- download-files --help >/dev/null
sed "s|/usr/lib/all-os-openedr|$work/package/usr/lib/all-os-openedr|g" \
    "$work/package/usr/bin/all-os-openedr-enroll-intake" | sh -s -- use-signed-catalog --help >/dev/null
sed "s|/usr/lib/all-os-openedr|$work/package/usr/lib/all-os-openedr|g" \
    "$work/package/usr/bin/all-os-openedr-enroll-intake" | sh -s -- workspace-apparmor-profile --help >/dev/null
sed "s|/usr/lib/all-os-openedr|$work/package/usr/lib/all-os-openedr|g" \
    "$work/package/usr/bin/all-os-openedr-enroll-intake" | sh -s -- login-shell --help >/dev/null
sed "s|/usr/lib/all-os-openedr|$work/package/usr/lib/all-os-openedr|g" \
    "$work/package/usr/bin/all-os-openedr-enroll-intake" | sh -s -- ssh-login-policy --help >/dev/null
sed "s|/usr/lib/all-os-openedr|$work/package/usr/lib/all-os-openedr|g" \
    "$work/package/usr/bin/all-os-openedr-enroll-intake" | sh -s -- ssh-sftp-policy --help >/dev/null
sed "s|/usr/lib/all-os-openedr|$work/package/usr/lib/all-os-openedr|g" \
    "$work/package/usr/bin/all-os-openedr-enroll-intake" | sh -s -- user-service-policy --help >/dev/null
sed "s|/usr/lib/all-os-openedr|$work/package/usr/lib/all-os-openedr|g" \
    "$work/package/usr/bin/all-os-openedr-enroll-intake" | sh -s -- cron-policy --help >/dev/null
sed "s|/usr/lib/all-os-openedr|$work/package/usr/lib/all-os-openedr|g" \
    "$work/package/usr/bin/all-os-openedr-enroll-intake" | sh -s -- atd-policy --help >/dev/null
python3 - <<'PY'
import json
import os
import stat
import subprocess
import tempfile
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import call, patch

from all_os_openedr import enroll_intake as enrollment

with tempfile.TemporaryDirectory() as fixture:
    protected = str(Path(fixture) / "pux-attach_disconnected")
    Path(protected).mkdir()
    profile = enrollment.render_user_manager_profile(1000, ["/usr/bin/tee"], [protected]).splitlines()
    assert '  "/usr/bin/tee" rix,' in profile
    assert f'  audit deny "{protected}/**" wkl,' in profile
    assert f'  audit deny "{protected}/**" a,' in profile
    assert not any(
        token in line.rsplit('"', 1)[-1]
        for line in profile
        for token in ("pux", "allow all", "attach_disconnected")
    )
    anchor = enrollment.render_user_manager_dropin(1000)
    assert "AppArmorProfile=all-os-openedr-user-manager-1000" in anchor
    assert '"all-os-openedr-user-manager-1000 (enforce)"' in anchor
    assert "NoNewPrivileges=yes" in anchor
    cron = enrollment.render_cron_profile(["alex", "sam"], ["/usr/bin/tee"], [protected])
    assert "hat alex flags=(enforce)" in cron and "hat sam flags=(enforce)" in cron
    assert cron.count(f'audit deny "{protected}/**" wkl,') == 2
    assert cron.count('"/usr/bin/dash" rix,') == 2
    pam = enrollment.render_scheduler_pam(enrollment.CRON_PROFILE, ["alex", "sam"]).splitlines()
    assert len(pam) == 6
    assert pam[0] == "session [success=2 auth_err=ignore default=die] pam_succeed_if.so quiet user != alex"
    assert "[all-os-openedr-cron//alex (enforce)] /proc/self/attr/apparmor/current" in pam[2]
    assert "[all-os-openedr-cron//sam (enforce)] /proc/self/attr/apparmor/current" in pam[5]
    assert "AppArmorProfile=-all-os-openedr-cron" in enrollment.render_scheduler_dropin(enrollment.CRON_PROFILE)
    atd = enrollment.render_atd_profile(["alex", "sam"], ["/usr/bin/tee"], [protected])
    assert '"/usr/bin/dash" Px -> all-os-openedr-atd-job-alex,' in atd
    _, jobs = atd.split("\nprofile all-os-openedr-atd-job-", maxsplit=1)
    assert jobs.count(f'audit deny "{protected}/**" wkl,') == 2
    assert jobs.count('"/usr/bin/tee" rix,') == 2
    assert not any(
        token in line.rsplit('"', 1)[-1]
        for line in jobs.splitlines()
        for token in ("PUx", "pux", "allow all", "capability", "network")
    )
    pam = enrollment.render_scheduler_pam(enrollment.ATD_PROFILE, ["alex", "sam"])
    assert "[all-os-openedr-atd//sam (enforce)] /proc/self/attr/apparmor/current" in pam
    assert "AppArmorProfile=-all-os-openedr-atd" in enrollment.render_scheduler_dropin(enrollment.ATD_PROFILE)

ssh_account = SimpleNamespace(pw_name="alex-1", pw_shell="/bin/all-os-openedr-bash", pw_gid=1000)
connection = "host=localhost,addr=127.0.0.1,laddr=127.0.0.1,lport=22"
group = enrollment.SSH_LOGIN_GROUP
with patch.object(enrollment, "local_record", return_value=[group, "x", "400", "alex-1"]), \
        patch.object(enrollment.grp, "getgrnam", return_value=SimpleNamespace(gr_gid=400)), \
        patch.object(enrollment.os, "getgrouplist", return_value=[1000, 400]), patch("builtins.print") as output:
    enrollment.ssh_login_policy(ssh_account, None, enrollment.SSHD_CONFIG)
    output.assert_called_once_with(f"Match Group {group}\n    PermitUserRC no")
    effective = "permituserrc no\npermituserenvironment no\nacceptenv LANG\nacceptenv LC_*\n"
    with patch.object(enrollment, "trusted_file"), patch.object(enrollment, "run", return_value=effective) as sshd:
        enrollment.ssh_login_policy(ssh_account, connection, enrollment.SSHD_CONFIG)
        sshd.assert_called_once_with(enrollment.SSHD, "-T", "-f", enrollment.SSHD_CONFIG, "-C",
                                     f"user=alex-1,{connection}", capture=True)
        for insecure in (effective.replace("permituserrc no", "permituserrc yes"),
                         effective.replace("permituserenvironment no", "permituserenvironment yes"),
                         effective + "acceptenv *\n"):
            sshd.return_value = insecure
            try:
                enrollment.ssh_login_policy(ssh_account, connection, enrollment.SSHD_CONFIG)
            except ValueError:
                pass
            else:
                raise AssertionError("Accepted ineffective OpenSSH startup protection")
        sshd.return_value = effective
        enrollment.ssh_login_policy(ssh_account, connection, enrollment.SSHD_CONFIG, separate_sftp=True)
        for unsafe in ("subsystem sftp /usr/lib/openssh/sftp-server\n", "forcecommand internal-sftp -d /\n"):
            sshd.return_value = effective + unsafe
            try:
                enrollment.ssh_login_policy(ssh_account, connection, enrollment.SSHD_CONFIG, separate_sftp=True)
            except ValueError:
                pass
            else:
                raise AssertionError("Accepted a subsystem on the managed shell listener")
        sshd.return_value = effective
        for account, spec in ((ssh_account, f"user=root,{connection}"), (ssh_account, "addr=127.0.0.1"),
                              (SimpleNamespace(pw_name="alex*", pw_shell=ssh_account.pw_shell), None),
                              (SimpleNamespace(pw_name="alex-1", pw_shell="/bin/bash"), None)):
            try:
                enrollment.ssh_login_policy(account, spec, enrollment.SSHD_CONFIG)
            except ValueError:
                pass
            else:
                raise AssertionError("Accepted an unsafe OpenSSH validation target")
    with patch.object(enrollment.os, "getgrouplist", return_value=[1000]):
        try:
            enrollment.ssh_login_policy(ssh_account, None, enrollment.SSHD_CONFIG)
        except ValueError:
            pass
        else:
            raise AssertionError("Accepted an account outside the managed SSH group")

with tempfile.TemporaryDirectory() as directory:
    backup = Path(directory) / "1000.json"
    backup.write_text('{"uid":1000,"shell":"/bin/bash"}', encoding="utf-8")
    account = SimpleNamespace(pw_name="renamed", pw_uid=1000, pw_gid=1002, pw_dir="/home/renamed",
                              pw_shell="/bin/all-os-openedr-bash")
    local = ["renamed", "x", "1000", "1002", "", "/home/renamed", account.pw_shell]
    with patch.object(enrollment, "LOGIN_SHELL_STATE", Path(directory)), \
            patch.object(enrollment.executable_policy, "protected_directory"), \
            patch.object(enrollment, "published_file"), \
            patch.object(enrollment, "trusted_file"), \
            patch.object(enrollment, "local_record", side_effect=[local, [*local[:-1], "/bin/bash"]]), \
            patch.object(enrollment, "run") as usermod, patch("builtins.print"):
        enrollment.change_login_shell(account, remove=True)
        usermod.assert_called_once_with("/usr/sbin/usermod", "--shell", "/bin/bash", "--", "renamed")
    assert not backup.exists()

profile = enrollment.render_workspace_interpreters(("/home/alex/Project ws", "/home/alex/Apps", "/home/alex/Apps"))
assert profile.splitlines().count('  deny "/home/alex/Apps/**" r,') == 2
assert '  deny "/home/alex/Project ws/**" r,' in profile.splitlines()
assert "/{usr/,}bin/{bash,dash,python3.13} flags=(enforce)" in profile
assert "  /** pux," in profile.splitlines()
assert "  priority=10 /usr/bin/all-os-openedr-run Px -> all-os-openedr-workspace-client," in profile.splitlines()
assert "/usr/lib/all-os-openedr/all-os-openedr-launch-broker flags=(enforce,attach_disconnected,mediate_deleted)" in profile
standalone_profile = enrollment.WORKSPACE_STANDALONE
standalone_transition = f"  priority=10 /usr/bin/all-os-openedr-launch Px -> {standalone_profile},"
assert profile.splitlines().count(standalone_transition) == 3
assert f"  deny change_profile -> {standalone_profile}," in profile.splitlines()
standalone_rules = profile.split(f"profile {standalone_profile} ", 1)[1]
assert "  /** ix," in standalone_rules and "  deny change_profile," in standalone_rules
assert '  deny "/home/alex/Apps/**" r,' in standalone_rules
prior_profile = enrollment.render_workspace_interpreters(("/home/alex/Project ws", "/home/alex/Apps"), standalone=False)
assert enrollment.parse_workspace_interpreters(prior_profile) == (
    ["/home/alex/Apps", "/home/alex/Project ws"], False, False, False, False, False, False, False,
)
assert enrollment.parse_workspace_interpreters(prior_profile.replace(",mediate_deleted)", ")", 1)) == (
    ["/home/alex/Apps", "/home/alex/Project ws"], False, False, False, False, False, False, False,
)
node_profile = enrollment.render_workspace_interpreters(("/home/alex/Apps",), include_node=True)
assert "/{usr/,}bin/{bash,dash,python3.13,node,nodejs} flags=(enforce)" in node_profile
assert "  /{usr/,}bin/{sh,dash,python3,python3.13,node,nodejs} ix," in node_profile
perl_profile = enrollment.render_workspace_interpreters(("/home/alex/Apps",), include_node=True, include_perl=True)
assert "/{usr/,}bin/{bash,dash,python3.13,node,nodejs,perl,perl5.40.1,perl5.40-x86_64-linux-gnu}" in perl_profile
assert '  deny "/home/alex/Apps/**" r,' in perl_profile
assert not any("perl" in line and line.endswith(" ix,") for line in perl_profile.splitlines())
assert enrollment.parse_workspace_interpreters(profile) == (
    ["/home/alex/Apps", "/home/alex/Project ws"], False, False, False, False, False, False, False,
)
assert enrollment.parse_workspace_interpreters("".join(profile.rsplit(standalone_transition + "\n", 2))) == (
    ["/home/alex/Apps", "/home/alex/Project ws"], False, False, False, False, False, False, False,
)
unconfined_transition = standalone_transition.replace(" Px ", " Ux ")
try:
    enrollment.parse_workspace_interpreters(profile.replace(standalone_transition, unconfined_transition, 1))
except ValueError:
    pass
else:
    raise AssertionError("Unconfined standalone launcher transitions must be rejected")
assert enrollment.RECOVERY_TRANSITION_DENIAL in profile
assert enrollment.parse_workspace_interpreters(profile.replace(enrollment.RECOVERY_TRANSITION_DENIAL + "\n", "", 1)) == (
    ["/home/alex/Apps", "/home/alex/Project ws"], False, False, False, False, False, False, False,
)
assert enrollment.parse_workspace_interpreters(node_profile) == (["/home/alex/Apps"], True, False, False, False, False, False, False)
assert enrollment.parse_workspace_interpreters(perl_profile) == (["/home/alex/Apps"], True, True, False, False, False, False, False)
ruby_profile = enrollment.render_workspace_interpreters(("/home/alex/Apps",), include_ruby=True)
assert "/{usr/,}bin/{bash,dash,python3.13,ruby,ruby3.3} flags=(enforce)" in ruby_profile
assert enrollment.parse_workspace_interpreters(ruby_profile) == (["/home/alex/Apps"], False, False, True, False, False, False, False)
zsh_profile = enrollment.render_workspace_interpreters(("/home/alex/Apps",), include_zsh=True)
assert "/{usr/,}bin/{bash,dash,python3.13,zsh,zsh5} flags=(enforce)" in zsh_profile
assert enrollment.parse_workspace_interpreters(zsh_profile) == (["/home/alex/Apps"], False, False, False, True, False, False, False)
fish_profile = enrollment.render_workspace_interpreters(("/home/alex/Apps",), include_fish=True)
assert "/{{usr/,}bin/{bash,dash,python3.13,fish},usr/lib/x86_64-linux-gnu/ld-linux-x86-64.so.2}" in fish_profile
assert enrollment.parse_workspace_interpreters(fish_profile) == (["/home/alex/Apps"], False, False, False, False, False, True, False)
java_profile = enrollment.render_workspace_interpreters(("/home/alex/Apps",), include_java=True)
assert "/{{usr/,}bin/{bash,dash,python3.13},usr/lib/jvm/java-21-openjdk-amd64/bin/java,usr/lib/x86_64-linux-gnu/ld-linux-x86-64.so.2} flags=(enforce)" in java_profile
assert enrollment.parse_workspace_interpreters(java_profile) == (["/home/alex/Apps"], False, False, False, False, True, False, False)

php_profile = enrollment.render_workspace_interpreters(("/home/alex/Apps",), include_php=True)
assert "php,php8.4" in php_profile
assert "usr/lib/x86_64-linux-gnu/ld-linux-x86-64.so.2" in php_profile
assert enrollment.parse_workspace_interpreters(php_profile) == (["/home/alex/Apps"], False, False, False, False, False, False, True)

with tempfile.TemporaryDirectory() as directory:
    launch_policy = Path(directory) / "launch.json"
    launch_policy.touch()
    saved_policy = Path(directory) / "all-os-openedr-workspace"
    checkpoint = Path(directory) / "workspace-checkpoint"
    saved_policy.write_text(ruby_profile + "\n")
    with (patch.object(enrollment, "POLICY_PATH", launch_policy),
          patch.object(enrollment, "WORKSPACE_POLICY", saved_policy),
          patch.object(enrollment, "WORKSPACE_CHECKPOINT", checkpoint),
          patch.object(enrollment, "save_workspace_checkpoint") as save,
          patch.object(enrollment, "trusted_file"), patch.object(enrollment, "published_file") as publish,
          patch.object(enrollment, "stored_policy", return_value=(b"", {})),
          patch.object(enrollment, "parse_policy", return_value=(None, None, None, {}, {"folders": {"1000": ["/home/alex/Apps"]}})),
          patch.object(enrollment, "workspace_apparmor_scope", return_value=(["/home/alex/Apps/Child"], {"ruby"})),
          patch.object(enrollment, "workspace_health", return_value="enforcing"),
          patch.object(enrollment, "active_workspace_profiles", return_value=set()) as active,
          patch.object(enrollment, "load_workspace_policy") as load):
        enrollment.restore_workspace_apparmor()
        assert [call.args for call in load.call_args_list] == [
            ("--skip-kernel-load", saved_policy.read_bytes()), ("--add", saved_policy.read_bytes()),
        ]
        saved = saved_policy.read_bytes()
        save.assert_called_once_with(saved)
        checkpoint.write_bytes(saved)
        stock_label = "all-os-openedr-workspace-stock (enforce)"
        active.return_value = enrollment.workspace_profile_labels() - {stock_label}
        missing_policy = ("\n\n".join(ruby_profile.split("\n\n")[:2]) + "\n").encode()
        load.reset_mock()
        enrollment.restore_workspace_apparmor()
        assert [call.args for call in load.call_args_list] == [
            ("--skip-kernel-load", missing_policy), ("--add", missing_policy),
        ]
        load.reset_mock()
        active.side_effect = [active.return_value, enrollment.workspace_profile_labels()]
        try:
            enrollment.restore_workspace_apparmor()
        except ValueError as error:
            assert "changed during recovery" in str(error)
        else:
            raise AssertionError("Recovery accepted a concurrent AppArmor change")
        load.assert_called_once_with("--skip-kernel-load", missing_policy)
        active.side_effect = None
        load.reset_mock()
        (saved_policy.parent / "force-complain").mkdir()
        override = saved_policy.parent / "force-complain" / saved_policy.name
        override.touch()
        enrollment.restore_workspace_apparmor()
        override.unlink()
        for loaded, contents in (({"all-os-openedr-workspace-stock (complain)"}, ruby_profile), (set(), ruby_profile + "# changed")):
            active.return_value = loaded
            saved_policy.write_text(contents + "\n")
            try:
                enrollment.restore_workspace_apparmor()
            except ValueError:
                pass
            else:
                raise AssertionError("Recovery accepted an unexpected profile mode or modified workspace policy")
        load.assert_not_called()
        active.return_value = set()
        saved_policy.unlink()
        load.reset_mock()
        publish.reset_mock()
        enrollment.restore_workspace_apparmor()
        assert publish.call_args_list == [call(checkpoint, 0o600), call(saved_policy, 0o644, contents=saved)]
        assert [item.args for item in load.call_args_list] == [("--skip-kernel-load", saved), ("--add", saved)]
        override.touch()
        publish.reset_mock()
        enrollment.restore_workspace_apparmor()
        publish.assert_not_called()

with tempfile.TemporaryDirectory() as directory:
    launch_policy = Path(directory) / "launch.json"
    workspace_policy = Path(directory) / "all-os-openedr-workspace"
    workspace_policy.write_text(profile + "\n")
    downloads = {"folders": {"1000": ["/home/alex/Downloads"]}, "pending_uids": [1000]}
    with (patch.object(enrollment, "POLICY_PATH", launch_policy),
          patch.object(enrollment, "WORKSPACE_POLICY", workspace_policy),
          patch.object(enrollment, "stored_policy", return_value=(b"", {"schema": 1})) as read,
          patch.object(enrollment, "parse_policy", return_value=(None, None, None, {}, downloads)),
          patch.object(enrollment, "workspace_health", return_value="enforcing") as health,
          patch.object(enrollment, "workspace_apparmor_scope",
                       return_value=(["/home/alex/Downloads"], {"perl"})) as scope,
          patch.object(enrollment, "install_workspace_apparmor") as install):
        enrollment.refresh_workspace_apparmor()
        read.assert_not_called()
        launch_policy.touch()
        enrollment.refresh_workspace_apparmor()
        health.assert_not_called()
        downloads["pending_uids"] = []
        enrollment.refresh_workspace_apparmor()
        scope.assert_not_called()
        health.return_value = "policy_unverified"
        try:
            enrollment.refresh_workspace_apparmor()
        except ValueError:
            pass
        else:
            raise AssertionError("Upgrade accepted unverified interpreter policy")
        install.assert_not_called()
        health.return_value = "workspace_not_covered"
        enrollment.refresh_workspace_apparmor()
        install.assert_called_once_with(["/home/alex/Downloads"], include_node=False, include_perl=True,
                                        include_ruby=False, include_zsh=False, include_java=False, include_fish=False,
                                        include_php=False,
                                        preserve_folders=True)

with tempfile.TemporaryDirectory() as directory:
    installed = Path(directory) / "all-os-openedr-workspace"
    previous = (perl_profile + "\n").encode("ascii")
    installed.write_bytes(previous)
    enforcing = enrollment.workspace_profile_labels()
    updated = (enrollment.render_workspace_interpreters(
        ("/home/alex/New",), include_node=True, include_perl=True) + "\n").encode("ascii")
    for stage, interruption in (("replace", KeyboardInterrupt()), ("before_publish", OSError("interrupted")),
                                ("after_publish", OSError("interrupted")), ("after_publish", KeyboardInterrupt())):
        def publish(path, mode, *, contents=None, replace_contents=None):
            assert path == installed and mode == 0o644
            if contents == updated:
                assert replace_contents == previous and stage != "replace"
                if stage == "after_publish":
                    path.write_bytes(contents)
                raise interruption
            if contents == previous:
                assert replace_contents == updated and stage == "after_publish"
                path.write_bytes(contents)

        replacement = [None, interruption, None] if stage == "replace" else None
        with patch.object(enrollment, "WORKSPACE_POLICY", installed), patch.object(enrollment, "trusted_file"), \
                patch.object(enrollment, "run"), patch.object(enrollment, "active_workspace_profiles", return_value=enforcing), \
                patch.object(enrollment, "load_workspace_policy", side_effect=replacement) as load, \
                patch.object(enrollment, "published_file", side_effect=publish):
            try:
                enrollment.install_workspace_apparmor(("/home/alex/New",))
            except (KeyboardInterrupt, OSError) as error:
                assert error is interruption
            else:
                raise AssertionError("Interrupted workspace profile publication succeeded")
            assert [entry.args for entry in load.call_args_list] == [
                ("--skip-kernel-load", updated), ("--replace", updated), ("--replace", previous)]
            assert installed.read_bytes() == previous

    previous = (prior_profile + "\n").encode("ascii")
    installed.write_bytes(previous)
    old_kernel = enforcing - {f"{standalone_profile} (enforce)"}
    installed_labels = [old_kernel, enforcing, enforcing, old_kernel]
    with patch.object(enrollment, "WORKSPACE_POLICY", installed), patch.object(enrollment, "trusted_file"), \
            patch.object(enrollment, "run"), \
            patch.object(enrollment, "active_workspace_profiles", side_effect=installed_labels), \
            patch.object(enrollment, "load_workspace_policy") as load, \
            patch.object(enrollment, "published_file", side_effect=[None, OSError("publish failed")]):
        try:
            enrollment.install_workspace_apparmor(("/home/alex/New",))
        except OSError as error:
            assert str(error) == "publish failed"
        else:
            raise AssertionError("Interrupted migration from four workspace profiles succeeded")
        assert [entry.args[0] for entry in load.call_args_list] == ["--skip-kernel-load", "--replace", "--replace", "--remove"]
        assert load.call_args_list[-1].args[1] == f"abi <abi/4.0>,\nprofile {standalone_profile} {{}}\n".encode()
        assert installed.read_bytes() == previous

for path in ('/home/alex/{scope}', '/home/alex/bad"name', '/home/alex/\nname', '/home/alex/*'):
    try:
        enrollment.render_workspace_interpreters((path,))
    except ValueError:
        pass
    else:
        raise AssertionError("Accepted an AppArmor expression in a workspace path")

with tempfile.TemporaryDirectory() as work, patch.object(enrollment, "trusted_file"):
    target = Path(work) / "intake"
    with patch.object(enrollment.os, "chmod", side_effect=OSError("interrupted")):
        try:
            enrollment.directory(target, os.getuid(), os.getgid(), 0o755)
        except OSError:
            assert not target.exists()
        else:
            raise AssertionError("interrupted directory initialization succeeded")
    enrollment.directory(target, os.getuid(), os.getgid(), 0o755)
    enrollment.directory(target, os.getuid(), os.getgid(), 0o755)
    assert stat.S_IMODE(target.stat().st_mode) == 0o755

with tempfile.TemporaryDirectory() as work:
    root = Path(work)
    state = root / "intake"
    identity = "2d8fede8-37cf-44f1-a27e-020c0da720e0"
    with (patch.object(enrollment, "VOLUME_STATE", state),
          patch.object(enrollment, "trusted_file"),
          patch.object(enrollment.os, "posix_fallocate", side_effect=lambda fd, start, size: os.ftruncate(fd, size)) as allocate,
          patch.object(enrollment, "run", side_effect=OSError("interrupted mkfs"))):
        try:
            enrollment.protected_volume_image(64)
        except OSError:
            assert not state.exists()
            assert not list(root.iterdir())
        else:
            raise AssertionError("Incomplete volume creation left published state")
        allocate.assert_called_once()
        unfinished = root / f"{enrollment.VOLUME_STAGING_PREFIX}old"
        unfinished.mkdir()
        try:
            enrollment.protected_volume_image(64)
        except ValueError as error:
            assert str(unfinished) in str(error)
        else:
            raise AssertionError("Retry allocated storage beside an unfinished intake image")
        allocate.assert_called_once()
    state.mkdir(mode=0o700)
    image = state / enrollment.VOLUME_IMAGE
    image.touch(mode=0o600)
    with image.open("rb+") as stream:
        stream.truncate(64)
    (state / enrollment.VOLUME_IDENTITY).write_text(
        json.dumps({"schema": 1, "size_mib": 64, "uuid": identity}), encoding="ascii",
    )
    with (patch.object(enrollment, "VOLUME_STATE", state), patch.object(enrollment, "MIB", 1),
          patch.object(enrollment, "trusted_file"), patch.object(enrollment, "directory"),
          patch.object(enrollment, "published_file"),
          patch.object(enrollment, "run", return_value=f"UUID={identity}\nTYPE=ext4\n") as probe):
        assert enrollment.protected_volume_image(None)["uuid"] == identity
        probe.assert_called_once_with("/usr/sbin/blkid", "-p", "-s", "TYPE", "-s", "UUID", "-o", "export",
                                      image, capture=True)
        try:
            enrollment.protected_volume_image(128)
        except ValueError as error:
            assert "reserves 64 MiB" in str(error)
        else:
            raise AssertionError("Unexpectedly accepted resizing an existing intake image")

launch, intake = enrollment.SOCKETS
states = [subprocess.CompletedProcess([], 0, "enabled\n"), subprocess.CompletedProcess([], 1, "disabled\n"),
          subprocess.CompletedProcess([], 0), subprocess.CompletedProcess([], 3)]
with (patch.object(enrollment.subprocess, "run", side_effect=states),
      patch.object(enrollment, "broker_health", return_value=("ready", "unknown")),
      patch.object(enrollment, "run", side_effect=[None, subprocess.CalledProcessError(1, "enable"), None, None]) as run):
    try:
        enrollment.activate_sockets()
    except subprocess.CalledProcessError:
        pass
    else:
        raise AssertionError("failed socket enable appeared successful")
    assert run.call_args_list == [call(enrollment.SYSTEMCTL, action, intake)
                                  for action in ("start", "enable", "stop", "disable")]

with (patch.object(enrollment.subprocess, "run", side_effect=states),
      patch.object(enrollment, "broker_health", side_effect=[("ready", "unknown"),
                                                            ("broker_unavailable", "unknown")]) as health,
      patch.object(enrollment, "run") as run):
    try:
        enrollment.activate_sockets()
    except ValueError as error:
        assert "protected intake broker returned broker_unavailable" in str(error)
    else:
        raise AssertionError("activation accepted an unavailable protected intake broker")
    assert health.call_args_list == [call(intake=False), call(intake=True)]
    assert run.call_args_list == [call(enrollment.SYSTEMCTL, action, intake) for action in ("start", "stop")]

account = SimpleNamespace(pw_name="alex", pw_uid=1000, pw_gid=1000)
second = SimpleNamespace(pw_name="sam", pw_uid=1001, pw_gid=1001)
broker = SimpleNamespace(pw_uid=900, pw_gid=900)
volume = "30c11f3f-3966-4df6-aa4b-053e47ccd02a"
baseline = enrollment.boot_contents(volume, broker)
native = enrollment.boot_contents(volume, broker, (account.pw_uid, second.pw_uid))
assert native.startswith(baseline) and b"euid=1000 fowner>0 appraise_type=imasig" in native
assert b"euid=1001 fowner>0 appraise_type=imasig" in native
policy = {"schema": 1, "filesystem": "/srv/intake", "uuid": volume, "catalog": str(enrollment.CATALOG),
          "applications": {}, "download_uids": [1000, 1001],
          "download_intakes": {"1000": "intake-1000", "1001": "intake-1001"}, "download_pending_uids": [1001]}
file_grants = {"download_document_uids": [1001]}
enrollment.set_download_grants(file_grants, 1000, document=True, export=True)
assert file_grants == {"download_document_uids": [1000, 1001], "download_export_uids": [1000]}
enrollment.set_download_grants(file_grants, 1000, shell_tools=True)
assert file_grants["download_shell_tools_uids"] == [1000]
enrollment.set_download_grants(file_grants, 1000, document=False, export=False)
assert file_grants["download_shell_tools_uids"] == [1000]
enrollment.set_download_grants(file_grants, 1000, shell_tools=False)
assert file_grants == {"download_document_uids": [1001]}
with (patch.object(enrollment, "broker_ids", return_value=(broker, 901)),
      patch.object(enrollment, "accounts_for_uids", return_value=[account, second]),
      patch.object(enrollment, "published_file"),
      patch.object(enrollment, "stored_policy", return_value=(b"sample-policy", policy)),
      patch.object(enrollment, "read_catalog", return_value=("catalog", {})),
      patch.object(enrollment, "read_contents", return_value=native),
      patch.object(enrollment.os, "getgrouplist", return_value=[901]),
      patch.object(enrollment, "intake_health", return_value={"status": "ready"}),
      patch.object(enrollment, "check_native", side_effect=[{"status": "ready"}, {"status": "degraded"}]) as check,
      patch.object(enrollment, "activate_sockets") as sockets):
    try:
        enrollment.activate(account)
    except ValueError as error:
        assert "Native execution protection for sam is degraded" in str(error)
    else:
        raise AssertionError("activation succeeded without the staged native protection")
    sockets.assert_not_called()
    assert policy["download_pending_uids"] == [1001]
    assert check.call_args_list == [call(account, broker), call(second, broker)]

target = "1" * 32
with (patch.object(enrollment, "broker_ids", return_value=(broker, 901)),
      patch.object(enrollment, "accounts_for_uids", return_value=[account, second]),
      patch.object(enrollment, "published_file"),
      patch.object(enrollment, "stored_policy", return_value=(b"sample-policy", policy.copy())),
      patch.object(enrollment.executable_policy, "protected_directory"),
      patch.object(enrollment.executable_policy, "local_target", return_value=target),
      patch.object(enrollment.executable_policy, "current_catalog") as catalog,
      patch.object(enrollment.executable_policy, "publish_sensor_target") as publish_target,
      patch.object(enrollment, "write_launch_policy") as publish):
    catalog.return_value = ("legacy", {"schema": 1})
    try:
        enrollment.use_signed_catalog()
    except ValueError as error:
        assert "Apply a signed executable policy revision" in str(error)
    else:
        raise AssertionError("managed containment adopted an unsigned catalog")
    publish.assert_not_called()
    catalog.return_value = ("verified", {"schema": 2, "revision": 3})
    enrollment.use_signed_catalog()
    publish_target.assert_called_once_with(target)
    publish.assert_called_once_with({**policy, "catalog": str(enrollment.executable_policy.CATALOG),
                                     "catalog_target": target}, broker, 901, previous=b"sample-policy")
PY
grep -qx "AppArmorProfile=-all-os-openedr-workspace-standalone" "$work/package/usr/lib/systemd/system/all-os-openedr-health.service"
cmp packaging/debian/all-os-openedr-workspace-recovery.service \
    "$work/package/usr/lib/systemd/system/all-os-openedr-workspace-recovery.service"
cmp packaging/debian/all-os-openedr-policy-recovery "$work/package/etc/apparmor.d/all-os-openedr-policy-recovery"
grep -Fxq 'AppArmorProfile=all-os-openedr-policy-recovery' \
    "$work/package/usr/lib/systemd/system/all-os-openedr-workspace-recovery.service"
for unit in all-os-openedr-health.service all-os-openedr-health.timer all-os-openedr-removable-storage.service \
    all-os-openedr-removable-copies.service all-os-openedr-tcp.service all-os-openedr-dns.service \
    all-os-openedr-protocol.service; do
    cmp "packaging/debian/$unit" "$work/package/usr/lib/systemd/system/$unit"
done
sed "s|/usr/lib/all-os-openedr|$work/package/usr/lib/all-os-openedr|g" \
    "$work/package/usr/bin/all-os-openedr-health" | sh -s -- --help >/dev/null
sed "s|/usr/lib/all-os-openedr|$work/package/usr/lib/all-os-openedr|g" \
    "$work/package/usr/bin/all-os-openedr-response" | sh -s -- sign --help >/dev/null
test -x "$work/package/usr/share/all-os-openedr/wazuh/all-os-openedr-response"
for filename in audit-localfile.xml 110110-openedr-execution_rules.xml samba-localfile.xml ima-dispatch.conf ima-localfile.xml containment-localfile.xml containment-audit-localfile.xml \
    lifecycle-localfile.xml file-provenance-localfile.xml executable-localfile.xml response-localfile.xml health-localfile.xml policy-localfile.xml \
    removable-copies-localfile.xml removable-storage-localfile.xml tcp-localfile.xml dns-localfile.xml protocol-localfile.xml \
    110100-openedr_rules.xml all-os-openedr-response \
    openedr-samba_decoders.xml 110114-openedr-samba_rules.xml; do
    cmp "integrations/wazuh/$filename" "$work/package/usr/share/all-os-openedr/wazuh/$filename"
done
cmp packaging/debian/tcp-observations.bt "$work/package/usr/share/all-os-openedr/network/tcp-observations.bt"
dns_program="$work/package/usr/share/all-os-openedr/network/dns-observations.bt"
grep -qx 'fentry:ip_send_skb' "$dns_program"
grep -qx 'fentry:ip6_send_skb' "$dns_program"
test "$(grep -c '^fentry:' "$dns_program")" -eq 2
cmp packaging/debian/protocol-observations.bpf.c "$work/package/usr/share/all-os-openedr/network/protocol-observations.bpf.c"
cmp packaging/debian/protocol-bpf-license.txt "$work/package/usr/share/doc/all-os-openedr/protocol-bpf-license.txt"
cmp integrations/samba/rsyslog.conf "$work/package/usr/share/all-os-openedr/samba/rsyslog.conf"
(cd "$work/package/usr/lib/all-os-openedr" && python3 -B -m all_os_openedr --once --output "$work/packaged.jsonl")
test -s "$work/packaged.jsonl"
set -- --set image=example.invalid/manager:verification --set opensearchUrl=https://opensearch.example.invalid:9200 \
    --set opensearchSecret=indexer --set managementSecret=manager
helm lint deploy/chart --strict "$@"
helm template openedr deploy/chart "$@" > "$work/manifests.yaml"
grep -q '^[[:space:]]*nodeTaintsPolicy: Honor$' "$work/manifests.yaml"
