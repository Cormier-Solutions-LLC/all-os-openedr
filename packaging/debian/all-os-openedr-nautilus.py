"""Open a selected local file through the enrolled graphical intake."""

import json
import os
import time
from pathlib import Path

import gi

gi.require_version("Nautilus", "4.0")
from gi.repository import Gio, GLib, GObject, Nautilus


class OpenEDRIntakeMenu(GObject.GObject, Nautilus.MenuProvider):
    def __init__(self):
        super().__init__()
        self.directory = None
        self.refresh_after = 0
        self.refresh_pending = False
        if os.environ.get("WAYLAND_DISPLAY"):
            self.refresh_directory()

    def refresh_directory(self):
        if self.refresh_pending or time.monotonic() < self.refresh_after:
            return
        try:
            query = Gio.Subprocess.new(
                ["/usr/bin/all-os-openedr-run", "--query-graphical-intake"],
                Gio.SubprocessFlags.STDOUT_PIPE | Gio.SubprocessFlags.STDERR_SILENCE,
            )
        except GLib.Error:
            self.update_directory(None)
            return
        self.refresh_pending = True
        query.communicate_utf8_async(None, None, self.lookup_completed)

    def lookup_completed(self, query, result):
        directory = None
        try:
            _, stdout, _ = query.communicate_utf8_finish(result)
            if query.get_successful():
                path = json.loads(stdout)
                if isinstance(path, str) and Path(path).is_absolute():
                    directory = Path(path)
        except (GLib.Error, ValueError, RecursionError):
            pass
        self.update_directory(directory)

    def update_directory(self, directory):
        self.refresh_pending = False
        self.refresh_after = time.monotonic() + 5
        if self.directory != directory:
            self.directory = directory
            self.emit_items_updated_signal()

    def get_file_items(self, files):
        if len(files) != 1 or not os.environ.get("WAYLAND_DISPLAY"):
            return []
        file = files[0]
        location = file.get_location()
        if location is None or not location.is_native() or file.get_file_type() != Gio.FileType.REGULAR:
            return []
        filename = location.get_path()
        if filename is None:
            return []
        path = Path(filename)
        self.refresh_directory()
        if self.directory is None or self.directory not in path.parents or ".." in path.parts:
            return []
        actions = []
        for name, label, mode in (
            ("open_intake", "Open in All OS OpenEDR Containment", "--graphical"),
            ("open_x11_intake", "Open as X11 in All OS OpenEDR Containment", "--graphical-x11"),
        ):
            action = Nautilus.MenuItem(
                name=f"AllOSOpenEDR::{name}", label=label,
                tip="Open this file in the protected application launcher",
            )
            action.connect("activate", self.open_intake, str(path), mode)
            actions.append(action)
        return actions

    def open_intake(self, _action, filename, mode):
        Gio.Subprocess.new([
            "/usr/lib/all-os-openedr/all-os-openedr-desktop-download", mode, "--intake-only", filename,
        ], Gio.SubprocessFlags.NONE)
