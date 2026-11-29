"""Open a selected local file through the enrolled graphical intake."""

import os
import sys
import time
from pathlib import Path
from threading import Thread

import gi

gi.require_version("Nautilus", "4.0")
from gi.repository import Gio, GLib, GObject, Nautilus


sys.path.insert(0, "/usr/lib/all-os-openedr")
try:
    from all_os_openedr.launch_broker import query_graphical_intake
finally:
    sys.path.pop(0)


class OpenEDRIntakeMenu(GObject.GObject, Nautilus.MenuProvider):
    def __init__(self):
        super().__init__()
        self.directory = None
        self.refresh_after = 0
        self.refresh_pending = False
        if os.environ.get("WAYLAND_DISPLAY"):
            self.refresh_directory()

    def refresh_directory(self):
        if not self.refresh_pending and time.monotonic() >= self.refresh_after:
            self.refresh_pending = True
            Thread(target=self.lookup_directory, daemon=True).start()

    def lookup_directory(self):
        try:
            directory = query_graphical_intake()
        except (OSError, ValueError, RecursionError):
            directory = None
        GLib.idle_add(self.update_directory, directory)

    def update_directory(self, directory):
        self.refresh_pending = False
        self.refresh_after = time.monotonic() + 5
        if self.directory != directory:
            self.directory = directory
            self.emit_items_updated_signal()
        return GLib.SOURCE_REMOVE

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
        action = Nautilus.MenuItem(
            name="AllOSOpenEDR::open_intake", label="Open in All OS OpenEDR Containment",
            tip="Open this file in the protected application launcher",
        )
        action.connect("activate", self.open_intake, str(path))
        return [action]

    def open_intake(self, _action, filename):
        Gio.Subprocess.new([
            "/usr/lib/all-os-openedr/all-os-openedr-desktop-download", "--graphical", "--intake-only", filename,
        ], Gio.SubprocessFlags.NONE)
