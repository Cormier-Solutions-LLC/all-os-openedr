"""Report assignment changes between two copies of a systemd configuration file."""

import argparse
import json
import os
import re
import stat


MAX_FILE_SIZE = 1024 * 1024
SECTION = re.compile(r"\[([A-Za-z][A-Za-z0-9-]*)\]")
DIRECTIVE = re.compile(r"[A-Za-z][A-Za-z0-9-]*")
WHITESPACE = " \t\n\r\f\v"


def file_revision(info):
    return info.st_dev, info.st_ino, info.st_size, info.st_mtime_ns, info.st_ctime_ns


def read_config(path):
    flags = os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC
    with os.fdopen(os.open(path, flags), "rb") as config:
        before = os.fstat(config.fileno())
        if not stat.S_ISREG(before.st_mode):
            raise ValueError("expected a regular file")
        if before.st_size > MAX_FILE_SIZE:
            raise ValueError("file exceeds the comparison size limit")
        data = config.read(MAX_FILE_SIZE + 1)
        after = os.fstat(config.fileno())
        current = os.stat(path, follow_symlinks=False)
        if len(data) > MAX_FILE_SIZE or after.st_size != len(data):
            raise ValueError("file is too large or changed during comparison")
        if file_revision(before) != file_revision(after) or file_revision(after) != file_revision(current):
            raise ValueError("file changed during comparison")
    return data.decode("utf-8-sig")


def logical_lines(text):
    fragments = []
    for number, raw in enumerate(text.removesuffix("\n").split("\n"), 1):
        line = raw.removesuffix("\r")
        if line.lstrip(WHITESPACE).startswith(("#", ";")):
            continue
        if not fragments:
            start = number
        if (len(line) - len(line.rstrip("\\"))) % 2:
            fragments.append(line[:-1])
            continue
        fragments.append(line)
        yield start, " ".join(fragments).strip(WHITESPACE)
        fragments.clear()
    if fragments:
        raise ValueError(f"unfinished continuation at line {start}")


def assignments(text):
    result = {}
    section = None
    for number, line in logical_lines(text):
        if not line:
            continue
        match = SECTION.fullmatch(line)
        if match:
            section = match[1]
            continue
        name, separator, value = line.partition("=")
        name = name.rstrip(WHITESPACE)
        if not section or not separator or not DIRECTIVE.fullmatch(name) or "\0" in value:
            raise ValueError(f"unsupported configuration syntax at line {number}")
        result.setdefault((section, name), []).append(value.strip(WHITESPACE))
    return result


def changes(before, after):
    for section, name in sorted(before.keys() | after.keys()):
        old = before.get((section, name))
        new = after.get((section, name))
        if old != new:
            kind = "added" if old is None else "removed" if new is None else "changed"
            yield {"section": section, "directive": name, "change": kind}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("baseline", help="path to a prior copy of the file")
    parser.add_argument("current", help="path to the current unit or drop-in file")
    args = parser.parse_args()
    inputs = []
    for label, path in (("baseline", args.baseline), ("current", args.current)):
        try:
            inputs.append(assignments(read_config(path)))
        except UnicodeError:
            parser.error(f"{label}: expected UTF-8 configuration")
        except OSError as error:
            parser.error(f"{label}: {error.strerror}")
        except ValueError as error:
            parser.error(f"{label}: {error}")
    print(json.dumps({"changes": list(changes(*inputs))}))


if __name__ == "__main__":
    main()
