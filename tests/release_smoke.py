import fcntl
import json
import os
from pathlib import Path
import pty
import select
import struct
import subprocess
import sys
import tempfile
import termios
import time


def expect(fd, text):
    deadline = time.monotonic() + 10
    output = bytearray()
    while text not in output:
        remaining = deadline - time.monotonic()
        if remaining <= 0 or not select.select([fd], [], [], remaining)[0]:
            raise RuntimeError(f"Timed out waiting for {text!r}. Last output: {output[-500:]!r}")
        chunk = os.read(fd, 65536)
        if not chunk:
            raise RuntimeError(f"Terminal closed before {text!r}")
        output.extend(chunk)


def review_deletion(command, env):
    master, slave = pty.openpty()
    try:
        fcntl.ioctl(slave, termios.TIOCSWINSZ, struct.pack("HHHH", 30, 104, 0, 0))
        with subprocess.Popen(
            command, env=env, cwd=env["HOME"], start_new_session=True,
            stdin=slave, stdout=slave, stderr=slave,
        ) as app:
            try:
                expect(master, b"Scanned 1 files")
                for key, result in [
                    (b"l", b"release-leaf"),
                    (b"l", b"probe.dat"),
                    (b"m", b"MARKED"),
                    (b"x", b"DRY RUN"),
                    (b"\r", b"Trashed"),
                ]:
                    os.write(master, key)
                    expect(master, result)
                os.write(master, b"q")
                if app.wait(timeout=10) != 0:
                    raise RuntimeError(f"Scour exited with {app.returncode}")
            finally:
                if app.poll() is None:
                    app.kill()
    finally:
        os.close(master)
        os.close(slave)


def smoke(binary):
    with tempfile.TemporaryDirectory() as temp:
        home = Path(temp).resolve()
        cache = home / ".cache"
        probe = cache / "agent-scratch" / "release-leaf" / "probe.dat"
        probe.parent.mkdir(parents=True)
        payload = b"scour" * 1024
        probe.write_bytes(payload)
        env = {"HOME": str(home), "XDG_CACHE_HOME": str(cache), "TERM": "xterm-256color", "PATH": "/usr/bin:/bin"}
        command = [str(binary), "--no-system", "--dry-run", str(cache)]
        report = json.loads(subprocess.check_output([*command, "--json"], env=env, cwd=home, timeout=10))
        if report["scan_path"] != str(cache) or report["files_scanned"] != 1:
            raise RuntimeError("The JSON scan missed the fixture")
        review_deletion(command, env)
        if probe.read_bytes() != payload:
            raise RuntimeError("Dry run changed the file")
        print("Scanned one file, browsed two folders and confirmed a dry run with the file intact")


if __name__ == "__main__":
    smoke(Path(sys.argv[1]).resolve(strict=True))
