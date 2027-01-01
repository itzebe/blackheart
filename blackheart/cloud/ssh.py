"""The InstaBox SSH gateway: the username is the key, and no secret sits on disk.

``ssh -p 2222 ibssh_<token>@ssh.instabox.sh`` authenticates with the SSH ``none``
method -- the token in the username *is* the credential -- so there is no private
key to store, rotate or leak. This module turns that into the same verified
answer the API barrier gives: either the machine answered a real command, or it
is unavailable with the reason.

The client is not a dependency: the system ``ssh`` binary is used when present,
an importable ``paramiko`` otherwise, and a host with neither is ``BLOCKED`` with
the remedy -- never a silent local fallback.
"""

from __future__ import annotations

import os
import re
import subprocess
from dataclasses import dataclass
from pathlib import Path
from typing import Callable, Mapping, Optional

ENV = "BLACKHEART_INSTABOX_SSH"
DEFAULT_PORT = 2222
PROBE_COMMAND = "uname -s; nproc"


class SSHUnavailable(RuntimeError):
    """The gateway could not be reached or proved. Never read as ready."""


@dataclass(frozen=True)
class SSHTarget:
    user: str
    host: str
    port: int = DEFAULT_PORT

    @classmethod
    def parse(cls, spec: str) -> "SSHTarget":
        spec = spec.strip()
        m = re.match(r"^(?P<user>[^@]+)@(?P<host>[^:]+)(?::(?P<port>\d+))?$", spec)
        if not m:
            raise SSHUnavailable(f"{ENV} must be user@host[:port], got {redact(spec)!r}")
        return cls(m.group("user"), m.group("host"), int(m.group("port") or DEFAULT_PORT))

    @classmethod
    def from_env(cls, env: Optional[Mapping[str, str]] = None) -> Optional["SSHTarget"]:
        spec = (env or os.environ).get(ENV, "").strip()
        if not spec:
            try:
                spec = (Path.home() / ".blackheart" / "instabox_ssh").read_text().strip()
            except OSError:
                spec = ""
        return cls.parse(spec) if spec else None

    def __str__(self) -> str:
        return f"{redact(self.user)}@{self.host}:{self.port}"

    def argv(self, command: str) -> list[str]:
        return ["ssh", "-p", str(self.port), "-o", "BatchMode=yes",
                "-o", "StrictHostKeyChecking=accept-new", "-o", "ConnectTimeout=15",
                f"{self.user}@{self.host}", command]

    def run(self, command: str, *, runner: Optional[Callable[[list[str]], str]] = None,
            timeout: int = 30) -> str:
        if runner is not None:
            return runner(self.argv(command))
        try:
            out = subprocess.run(self.argv(command), capture_output=True, text=True,
                                 timeout=timeout, check=False)
        except FileNotFoundError:
            return self._run_paramiko(command, timeout=timeout)
        if out.returncode != 0:
            raise SSHUnavailable((out.stderr or out.stdout or "").strip()[:300]
                                 or f"ssh exited {out.returncode}")
        return out.stdout

    def _run_paramiko(self, command: str, *, timeout: int = 30) -> str:
        try:
            import paramiko  # noqa: PLC0415 - optional client, never a dependency
        except Exception as exc:  # noqa: BLE001
            raise SSHUnavailable(
                "no ssh client on this host: install openssh-client, or `pip install paramiko`"
            ) from exc
        try:
            transport = paramiko.Transport((self.host, self.port))
            transport.start_client(timeout=timeout)
            transport.auth_none(self.user)
            channel = transport.open_session()
            channel.exec_command(command)
            out = channel.makefile().read()
            transport.close()
            return out if isinstance(out, str) else out.decode(errors="replace")
        except Exception as exc:  # noqa: BLE001 - every failure is the same verdict
            raise SSHUnavailable(f"ssh gateway refused: {exc}") from exc

    def probe(self, *, runner: Optional[Callable[[list[str]], str]] = None) -> str:
        """A real command must answer before the machine is called ready."""
        out = self.run(PROBE_COMMAND, runner=runner).strip().splitlines()
        if not out or not out[0].startswith("Linux"):
            raise SSHUnavailable(f"the probe answered unexpectedly: {out[:2]}")
        cores = out[1].strip() if len(out) > 1 else "?"
        return f"instabox ssh ready ({out[0]} {cores} cores)"


def redact(user: str) -> str:
    """Never print the token: the username carries the credential."""
    return re.sub(r"^(ibssh_).*", r"\1***", user)


def probe_from_env(*, runner: Optional[Callable[[list[str]], str]] = None) -> Optional[str]:
    """Probe the configured gateway; ``None`` when none is configured."""
    target = SSHTarget.from_env()
    if target is None:
        return None
    return target.probe(runner=runner)


def _transport(target: "SSHTarget", timeout: int = 30):
    """A connected transport for the gateway: the username IS the credential."""
    try:
        import paramiko  # noqa: PLC0415 - optional client, never a dependency
    except Exception as exc:  # noqa: BLE001
        raise SSHUnavailable(
            "no ssh client on this host: install openssh-client, or `pip install paramiko`"
        ) from exc
    transport = paramiko.Transport((target.host, target.port))
    transport.start_client(timeout=timeout)
    transport.auth_none(target.user)
    return transport


#: A single file larger than this is not part of a source tree a search needs
#: (a vendored binary or a build artifact), so it is skipped rather than shipped.
MAX_FILE_BYTES = 8_000_000


def tarball_members(local_root: str, *,
                    exclude: tuple[str, ...] = (".git", "__pycache__", "node_modules")
                    ) -> list:
    """Every file to ship, as ``(absolute path, relative name)``.

    One walk, so the archive and the per-file fallback send the same set: a
    tarball that carried more (or less) than the fallback would make the two
    paths disagree about what the machine received.
    """
    import os

    members: list = []
    for dirpath, dirnames, filenames in os.walk(local_root):
        dirnames[:] = [d for d in dirnames if d not in exclude]
        for name in filenames:
            src = os.path.join(dirpath, name)
            try:
                if os.stat(src).st_size > MAX_FILE_BYTES:
                    continue
            except OSError:
                continue
            members.append((src, os.path.relpath(src, local_root)))
    return members


def build_tarball(local_root: str, dest: str, *,
                  exclude: tuple[str, ...] = (".git", "__pycache__", "node_modules")
                  ) -> int:
    """Write the tree to ``dest`` as a gzipped tar. Returns the file count.

    The tar is built with the standard library, so the machine needs nothing but
    ``tar`` to unpack it -- and one transfer replaces one round trip per file.
    """
    import tarfile

    members = tarball_members(local_root, exclude=exclude)
    with tarfile.open(dest, "w:gz") as archive:
        for src, rel in members:
            archive.add(src, arcname=rel, recursive=False)
    return len(members)


def upload_tree(target: "SSHTarget", local_root: str, remote_root: str,
                *, exclude: tuple[str, ...] = (".git", "__pycache__", "node_modules"),
                tarball: bool = True) -> int:
    """Copy a tree to the machine. Returns the number of files sent.

    In-process engines need the *source* on the box, not only the binaries, so
    this is the half that makes a Python search runnable there.

    The tree travels as **one** archive and is unpacked on the machine, because
    the per-file path costs one SFTP round trip per file plus one per directory:
    on the repository's own 2,170-file tree that is 2,170 transfers against 1.
    The per-file path is kept as the fallback for a machine whose ``tar`` cannot
    unpack the archive, and it sends the same set of files.
    """
    import os
    from pathlib import Path

    try:
        import paramiko  # noqa: PLC0415
    except Exception as exc:  # noqa: BLE001
        raise SSHUnavailable("no sftp client: install paramiko") from exc

    transport = _transport(target)
    sent = 0
    try:
        sftp = paramiko.SFTPClient.from_transport(transport)

        def ensure(path: str) -> None:
            cur = ""
            for part in path.strip("/").split("/"):
                cur += "/" + part
                try:
                    sftp.stat(cur)
                except IOError:
                    sftp.mkdir(cur)

        ensure(remote_root)
        shipped = (_upload_archive(target, sftp, local_root, remote_root,
                                   exclude=exclude) if tarball else None)
        if shipped is not None:
            sent = shipped
        else:
            for dirpath, dirnames, filenames in os.walk(local_root):
                dirnames[:] = [d for d in dirnames if d not in exclude]
                rel = os.path.relpath(dirpath, local_root)
                remote_dir = remote_root if rel == "." else f"{remote_root}/{rel}"
                ensure(remote_dir)
                for name in filenames:
                    src = Path(dirpath) / name
                    try:
                        if src.stat().st_size > MAX_FILE_BYTES:
                            continue
                        sftp.put(str(src), f"{remote_dir}/{name}")
                        sent += 1
                    except (IOError, OSError):
                        continue
        sftp.close()
    finally:
        transport.close()
    return sent


def _upload_archive(target: "SSHTarget", sftp, local_root: str, remote_root: str, *,
                    exclude: tuple[str, ...]):
    """Ship the tree as one archive and unpack it; the file count, or ``None`` to fall back."""
    import os
    import shlex
    import tempfile

    remote_archive = f"{remote_root.rstrip('/')}.tar.gz"
    local_archive = None
    try:
        with tempfile.NamedTemporaryFile(suffix=".tar.gz", delete=False) as handle:
            local_archive = handle.name
        count = build_tarball(local_root, local_archive, exclude=exclude)
        sftp.put(local_archive, remote_archive)
        command = (f"mkdir -p {shlex.quote(remote_root)} && "
                   f"tar xzf {shlex.quote(remote_archive)} -C {shlex.quote(remote_root)} && "
                   f"rm -f {shlex.quote(remote_archive)}")
        target.run(command)
        return count
    except (SSHUnavailable, OSError, ImportError):
        # The archive is already on the machine, so it is removed before the
        # caller falls back: a failed unpack must not leave litter in the tree.
        try:
            target.run(f"rm -f {shlex.quote(remote_archive)}")
        except Exception:  # noqa: BLE001 - the fallback is what matters here
            pass
        return None
    finally:
        if local_archive:
            try:
                os.unlink(local_archive)
            except OSError:
                pass
