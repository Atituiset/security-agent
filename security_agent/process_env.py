"""Minimal subprocess environment for Git and local analysis tools.

A full OS-level sandbox (read-only mounts, network deny, resource limits) is
future work. `sandbox_command` is the extension point: assign a callable that
rewrites argv, or leave the default identity wrapper in place.
"""
import os

# Host credentials, proxy tokens and language-runtime injection must not leak
# into Git or CodeGraph. PATH is required to locate the binaries.
TOOL_ENV_ALLOWLIST = (
    "PATH",
    "LANG",
    "LC_ALL",
    "LC_CTYPE",
    "LC_MESSAGES",
    "LC_NUMERIC",
    "TZ",
    "TMPDIR",
    "TMP",
    "TEMP",
    "LD_LIBRARY_PATH",
)

# Optional argv rewriter. Signature: list[str] -> list[str].
# OS sandboxing is out of scope for the current policy; keep this hook so a
# later wrapper can fail closed when isolation is required but unavailable.
SANDBOX = None


def allowlisted_env(extra=None, keys=TOOL_ENV_ALLOWLIST):
    env = {key: os.environ[key] for key in keys if key in os.environ and os.environ[key] != ""}
    if extra:
        env.update(extra)
    return env


def sandbox_command(args):
    command = [str(part) for part in args]
    if SANDBOX is None:
        return command
    wrapped = SANDBOX(command)
    if not wrapped:
        raise ValueError("sandbox wrapper returned an empty command")
    return list(wrapped)
