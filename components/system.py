"""OS-level tweaks."""
try:
    import resource
except ImportError:  # Windows
    resource = None

from . import output


def raise_fd_limit(max_workers: int) -> int:
    """Raise the file descriptor limit (Linux/macOS) so every connection gets a socket.
    Returns the number of connections that can actually be used."""
    if resource is None:
        return max_workers
    try:
        soft, hard = resource.getrlimit(resource.RLIMIT_NOFILE)
        wanted = max_workers + 256
        if soft < wanted:
            new_soft = wanted if hard == resource.RLIM_INFINITY else min(wanted, hard)
            resource.setrlimit(resource.RLIMIT_NOFILE, (new_soft, hard))
            soft = new_soft
        if soft < wanted:
            max_workers = max(1, soft - 256)
            output.warn(f"File descriptor limit too low, using {max_workers} connections")
    except Exception:
        pass
    return max_workers
