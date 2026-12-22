"""Privileged integration boundary, not yet exposed by the service dispatcher."""
import fcntl
import os
import stat
from . import hybrid_iso, raw_iso, raw_integrity


def deploy(engine, source_fd, expected, user, digest, lock_fd, authorize, check, emit):
    """Caller owns launch lock, source descriptor and durable job lifecycle.

    authorize must enforce deployment policy and consume any one-shot grant.
    No automatic fallback or partition formatting is performed here.
    """
    lock = os.fstat(lock_fd)
    canonical = (engine.BASE / 'launch.lock').stat()
    if (lock.st_uid != 0 or not stat.S_ISREG(lock.st_mode) or lock.st_mode & 0o022
            or (lock.st_dev, lock.st_ino) != (canonical.st_dev, canonical.st_ino)):
        raise ValueError('Verrou systeme invalide')
    fcntl.flock(lock_fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
    if fcntl.fcntl(source_fd, fcntl.F_GETFL) & os.O_ACCMODE != os.O_RDONLY:
        raise ValueError('Source non ouverte en lecture seule')
    if not stat.S_ISREG(os.fstat(source_fd).st_mode):
        raise ValueError('Source non reguliere')
    with os.fdopen(os.dup(source_fd), 'rb') as stream:
        probe = hybrid_iso.probe(stream)
    if not probe['raw_candidate']:
        raise ValueError('ISO hybride non reconnue')
    check()
    raw_integrity.check_target(engine, expected, user)
    authorize()
    check()
    fd = raw_integrity.open_target(engine, expected, user)
    try:
        def guard():
            check()
            raw_integrity.check_target(engine, expected, user)
        return raw_iso.transfer(source_fd, fd, expected, digest, guard, emit)
    finally:
        os.close(fd)
