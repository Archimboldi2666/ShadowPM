"""Confined reads, locks and atomic writes for the local project files."""

from contextlib import contextmanager
import fcntl
import os
from pathlib import Path
import stat
from uuid import uuid4


class UnsafePathError(OSError):
    pass


def relative_path(root, path):
    try:
        relative = Path(path).absolute().relative_to(Path(root).absolute())
        if ".." not in relative.parts:
            return relative
    except ValueError:
        pass
    raise UnsafePathError("路径必须位于仓库内")


@contextmanager
def directory(root, path, *, create=False):
    relative = relative_path(root, path)
    flags = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW
    fd = os.open(Path(root).resolve(), flags)
    try:
        for component in relative.parts:
            if create:
                try:
                    os.mkdir(component, mode=0o700, dir_fd=fd)
                except FileExistsError:
                    pass
            child = os.open(component, flags, dir_fd=fd)
            os.close(fd)
            fd = child
        yield fd
    finally:
        os.close(fd)


def regular_info(parent, name):
    info = os.stat(name, dir_fd=parent, follow_symlinks=False)
    if not stat.S_ISREG(info.st_mode):
        raise UnsafePathError("路径必须是普通文件，禁止符号链接")
    return info


def file_info(root, path):
    with directory(root, path.parent) as parent:
        return regular_info(parent, path.name)


def file_names(root, path):
    with directory(root, path) as parent:
        return os.listdir(parent)


def read_text(root, path, *, limit=None, optional=False):
    try:
        with directory(root, path.parent) as parent:
            regular_info(parent, path.name)
            flags = os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK
            with os.fdopen(os.open(path.name, flags, dir_fd=parent), "rb") as handle:
                if not stat.S_ISREG(os.fstat(handle.fileno()).st_mode):
                    raise UnsafePathError("路径必须是普通文件")
                data = handle.read() if limit is None else handle.read(limit + 1)
    except FileNotFoundError:
        if optional:
            return ""
        raise
    return decode_text(data, limit)


def decode_text(data, limit):
    if limit is not None and len(data) > limit:
        raise ValueError(f"输入超过 {limit} 字节上限")
    if b"\x00" in data:
        raise ValueError("输入包含 NUL 字节")
    return data.decode("utf-8")


@contextmanager
def locked(root, path, *, blocking=True):
    with directory(root, path.parent, create=True) as parent:
        try:
            regular_info(parent, path.name)
        except FileNotFoundError:
            pass
        flags = os.O_CREAT | os.O_RDWR | os.O_NOFOLLOW | os.O_NONBLOCK
        with os.fdopen(os.open(path.name, flags, 0o600, dir_fd=parent), "rb+") as handle:
            if not stat.S_ISREG(os.fstat(handle.fileno()).st_mode):
                raise UnsafePathError("锁路径必须是普通文件")
            try:
                fcntl.flock(handle, fcntl.LOCK_EX | (0 if blocking else fcntl.LOCK_NB))
            except BlockingIOError:
                yield False
            else:
                yield True


def atomic_write(root, path, text):
    with directory(root, path.parent, create=True) as parent:
        try:
            regular_info(parent, path.name)
        except FileNotFoundError:
            pass
        temp = "." + uuid4().hex + ".tmp"
        fd = os.open(temp, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600, dir_fd=parent)
        try:
            with os.fdopen(fd, "wb") as handle:
                handle.write(text.encode("utf-8"))
                handle.flush()
                os.fsync(handle.fileno())
            os.replace(temp, path.name, src_dir_fd=parent, dst_dir_fd=parent)
        finally:
            try:
                os.unlink(temp, dir_fd=parent)
            except FileNotFoundError:
                pass
