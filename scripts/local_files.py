"""Confined reads, locks and atomic writes for the local project files.

POSIX 走 ``openat`` 风格的 fd 链（``dir_fd`` + ``O_NOFOLLOW``），Windows 走
「逐级拒绝 reparse point（符号链接 / NTFS junction）+ 句柄真实路径二次校验」。
两边对外暴露同一套接口，调用方不需要感知平台差异。
"""

from contextlib import contextmanager
import os
from pathlib import Path
import stat
from time import sleep
from uuid import uuid4

IS_WINDOWS = os.name == "nt"

if not IS_WINDOWS:
    import fcntl

# Windows 上 os 模块不一定导出这些常量，取 0 表示「该平台无此约束」。
O_BINARY = getattr(os, "O_BINARY", 0)
O_NOFOLLOW = getattr(os, "O_NOFOLLOW", 0)
O_NONBLOCK = getattr(os, "O_NONBLOCK", 0)

# FILE_ATTRIBUTE_REPARSE_POINT：符号链接、junction、挂载点共用的属性位。
REPARSE_POINT = 0x400

ATOMIC_WRITE_RETRIES = 3
ATOMIC_WRITE_BACKOFF = 0.02


class UnsafePathError(OSError):
    pass


def _reparse(info):
    """True when the metadata describes a reparse point (Windows symlink/junction)."""
    return bool(getattr(info, "st_file_attributes", 0) & REPARSE_POINT)


def relative_path(root, path):
    if IS_WINDOWS:
        return _windows_relative_path(root, path)
    try:
        relative = Path(path).absolute().relative_to(Path(root).absolute())
        if ".." not in relative.parts:
            return relative
    except ValueError:
        pass
    raise UnsafePathError("路径必须位于仓库内")


def _windows_relative_path(root, path):
    root_path = Path(root).absolute()
    target = Path(path).absolute()
    root_name = os.path.normcase(str(root_path).rstrip("\\/"))
    target_name = os.path.normcase(str(target))
    if target_name == root_name:
        return Path()
    if not target_name.startswith(root_name + os.sep):
        raise UnsafePathError("路径必须位于仓库内")
    relative = Path(str(target)[len(root_name) + 1:])
    if ".." in relative.parts:
        raise UnsafePathError("路径必须位于仓库内")
    return relative


@contextmanager
def directory(root, path, *, create=False):
    if IS_WINDOWS:
        with _windows_directory(root, path, create=create) as anchor:
            yield anchor
    else:
        with _posix_directory(root, path, create=create) as fd:
            yield fd


@contextmanager
def _posix_directory(root, path, *, create):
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


@contextmanager
def _windows_directory(root, path, *, create):
    relative = relative_path(root, path)
    anchor = Path(root).resolve()
    for component in relative.parts:
        anchor = anchor / component
        if create:
            try:
                os.mkdir(anchor, 0o700)
            except FileExistsError:
                pass
        info = os.lstat(anchor)
        if not stat.S_ISDIR(info.st_mode) or _reparse(info):
            raise UnsafePathError("路径必须是普通目录，禁止符号链接")
    yield anchor


def regular_info(parent, name):
    if IS_WINDOWS:
        info = os.stat(Path(parent) / name, follow_symlinks=False)
    else:
        info = os.stat(name, dir_fd=parent, follow_symlinks=False)
    if not stat.S_ISREG(info.st_mode) or _reparse(info):
        raise UnsafePathError("路径必须是普通文件，禁止符号链接")
    return info


def file_info(root, path):
    with directory(root, path.parent) as parent:
        return regular_info(parent, path.name)


def file_names(root, path):
    with directory(root, path) as parent:
        return os.listdir(parent)


def _open_confined(parent, name):
    flags = os.O_RDONLY | O_NOFOLLOW | O_NONBLOCK | O_BINARY
    if IS_WINDOWS:
        handle = os.open(Path(parent) / name, flags)
        try:
            confirm_handle_path(handle, parent)
        except BaseException:
            os.close(handle)
            raise
        return handle
    return os.open(name, flags, dir_fd=parent)


def confirm_handle_path(handle, root):
    """二次校验：Win32 句柄的真实路径必须仍在 ``root`` 之内。

    Windows 没有 ``O_NOFOLLOW``，逐级 lstat 校验与真正打开之间存在极小的竞态
    窗口。这里用 ``GetFinalPathNameByHandleW`` 拿句柄真实路径再做一次前缀比对；
    该 API 在部分网络盘上不可用，此时保留逐级校验的结果。
    """
    if not IS_WINDOWS:
        return
    final = _windows_final_path(handle)
    if final is None:
        return
    root_name = os.path.normcase(os.path.normpath(str(Path(root).resolve()))).rstrip("\\/")
    final_name = os.path.normcase(os.path.normpath(final)).rstrip("\\/")
    if final_name != root_name and not final_name.startswith(root_name + os.sep):
        raise UnsafePathError("句柄真实路径超出允许目录")


def _windows_final_path(handle):
    import ctypes
    import msvcrt
    from ctypes import wintypes

    kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
    getter = kernel32.GetFinalPathNameByHandleW
    getter.argtypes = [wintypes.HANDLE, wintypes.LPWSTR, wintypes.DWORD, wintypes.DWORD]
    getter.restype = wintypes.DWORD
    buffer = ctypes.create_unicode_buffer(32768)
    length = getter(msvcrt.get_osfhandle(handle), buffer, 32768, 0)
    if not length or length >= 32768:
        return None
    return _strip_nt_prefix(buffer.value)


def _strip_nt_prefix(path):
    for prefix in ("\\\\?\\UNC\\", "\\\\.\\UNC\\"):
        if path.startswith(prefix):
            return "\\\\" + path[len(prefix):]
    for prefix in ("\\\\?\\", "\\\\.\\"):
        if path.startswith(prefix):
            return path[len(prefix):]
    return path


def read_text(root, path, *, limit=None, optional=False):
    try:
        with directory(root, path.parent) as parent:
            regular_info(parent, path.name)
            with os.fdopen(_open_confined(parent, path.name), "rb") as handle:
                info = os.fstat(handle.fileno())
                if not stat.S_ISREG(info.st_mode):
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
        flags = os.O_CREAT | os.O_RDWR | O_NOFOLLOW | O_NONBLOCK | O_BINARY
        if IS_WINDOWS:
            target, extra = Path(parent) / path.name, {}
        else:
            target, extra = path.name, {"dir_fd": parent}
        with os.fdopen(os.open(target, flags, 0o600, **extra), "rb+") as handle:
            if not stat.S_ISREG(os.fstat(handle.fileno()).st_mode):
                raise UnsafePathError("锁路径必须是普通文件")
            if IS_WINDOWS:
                acquired = _windows_lock(handle, blocking)
            else:
                try:
                    fcntl.flock(handle, fcntl.LOCK_EX | (0 if blocking else fcntl.LOCK_NB))
                except BlockingIOError:
                    acquired = False
                else:
                    acquired = True
            yield acquired


def _windows_lock(handle, blocking):
    import msvcrt

    handle.seek(0)
    mode = msvcrt.LK_LOCK if blocking else msvcrt.LK_NBLCK
    try:
        msvcrt.locking(handle.fileno(), mode, 1)
    except OSError:
        return False
    return True


def atomic_write(root, path, text):
    with directory(root, path.parent, create=True) as parent:
        try:
            regular_info(parent, path.name)
        except FileNotFoundError:
            pass
        temp = "." + uuid4().hex + ".tmp"
        target = Path(parent) / temp if IS_WINDOWS else temp
        extra = {} if IS_WINDOWS else {"dir_fd": parent}
        fd = os.open(target, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600, **extra)
        try:
            with os.fdopen(fd, "wb") as handle:
                handle.write(text.encode("utf-8"))
                handle.flush()
                os.fsync(handle.fileno())
            _replace(temp, path.name, parent)
        finally:
            _unlink_quiet(temp, parent)


def _replace(temp, name, parent):
    if not IS_WINDOWS:
        os.replace(temp, name, src_dir_fd=parent, dst_dir_fd=parent)
        return
    # Windows 上目标被短暂读句柄占用时 os.replace 会抛 PermissionError，
    # 做几次短退避重试即可平滑通过（杀毒软件、索引服务常见）。
    source, destination = Path(parent) / temp, Path(parent) / name
    for attempt in range(ATOMIC_WRITE_RETRIES):
        try:
            os.replace(source, destination)
            return
        except PermissionError:
            if attempt == ATOMIC_WRITE_RETRIES - 1:
                raise
            sleep(ATOMIC_WRITE_BACKOFF)


def _unlink_quiet(temp, parent):
    try:
        if IS_WINDOWS:
            os.unlink(Path(parent) / temp)
        else:
            os.unlink(temp, dir_fd=parent)
    except (FileNotFoundError, PermissionError):
        pass
