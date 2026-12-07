"""统一的路径解析：程序目录与运行数据目录分离。"""

from __future__ import annotations

import hashlib
import os

APP_NAME = "CampusNetGuard"


def app_root() -> str:
    """项目根目录（含 main.py 的目录）。"""
    return os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


def data_dir() -> str:
    """运行期数据目录，默认 C:\\ProgramData\\CampusNetGuard。"""
    isolated = os.environ.get("CAMPUSNET_TEST_DATA")
    if isolated:
        return os.path.abspath(isolated)
    base = os.environ.get("PROGRAMDATA") or r"C:\ProgramData"
    return os.path.join(base, APP_NAME)


def log_dir() -> str:
    path = os.path.join(data_dir(), "logs")
    os.makedirs(path, exist_ok=True)
    return path


def config_path() -> str:
    return os.path.join(data_dir(), "config.json")


def state_path() -> str:
    return os.path.join(data_dir(), "state.json")


def lock_name() -> str:
    if os.environ.get("CAMPUSNET_TEST_DATA"):
        suffix = hashlib.sha256(os.path.normcase(os.path.realpath(data_dir())).encode()).hexdigest()[:16]
        return fr"Local\CampusNetGuard.TestInstance.{suffix}"
    return r"Local\CampusNetGuard.SingleInstance.v1"
