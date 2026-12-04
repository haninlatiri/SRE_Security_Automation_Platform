import json
import shutil
import subprocess
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List, Optional


class ScannerUtils:
    """
    Utility functions shared by security scanners.

    Responsibilities:
    - check if a command-line tool is installed
    - execute scanner commands safely
    - parse JSON outputs
    - return standardized scanner execution results
    """

    @staticmethod
    def command_exists(command: str) -> bool:
        return shutil.which(command) is not None

    @staticmethod
    def run_command(
        command: List[str],
        working_directory: Optional[str] = None,
        timeout_seconds: int = 120
    ) -> Dict[str, Any]:
        started_at = datetime.now(timezone.utc).isoformat()

        try:
            completed_process = subprocess.run(
                command,
                cwd=working_directory,
                capture_output=True,
                text=True,
                timeout=timeout_seconds,
                check=False
            )

            return {
                "event_type": "SCANNER_COMMAND_EXECUTED",
                "command": command,
                "working_directory": working_directory,
                "started_at": started_at,
                "finished_at": datetime.now(timezone.utc).isoformat(),
                "success": completed_process.returncode == 0,
                "return_code": completed_process.returncode,
                "stdout": completed_process.stdout,
                "stderr": completed_process.stderr,
                "error": None
            }

        except subprocess.TimeoutExpired as error:
            return {
                "event_type": "SCANNER_COMMAND_TIMEOUT",
                "command": command,
                "working_directory": working_directory,
                "started_at": started_at,
                "finished_at": datetime.now(timezone.utc).isoformat(),
                "success": False,
                "return_code": None,
                "stdout": error.stdout,
                "stderr": error.stderr,
                "error": f"Command timed out after {timeout_seconds} seconds"
            }

        except Exception as error:
            return {
                "event_type": "SCANNER_COMMAND_FAILED",
                "command": command,
                "working_directory": working_directory,
                "started_at": started_at,
                "finished_at": datetime.now(timezone.utc).isoformat(),
                "success": False,
                "return_code": None,
                "stdout": "",
                "stderr": "",
                "error": str(error)
            }

    @staticmethod
    def parse_json_output(raw_output: str) -> Dict[str, Any]:
        if not raw_output:
            return {
                "parsed": False,
                "data": {},
                "error": "Empty output"
            }

        try:
            return {
                "parsed": True,
                "data": json.loads(raw_output),
                "error": None
            }

        except json.JSONDecodeError as error:
            return {
                "parsed": False,
                "data": {},
                "error": str(error)
            }

    @staticmethod
    def read_json_file(file_path: str) -> Dict[str, Any]:
        path = Path(file_path)

        if not path.exists():
            return {
                "read": False,
                "data": {},
                "error": f"File not found: {file_path}"
            }

        try:
            with open(path, "r", encoding="utf-8") as json_file:
                return {
                    "read": True,
                    "data": json.load(json_file),
                    "error": None
                }

        except Exception as error:
            return {
                "read": False,
                "data": {},
                "error": str(error)
            }

    @staticmethod
    def write_json_file(file_path: str, data: Dict[str, Any]) -> Dict[str, Any]:
        path = Path(file_path)
        path.parent.mkdir(parents=True, exist_ok=True)

        try:
            with open(path, "w", encoding="utf-8") as json_file:
                json.dump(data, json_file, indent=2, default=str)

            return {
                "written": True,
                "file_path": file_path,
                "error": None
            }

        except Exception as error:
            return {
                "written": False,
                "file_path": file_path,
                "error": str(error)
            }

    @staticmethod
    def build_tool_unavailable_result(
        scanner_name: str,
        tool_name: str
    ) -> Dict[str, Any]:
        return {
            "scanner": scanner_name,
            "timestamp": datetime.now(timezone.utc).isoformat(),
            "success": False,
            "tool_available": False,
            "vulnerabilities": [],
            "raw_output": {},
            "error": f"{tool_name} is not installed or not available in PATH"
        }

    @staticmethod
    def build_file_missing_result(
        scanner_name: str,
        file_name: str,
        project_path: str
    ) -> Dict[str, Any]:
        return {
            "scanner": scanner_name,
            "timestamp": datetime.now(timezone.utc).isoformat(),
            "success": True,
            "tool_available": True,
            "scan_skipped": True,
            "reason": f"{file_name} not found",
            "project_path": project_path,
            "vulnerabilities": [],
            "raw_output": {},
            "error": None
        }

    @staticmethod
    def current_timestamp() -> str:
        return datetime.now(timezone.utc).isoformat()