from pathlib import Path
from src.vulnerability_scanner.dependency_checker import check_dependencies


def test_missing_requirements_file():
    result = check_dependencies("/tmp/file_that_does_not_exist.txt")
    assert result["status"] == "error"


def test_checker_function_exists():
    assert callable(check_dependencies)
