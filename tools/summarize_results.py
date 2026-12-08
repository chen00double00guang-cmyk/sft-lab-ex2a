"""Aggregate case-level counts in the Lab 2A results CSV."""

import csv
from pathlib import Path


def summarize(path: Path) -> tuple[int, int, int]:
    cases = set()
    attempts = passed = 0
    with path.open(encoding="utf-8", newline="") as stream:
        rows = csv.DictReader(stream)
        if rows.fieldnames != ["case", "attempts", "passed"]:
            raise ValueError("Expected columns: case, attempts, passed")
        for row in rows:
            case = row["case"]
            if not case or case in cases:
                raise ValueError(f"Invalid or duplicate case on line {rows.line_num}")
            try:
                case_attempts = int(row["attempts"])
                case_passed = int(row["passed"])
            except (TypeError, ValueError) as exc:
                raise ValueError(f"Invalid count on line {rows.line_num}") from exc
            if case_attempts <= 0 or not 0 <= case_passed <= case_attempts:
                raise ValueError(f"Inconsistent counts on line {rows.line_num}")
            cases.add(case)
            attempts += case_attempts
            passed += case_passed
    if not cases:
        raise ValueError("Expected at least one case")
    return len(cases), attempts, passed


if __name__ == "__main__":
    data_path = Path(__file__).resolve().parents[1] / "results" / "runs.csv"
    cases, attempts, passed = summarize(data_path)
    print(f"{cases} cases, {passed}/{attempts} runs passed")
