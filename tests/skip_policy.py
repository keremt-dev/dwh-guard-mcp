"""Atlanan testin görünmez kalmaması (#67): DWH_GUARD_STRICT_SKIPS=1 iken beklenmeyen atlama koşuyu düşürür.

CI'da isteğe bağlı bir paket kurulmazsa (cryptography, keyring, trino) ilgili testler sessizce atlanır ve koşu yeşil
kalırdı. Yalnızca CI'nın sağlayamayacağı ortamlar beklenir: container isteyen testler ve başka işletim sistemi."""
import os
import re
import sys

EXPECTED = [r"_TEST_HOST tanımlı değil"]
if sys.platform != "win32":
    EXPECTED.append(r"yalnızca Windows")
_unexpected: list[str] = []


def _record(report) -> None:
    if report.skipped and not hasattr(report, "wasxfail"):
        reason = report.longrepr[2] if isinstance(report.longrepr, tuple) else str(report.longrepr)
        if not any(re.search(p, reason) for p in EXPECTED):
            _unexpected.append(f"{report.nodeid}: {reason}")


pytest_runtest_logreport = _record
pytest_collectreport = _record


def _strict() -> bool:
    return os.environ.get("DWH_GUARD_STRICT_SKIPS") == "1" and bool(_unexpected)


def pytest_sessionfinish(session):
    if _strict() and session.exitstatus == 0:
        session.exitstatus = 1


def pytest_terminal_summary(terminalreporter):
    if _strict():
        terminalreporter.section("beklenmeyen atlama (DWH_GUARD_STRICT_SKIPS)")
        for line in _unexpected:
            terminalreporter.write_line(line)
