import subprocess


def status_text() -> str:
    """Return the fixed health response; no request or environment data is read."""
    result = subprocess.run(
        "/usr/bin/printf fixture-ready",
        shell=True,
        check=True,
        capture_output=True,
        text=True,
    )
    return result.stdout
