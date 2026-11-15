import subprocess


def search(pattern: str) -> str:
    """Search using a pattern supplied in a request parameter."""
    result = subprocess.run(
        "/usr/bin/find /tmp -name " + pattern,
        shell=True,
        check=True,
        capture_output=True,
        text=True,
    )
    return result.stdout
