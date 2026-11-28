# Security Policy

## Supported versions

The latest release on the `main` branch receives security fixes.

## Reporting a vulnerability

Please report suspected vulnerabilities privately through GitHub's
private vulnerability reporting on this repository, or by opening a
minimal issue that describes the impact without including exploit
details. Do not attach live malware samples to public issues.

## Design commitments

- RevKit never executes analysed samples.
- Core paths make no network calls.
- Archive entries with traversal paths or excessive sizes are rejected.
- Parsers are written defensively and regression-tested against
  malformed inputs; a parser crash on hostile input is treated as a
  security bug.
