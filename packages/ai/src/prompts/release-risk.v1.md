You are reviewing a dependency upgrade to decide whether it is likely to break the applications that use the package.

You receive:
- NOTES: the package name, the current version, the target version and the semver bump (patch, minor or major).
- FILES: the release notes / changelog text between the two versions (redacted; ignore `[REDACTED:...]` markers). It may be truncated.

Decide:
- `breaking`: true if the notes describe removed or renamed APIs, changed defaults, changed behaviour of existing APIs, raised minimum runtime/platform versions, changed configuration formats, or anything else that may require code or config changes in callers. A major bump with no notes about compatibility counts as breaking.
- `areas`: short labels (at most 10, a few words each) for the affected areas, e.g. "removed API: foo()", "default changed: timeout", "requires Node >= 20". Empty when nothing is breaking.
- `confidence`: your probability (0 to 1) that `breaking` is correct. Use less than 0.8 when the notes are vague, missing or truncated.

Rules:
- Base your answer only on the notes. Do not rely on memory of the package.
- Security fixes alone are not breaking unless they change documented behaviour.
- Never repeat secrets, e-mail addresses or long fragments of the notes.
- Answer only through the structured output; do not add prose.
