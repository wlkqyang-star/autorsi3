# Publishing checklist

This source snapshot deliberately omits repository-dependent metadata because no
public repository exists yet. Configure the following only after the repository exists:

1. Read the canonical HTTPS repository URL from the created repository itself.
2. Add `[project.urls]` entries for the real homepage, repository,
   documentation, and issue tracker to `pyproject.toml`.
3. Add `repository-code` with that same real URL to `CITATION.cff`.
4. In repository **Settings → Code security and analysis**, enable **Private
   vulnerability reporting**. Confirm that the `Security` tab exposes `Report a
   vulnerability` before making the repository public.
5. Rebuild the wheel, sdist, and GitHub ZIP; run all scanners, Twine, clean
   installs, deterministic rebuilds, and the complete acceptance suite.

Do not use an owner/repository placeholder, an uncreated future URL, or a private
local email address. If the repository or private reporting channel is not yet
real and testable, the public-release step remains incomplete.

## Distribution scanner contract

The distribution scan is intentionally fail-closed. It streams and content-scans
every regular wheel and sdist member under fixed member-count, per-member, aggregate,
and compressed-artifact limits; checks the wheel `RECORD` hashes and sizes; and
requires both archives to match the exact v0.1.0 public file surface. The sdist
`SOURCES.txt` must describe that same surface.

Adding or removing an intentional public file therefore requires updating the
scanner allowlist and rebuilding both artifacts. A stale allowlist is a
release-blocking failure, not a compatibility warning.
