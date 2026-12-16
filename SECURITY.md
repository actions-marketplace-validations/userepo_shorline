# Security

## Report a problem

Report it in private, through GitHub: open [a new report](https://github.com/userepo/shorline/security/advisories/new), or choose "Report a vulnerability" on the repository's Security tab. Please don't open a public issue for it.

Say which version you used, what you did and what happened. A small file that shows the problem helps most.

## What counts

- Scanned code that makes Shorline run a program, write outside the files it was told to write, or read outside the scanned directory in a way that shows in its output.
- A secret in the CBOM that the README says is left out.
- A way to change what the Action downloads or runs.

These are bugs to report in a public [issue](https://github.com/userepo/shorline/issues): a call that Shorline misses, names wrongly or rates wrongly, and a scan that crashes or takes too long.

## Versions

Fixes go into a new release. Older releases are not changed, so use the latest one.
