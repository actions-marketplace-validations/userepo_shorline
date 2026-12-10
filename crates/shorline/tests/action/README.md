# The Action's test tree

The workflows run the Action on this tree and check what it writes
(`.github/scripts/check-action.sh`):

- `src/main` has an MD5 call, which is `weak-now`, and RSA with a 3072-bit
  key, which is `quantum-vulnerable`.
- `src/test` has a SHA-1 call, which the workflows leave out with
  `exclude: /src/test/`. A pattern that starts with `/` would be changed
  into a Windows path by Git Bash if the Action passed it on as it is.

A change here needs the same change in the check script.
