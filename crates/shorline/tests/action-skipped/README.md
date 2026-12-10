# The Action's test tree for `fail-on-skipped`

`Broken.java` has a syntax error on purpose. CI runs the Action on this
tree with `fail-on-skipped: true` and expects it to fail the job.
