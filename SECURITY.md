# Security

Please don't open a public issue for a security problem. Write to david@runtimeadmin.com with "mcpshield-action" in the subject. You'll get a reply within a week.

It helps to have the version or commit, the steps to reproduce it, what you saw, and what you think it lets someone do. If you found a live key or someone's personal data, say where it is and leave the value out.

## What to report

- A config file that makes the action run something, read a file it wasn't pointed at, or reach the network.
- A key from a config whose value appears in the log, the job summary, an annotation or the pull request comment.
- Text in a config that breaks out of the summary or the comment.
- A way of writing a risky server so that the action scores it lower than the plain version.

A server you think is scored too high is an ordinary issue, and a public one is fine.

## Fixes

Fixes go into the next release and the `v1` tag. If you pin the action to a commit, move the pin when a release comes out. Please keep the details private until the fix is out. You'll be credited by the name you choose, or not at all if you'd prefer that.
