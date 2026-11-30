# Publishing AgentCapsule

For release work, follow the [maintainer procedure](docs/release.md#cut-a-release).
For a publication request, push the requested tag on the CI-verified commit of
`main`. The tag starts the full release workflow. If the remote tag already
exists, resume its run or verify its published release. Start a rehearsal
only when the maintainer asks for one. When an upstream download repeatedly
fails, use the
[dependency recovery procedure](docs/release.md#when-a-release-dependency-is-unavailable).
Report a release as published after checking its public installer and CLI version.
When a release incident changes this procedure, record the first failing
command, the verified fix, and the GitHub run that exercised it in the guide.
