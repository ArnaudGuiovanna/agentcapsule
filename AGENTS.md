# Publishing AgentCapsule

For release work, follow the [maintainer procedure](docs/release.md#cut-a-release).
Rehearse the complete build on the candidate commit before pushing a protected
version tag. When an upstream download repeatedly fails, use the
[dependency recovery procedure](docs/release.md#when-a-release-dependency-is-unavailable).
Report a release as published after checking its public installer and CLI version.
When a release incident changes this procedure, record the first failing
command, the verified fix, and the GitHub run that exercised it in the guide.
