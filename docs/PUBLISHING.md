# Publication checklist

- Start with the clean distribution archive in a new folder; do not copy your installed application folder, Windows logs, or old Git history.
- Keep VirusTotal API keys out of source, environment files, screenshots and commit messages. The supplied test key is deliberately fake.
- Never publish real inventory exports or snapshots. These may contain user names, paths, IP addresses, service/task arguments and installed software details. Keep them outside the repository. File names and extensions alone do not guarantee detection by `.gitignore`.
- Use only synthetic demo screenshots produced by `scripts/screenshots.py`. Review the images before staging them. The bundled SVG is a design preview, not a real scan.
- Use GitHub's noreply commit address (Settings → Emails) and an intended public author name.
- Inspect staged files (`git status --short`, `git diff --cached --stat`, `git diff --cached`) before committing. Do not force-add ignored files or reuse a repository with unreviewed history.
- Start with private visibility if you want to review the GitHub Actions results and artifacts first. A public repository, including its commits and public CI logs, can be copied by others. Do not rely on deletion after publication to undo exposure.
- If a real token was ever committed, revoke/rotate it even if the commit is removed.
- Windows builds and GUI behavior still require actual Windows testing. The included executable build is not code-signed.
