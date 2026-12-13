# Windows 11 release acceptance (not yet executed)

Use a clean Windows 11 x64 machine or VM. Do not disable security software, change auditing settings, or execute unknown samples for these checks. Record OS build and whether the process is elevated. Repeat as a standard user and, only if needed, with administrator rights on your own PC. Missing logs are an expected coverage limitation.

- [ ] Standalone EXE starts on Windows 11 without Python installed; red horse icon appears in Explorer, window and taskbar.
- [ ] Overview shows dashes before the scan and real counts afterward; partial coverage is explicit.
- [ ] Processes, connections, services, drivers, startup and scheduled tasks populate; compare a few rows against Task Manager / Windows built-in tools.
- [ ] Authenticode result agrees with Windows for a known installed signed file; inaccessible/unsigned files are shown as unknown or unsigned rather than confirmed malware.
- [ ] Risks filter and full finding card work; OneDrive/Discord/Roblox are not flagged solely for AppData.
- [ ] File inspection computes SHA-256, displays PE metadata without executing a trusted sample, handles a non-PE document.
- [ ] Launch history and timeline show available logs, or an explicit coverage limitation.
- [ ] Snapshot save, reload, compare and JSON/HTML export work locally; no private data uploaded.
- [ ] Start/stop monitoring; change interval; open/close Notepad to observe a change.
- [ ] Switch RU/EN, restart, verify preferences persist; report field names and raw OS strings may remain unchanged.
- [ ] Check releases manually for your public repo; test no release, network failure, same/newer version; automatic check only after opt-in.
- [ ] Optional VirusTotal lookup of a known file hash with your own key, then close and reopen; key not saved.
- [ ] Close during an active scan/update; graceful completion, no crash.
- [ ] Confirm UI at 100% and 150% display scaling and on a small screen.

CI runs on Windows Server 2022, which is not Windows 11. Do not label the release stable until the checklist is actually executed. The generated screenshots use synthetic data and must not be mistaken for a real scan.
