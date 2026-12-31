# Sigma Detection Rules

A small collection of original [Sigma](https://github.com/SigmaHQ/sigma) detection rules for common attacker behaviors, mapped to MITRE ATT&CK. Built as part of my SOC analyst learning path.

## Rules

| Rule | Platform | ATT&CK | Level | Tested in lab |
|------|----------|--------|-------|---------------|
| [Encoded PowerShell command](rules/windows/proc_creation_win_powershell_encoded_command.yml) | Windows | T1059.001, T1027 | Medium | ☐ |
| [Certutil file download](rules/windows/proc_creation_win_certutil_download.yml) | Windows | T1105 | High | ☐ |
| [Scheduled task to user-writable path](rules/windows/proc_creation_win_schtasks_user_path.yml) | Windows | T1053.005 | Medium | ☐ |
| [Office app spawning shell](rules/windows/proc_creation_win_office_spawn_shell.yml) | Windows | T1204.002, T1566.001 | High | ☐ |
| [Event logs cleared via wevtutil](rules/windows/proc_creation_win_wevtutil_clear_logs.yml) | Windows | T1070.001 | High | ☐ |
| [Run key persistence, user path](rules/windows/registry_set_win_run_key_user_path.yml) | Windows | T1547.001 | Medium | ☐ |
| [Shadow copies deleted via vssadmin](rules/windows/proc_creation_win_vssadmin_delete_shadows.yml) | Windows | T1490 | High | ☐ |
| [Bash reverse shell via /dev/tcp](rules/linux/proc_creation_lnx_bash_reverse_shell.yml) | Linux | T1059.004 | High | ☐ |

## Usage

Validate the rules:

```bash
pip install sigma-cli
sigma check rules/
```

Convert to a SIEM query (install the backend and pipeline first):

```bash
sigma plugin install splunk
sigma convert -t splunk -p splunk_windows rules/windows/
```

Other backends (Elasticsearch, Microsoft Sentinel, and more) are available through `sigma plugin list`.

## Lab validation

See [TESTING.md](TESTING.md) for benign commands that generate the telemetry each rule looks for. Rules are marked as tested only after I have confirmed a match against real lab logs.

## Notes on tuning

Every rule lists known false positives. Rules rated Medium are expected to need allow-listing in a real environment, so treat them as triage leads rather than confirmed incidents.

## License

MIT
