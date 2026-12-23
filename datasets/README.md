# Recorded attacks

These are **real events** recorded while real attack tools ran in a lab: Sysmon, Security, PowerShell and System
logs exported as JSON. Nothing here was written by hand.

## OTRF Security Datasets (`otrf/`)

18 recordings from the [Open Threat Research Forge Security Datasets](https://github.com/OTRF/Security-Datasets)
project (formerly Mordor), by Roberto and Jose Rodriguez and contributors, under the MIT License (see
[`otrf/LICENSE`](otrf/LICENSE)). They are unchanged. Each is an attack run with Empire, Covenant, Mimikatz or Atomic
Red Team in a small Windows domain lab, together with everything else the hosts logged meanwhile: that background
noise is what the false-positive tests check against.

`tests/test_mradar.py` checks that each recording raises exactly the rules below, no more and no fewer.

| Recording | SHA-256 | Rules it must raise |
|---|---|---|
| [`auditpol_system_user_auditpolicy_modification.zip`](https://github.com/OTRF/Security-Datasets/blob/master/datasets/atomic/windows/defense_evasion/host/auditpol_system_user_auditpolicy_modification.zip) | `5eb1776e7e9f7906…` | `audit-policy-disabled`, `security-log-cleared` |
| [`cmd_bitsadmin_download_psh_script.zip`](https://github.com/OTRF/Security-Datasets/blob/master/datasets/atomic/windows/defense_evasion/host/cmd_bitsadmin_download_psh_script.zip) | `8fb7bc9f3d82f672…` | `bitsadmin-transfer`, `security-log-cleared` |
| [`cmd_dumping_ntds_dit_file_ntdsutil.zip`](https://github.com/OTRF/Security-Datasets/blob/master/datasets/atomic/windows/credential_access/host/cmd_dumping_ntds_dit_file_ntdsutil.zip) | `4633882ab1e9eadd…` | `ntds-extraction`, `security-log-cleared` |
| [`cmd_mshta_vbscript_execute_psh.zip`](https://github.com/OTRF/Security-Datasets/blob/master/datasets/atomic/windows/defense_evasion/host/cmd_mshta_vbscript_execute_psh.zip) | `f5f700bc986bbe73…` | `mshta-script`, `security-log-cleared` |
| [`cmd_netsh_fw_mod_open_ports.zip`](https://github.com/OTRF/Security-Datasets/blob/master/datasets/atomic/windows/defense_evasion/host/cmd_netsh_fw_mod_open_ports.zip) | `3d887b38c6a92892…` | `firewall-rule-added`, `security-log-cleared` |
| [`cmd_sam_copy_esentutl.zip`](https://github.com/OTRF/Security-Datasets/blob/master/datasets/atomic/windows/credential_access/host/cmd_sam_copy_esentutl.zip) | `f7a71135778aeff6…` | `sam-hive-copy`, `security-log-cleared` |
| [`cmd_service_mod_fax.zip`](https://github.com/OTRF/Security-Datasets/blob/master/datasets/atomic/windows/privilege_escalation/host/cmd_service_mod_fax.zip) | `4a40cb09c514f1a4…` | `security-log-cleared`, `service-binpath-change`, `service-spawns-shell`, `suspicious-service-install` |
| [`covenant_dcsync_dcerpc_drsuapi_DsGetNCChanges.zip`](https://github.com/OTRF/Security-Datasets/blob/master/datasets/atomic/windows/credential_access/host/covenant_dcsync_dcerpc_drsuapi_DsGetNCChanges.zip) | `ccbb0e91c03fa1d5…` | `dcsync` |
| [`empire_launcher_vbs.zip`](https://github.com/OTRF/Security-Datasets/blob/master/datasets/atomic/windows/execution/host/empire_launcher_vbs.zip) | `812da270cf8cda6f…` | `amsi-bypass`, `encoded-powershell`, `script-host-spawns-shell`, `whoami-from-shell` |
| [`empire_mimikatz_logonpasswords.zip`](https://github.com/OTRF/Security-Datasets/blob/master/datasets/atomic/windows/credential_access/host/empire_mimikatz_logonpasswords.zip) | `bb4c057b62d781be…` | `encoded-powershell-then-lsass`, `lsass-memory-access`, `whoami-from-shell` |
| [`empire_persistence_registry_modification_run_keys_elevated_user.zip`](https://github.com/OTRF/Security-Datasets/blob/master/datasets/atomic/windows/persistence/host/empire_persistence_registry_modification_run_keys_elevated_user.zip) | `2809354d67902585…` | `run-key-persistence` |
| [`empire_psexec_dcerpc_tcp_svcctl.zip`](https://github.com/OTRF/Security-Datasets/blob/master/datasets/atomic/windows/lateral_movement/host/empire_psexec_dcerpc_tcp_svcctl.zip) | `8f40e7fc86bbbf31…` | `amsi-bypass`, `encoded-powershell`, `psexec-style-remote-service`, `service-spawns-shell`, `suspicious-service-install`, `whoami-from-shell` |
| [`empire_shell_net_localgroup_administrators.zip`](https://github.com/OTRF/Security-Datasets/blob/master/datasets/atomic/windows/discovery/host/empire_shell_net_localgroup_administrators.zip) | `7331af9e09f7cb45…` | `local-admin-discovery` |
| [`empire_uac_shellapi_fodhelper.zip`](https://github.com/OTRF/Security-Datasets/blob/master/datasets/atomic/windows/privilege_escalation/host/empire_uac_shellapi_fodhelper.zip) | `b8cc7aae826f5e4a…` | `amsi-bypass`, `encoded-powershell`, `uac-bypass-registry`, `whoami-from-shell` |
| [`empire_wdigest_downgrade.tar.gz`](https://github.com/OTRF/Security-Datasets/blob/master/datasets/atomic/windows/defense_evasion/host/empire_wdigest_downgrade.tar.gz) | `7135251d3073a059…` | `wdigest-downgrade` |
| [`empire_wmi_dcerpc_wmi_IWbemServices_ExecMethod.zip`](https://github.com/OTRF/Security-Datasets/blob/master/datasets/atomic/windows/lateral_movement/host/empire_wmi_dcerpc_wmi_IWbemServices_ExecMethod.zip) | `96f1dbd9c5b077c8…` | `amsi-bypass`, `encoded-powershell`, `whoami-from-shell`, `wmi-spawns-process` |
| [`psh_lsass_memory_dump_comsvcs.zip`](https://github.com/OTRF/Security-Datasets/blob/master/datasets/atomic/windows/credential_access/host/psh_lsass_memory_dump_comsvcs.zip) | `0af9e920220d7464…` | `lsass-dump-comsvcs`, `lsass-memory-access`, `security-log-cleared` |
| [`schtask_create.zip`](https://github.com/OTRF/Security-Datasets/blob/master/datasets/atomic/windows/lateral_movement/host/schtask_create.zip) | `74394c64b660d5b2…` | `scheduled-task-shell` |

`security-log-cleared` fires on most Atomic recordings because the lab really cleared the Security log before each
test: the clearing is in the data.

Download more with `python -m mradar fetch atomic/windows/<tactic>/host/<file>.zip`, which prints the SHA-256 of
what it got.

## Mradar recordings (`mradar/`)

`keystone-login-attack.log` is the auth log of the [Keystone](https://github.com/3xcv/keystone) service desk,
captured while a script attacked its login page on 127.0.0.1:
- 12 password guesses against `t.saleh`, which locked the account;
- a spray of one password over 7 accounts;
- 3 guesses and then the right password for `a.kumar`.

It raises `brute-force`, `password-spray` and `brute-force-success`. The timestamps are the writer's local time
(UTC+4), as Python logging writes them.

## Timestamps in the OTRF exports

Some exports stamp non-Sysmon events (`@timestamp`, `TimeCreated`) with local time, sometimes marked as UTC. The
same file's Sysmon events carry the true `UtcTime`. On load, Mradar works out the offset from events that have both
stamps and corrects the others. Without this, the Security copy of a process start would sit hours away from its
Sysmon copy, and correlation would break. See `normalize.clock_offset` and the test
`test_mislabelled_local_time_is_corrected`.
