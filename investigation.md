# HostPlan

## host

DESKTOP-HFAIJ07

## triggering_alerts

- 1773619055.2134
- 1773614422.3223274
- 1773612561.3221475
- 1773607872.3219880
- 1773598815.3217494
- 1773598815.3215106
- 1773598815.3212055
- 1773598813.3204705
- 1773598813.3201656
- 1773598813.3198607
- 1773598142.3196808
- 1773597726.3195009
- 1773597642.3193211
- 1773597642.3191413
- 1773597565.3189818
- 1773597561.3188018
- 1773597547.3186218
- 1773597541.3184418
- 1773597471.3182618
- 1773597440.3181023
- 1773597432.3179223
- 1773591609.3176729
- 1773590581.3175134
- 1773590536.3173539
- 1773590259.3171944
- 1773590182.3168938
- 1773590135.3167343
- 1773590035.3165748
- 1773590019.3163916
- 1773589947.3160429
- 1773589927.1282148
- 1773589927.1279791
- 1773589927.1278453
- 1773589927.1272274
- 1773589927.1270941
- 1773589927.1268559
- 1773589927.1266177
- 1773589927.1263132
- 1773589926.1261046
- 1773589926.1258847
- 1773589926.1251633
- 1773589926.1244417
- 1773589926.1237207
- 1773589926.1229861
- 1773589926.1226816
- 1773589926.1223771
- 1773589925.1217906
- 1773589925.1216346
- 1773589925.1214786
- 1773589925.1213226
- 1773589925.1212885
- 1773589843.1210631
- 1773589843.1208329
- 1773589842.1206827
- 1773589838.1205284
- 1773589838.1203741
- 1773589838.1202198
- 1773589837.1199696
- 1773589837.1198153
- 1773589837.1196028
- 1773589832.1195687
- 1773589831.1195344
- 1773589830.1194727
- 1773589828.1194440

## alert_summary

Multiple alerts on DESKTOP-HFAIJ07 indicate a concerning pattern: two successful remote logons (Event ID 4624) for user 'admin' from IP 100.98.239.60 using NTLM authentication, with associated privilege assignment events; extensive service startup type changes between 18:57-19:00 on 2026-03-15; Windows system error events and license activation failures suggesting potential instability or tampering; a complete agent stop/restart cycle at approximately 16:50, followed by multiple logon/logoff events. The remote logons from the same IP (~1 hour apart) combined with service configuration changes raises suspicion of unauthorized access.

## hypotheses

- ACTIVE ATTACK - An adversary gained initial access via compromised credentials (possibly pass-the-hash as indicated), used admin account to remotely connect, modified service configurations for persistence or lateral movement preparation
- FALSE POSITIVE / BENIGN - 100.98.239.60 could be a legitimate management workstation, jump server, or automated deployment tool; the 'admin' account may have been legitimately used for IT maintenance; service changes could result from software installation/update (e.g., Office activation failures suggest legitimate licensing activity)
- MISCONFIGURATION - NTLM-based remote access might be an expected behavior in this environment if Kerberos is not properly configured, and alert thresholds are overly sensitive

## hunting_objectives

- Verify the legitimacy of IP address 100.98.239.60 as a source of administrative access
- Determine what service(s) had their startup types modified during the suspicious window (18:57-19:00)
- Identify all processes executed by user 'admin' after the remote logon events to detect potential malicious activity
- Check for any suspicious network connections established from this host to internal systems that could indicate lateral movement

## evidence_to_collect

- Historical logs: Search Windows Security Event ID 4624 (logons) and 4672 (special privileges) filtered by target user 'admin' and source IP '100.98.239.60' for timestamps between 15:50-19:30 on 2026-03-15
- Historical logs: Search Windows System event channel (Event ID 7040) around 18:57-19:00 to identify which services had startup type changes and what they were changed to/from
- Historical logs: Search for Event ID 4688 (process creation) after the remote logon times with filtered command line if available
- Syscollector - processes: Query current running processes to look for any persistence mechanisms or suspicious executables that may have been introduced
- Syscollector - netproto/netiface: Check network configuration and protocol bindings for unusual configurations

## success_criteria

- Confirm whether IP 100.98.239.60 is an authorized management source (documented jump server, admin workstation)
- Identify the specific services whose startup types were changed and determine if this aligns with legitimate administrative activity
- Correlate process creation events following the remote logon to verify only expected administrative tasks occurred

## priority

4

# HostInvestigation

## host

DESKTOP-HFAIJ07

## scope

2026-03-15T15:50:00Z to 2026-03-15T19:30:00Z

## evidence

- Event ID 4624 - Remote logon at 2026-03-15T15:51:52Z from IP 100.98.239.60, user 'admin', NTLM auth
- Event ID 4624 - Remote logon at 2026-03-15T18:20:11Z from IP 100.98.239.60, user 'admin', NTLM auth
- Multiple Event ID 7040 (service startup type changes) between 18:57-19:00 local time
- Event ID 67018 - System shutdown initiated at ~16:50:37
- Wazuh agent stop/restart cycle around 16:50-16:52

## hypotheses_tested

- ACTIVE ATTACK - Remote access from same IP followed by service modifications suggests unauthorized activity
- FALSE POSITIVE - Could be legitimate IT maintenance, but timing and pattern is concerning
- MISCONFIGURATION - NTLM auth may be expected in this environment

## findings

- Two successful remote logons from IP 100.98.239.60 using 'admin' account with NTLM authentication
- Service startup type changes occurred AFTER the second remote logon, suggesting they were performed by the remotely connected user
- System shutdown/restart cycle may indicate attempt to clear traces or legitimate maintenance
- License activation failures suggest possible Windows reinstallation or activation issues

## verdict

SUSPICIOUS - Requires further investigation. The pattern of remote access followed by service modifications is concerning, but could also be legitimate IT activity.

## confidence

MEDIUM - Evidence shows suspicious patterns but lacks definitive proof of malicious intent

## next_actions

- Verify if IP 100.98.239.60 is an authorized management workstation or jump server
- Identify specific services that had startup types modified and determine legitimacy
- Check for process creation events following remote logons to identify executed commands
- Review network connections from this host during the suspicious timeframe
