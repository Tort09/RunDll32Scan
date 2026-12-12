# RunDll32Scan
RunDll32Scan is a Volatility3 plugin that will pool scan Windows 10+ memory dumps and flag rundll32.exe abuse (MITRE ATT&CK T1218.011)

This plugin was built to help triage memory dumps from machines suspected of having specific types of malware infections. It does this by conducting heuristic-based searches for malware activity with rundll32. The plugin output includes flagged issues, memory locations, and relevant process information to point an analyst towards the next step in their review. 

It uses a combination of pool scanning, YARA rules, and syntax that mimics existing Volatility plugins (LdrModules, NetScan, PsScan, Malfind, CmdLine) to find suspicious activity around loading, executing, injecting, and erasing data from rundll32’s volatile memory.

The plugin will not catch every kind of malware. However, to date it has successfully identified abuse from live samples of Bumblebee, Qakbot, and Emotet/Heodo in Windows 10 memory dumps.

# Requirements
Runs on Volatility3 v2.26 and higher.

Runs on memory dumps from Windows 10 and higher.
