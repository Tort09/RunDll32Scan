# RunDll32Scan
RunDll32Scan is a Volatility3 plugin that will pool scan Windows memory dumps and flag rundll32.exe abuse (MITRE ATT&CK T1218.011).

This plugin was built to help triage memory dumps from machines suspected of malware infections. It does this by conducting heuristic-based searches for malware activity with rundll32. The plugin output includes flagged issues, memory locations, and relevant process information to point an analyst towards the next step in their review. 

It uses a combination of pool scanning, YARA rules, and checks modeled on existing Volatility plugins (LdrModules, NetScan, PsScan, Malfind, CmdLine) to find suspicious activity around loading, executing, injecting, and erasing data from rundll32’s volatile memory.

To date it has successfully identified abuse from live samples of Bumblebee, Qakbot, and Emotet/Heodo in Windows 10 memory dumps.

<img width="1104" height="431" alt="Screenshot 2026-12-12 at 5 33 25 PM" src="https://github.com/user-attachments/assets/f1bfa417-677a-43e1-9a8a-8823935b1855" />


# Requirements
Runs on Volatility3 v2.26 and higher.

Runs on memory dumps from Windows 10 and higher (x86 and x64).

Requires yara-x or yara-python (the same YARA backend that Volatility's yarascan plugin uses).

# Installation
Either, save the plugin as `rundll32scan.py` in a folder of your choice and point Volatility at that folder with `-p`:

vol -p ~/vol-plugins -f memory.raw rundll32scan.Rundll32Scan

Or copy `rundll32scan.py` into `volatility3/framework/plugins/windows/` and run it as `windows.rundll32scan.Rundll32Scan`.

# Limitations
A flag is a lead to investigate and not proof of abuse. An analyst should only use the results to guide their review.

Memory regions larger than 1GB are skipped (the same limit that Volatility's vadyarascan plugin uses).

# Third-party rules

Some of the embedded YARA rules were authored by other analysts. They are included with their original attribution and remain under their original licenses, which differ from this project's license in some cases. All information is included in THIRD_PARTY_NOTICES.md. The meta sections in the YARA rules code also remain unchanged. 
