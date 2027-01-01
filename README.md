# windows-triage

A first look at a Windows computer that may be infected. The script lists the places malware uses most often to stay on a computer, and marks the entries that deserve a closer look.

It only reads. It changes nothing and makes no network requests.

## Use

Download `windows-triage.ps1`, read it, then run it in PowerShell. As administrator it can see more.

```powershell
powershell -ExecutionPolicy Bypass -File .\windows-triage.ps1
```

Add `-All` to see the entries without a mark, or `-Json` for other tools.

## What it reads

| Area | Why | MITRE ATT&CK |
| --- | --- | --- |
| Microsoft Defender status and exclusions | Malware turns protection off or excludes its own folder | [T1562.001](https://attack.mitre.org/techniques/T1562/001/), [T1564.012](https://attack.mitre.org/techniques/T1564/012/) |
| Run keys and Startup folders | Start at sign-in | [T1547.001](https://attack.mitre.org/techniques/T1547/001/) |
| Winlogon Shell and Userinit | Replace a part of the sign-in | [T1547.004](https://attack.mitre.org/techniques/T1547/004/) |
| Scheduled tasks | Start again after removal | [T1053.005](https://attack.mitre.org/techniques/T1053/005/) |
| WMI event consumers | Run without a file in the usual places | [T1546.003](https://attack.mitre.org/techniques/T1546/003/) |

## Reading the result

A mark is a question, not a verdict. Updaters and hardware tools also use hidden PowerShell or unusual folders. Look up the file, check who signed it, and check the file itself with an antivirus or the [ForeProtect scanner](https://foreprotect.org).

No marks does not mean the computer is clean. Services, browser extensions, injected code and rootkits are not covered.

The output contains file paths and your Windows user name. Read it before you share it.

## Test

`powershell -ExecutionPolicy Bypass -File .\test.ps1` checks the rules on made-up commands, in English and Turkish, then runs the script once.

## License

MIT

AI coding tools were used to help write this project.
