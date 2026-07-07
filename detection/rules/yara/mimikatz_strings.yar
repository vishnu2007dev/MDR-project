/*
    YARA rule: Mimikatz credential dumping tool detection
    
    Mimikatz is the most common credential dumping tool used by attackers.
    It can extract plaintext passwords, NTLM hashes, and Kerberos tickets
    from Windows memory. This rule detects references to Mimikatz in alert
    summaries and log messages.
    
    MITRE ATT&CK: T1003.001 (OS Credential Dumping: LSASS Memory)
    
    Author: SOC Threat Hunting System
    Date: 2026-07-01
    
    References:
      - https://github.com/gentilkiwi/mimikatz
      - https://attack.mitre.org/software/S0002/
*/

rule Mimikatz_Credential_Dumping
{
    meta:
        description = "Detects references to Mimikatz or its output in log data"
        author = "SOC Threat Hunting System"
        mitre_technique = "T1003.001"
        severity = "high"
        confidence = "0.85"

    strings:
        // Core Mimikatz command names
        $cmd1 = "sekurlsa::logonpasswords" ascii nocase
        $cmd2 = "sekurlsa::wdigest" ascii nocase
        $cmd3 = "lsadump::sam" ascii nocase
        $cmd4 = "lsadump::dcsync" ascii nocase
        $cmd5 = "mimikatz" ascii nocase
        
        // Mimikatz output patterns
        $out1 = "Username : " ascii
        $out2 = "NTLM     : " ascii
        $out3 = "Password : " ascii
        $out4 = "wdigest :" ascii nocase
        
        // Common Mimikatz binary artefacts (seen in process names)
        $bin1 = "mimilib.dll" ascii nocase
        $bin2 = "mimidrv.sys" ascii nocase

    condition:
        // Fire if ANY command or binary reference is found
        any of ($cmd*) or any of ($bin*) or
        // OR if three or more output pattern strings appear (classic dump output)
        // $out4 (wdigest) counts toward this threshold too
        (($out1 and $out2 and $out3) or ($out1 and $out4) or ($out2 and $out4))
}


rule LSASS_Access_Indicators
{
    meta:
        description = "Detects log messages indicating suspicious LSASS process access"
        author = "SOC Threat Hunting System"
        mitre_technique = "T1003.001"
        severity = "high"
        confidence = "0.75"

    strings:
        $lsass1 = "lsass.exe" ascii nocase
        $lsass2 = "lsass" ascii nocase
        $access1 = "0x1fffff" ascii nocase   // PROCESS_ALL_ACCESS
        $access2 = "grantedAccess" ascii nocase
        $access3 = "PROCESS_VM_READ" ascii nocase
        $dump1 = "procdump" ascii nocase
        $dump2 = "comsvcs.dll" ascii nocase  // MiniDump via COM

    condition:
        ($lsass1 or $lsass2) and
        (any of ($access*) or any of ($dump*))
}
