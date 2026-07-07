/*
    YARA rule: Encoded/obfuscated PowerShell detection
    
    Attackers encode PowerShell commands in Base64 to evade simple string
    detection and to hide the actual payload (download cradles, shellcode
    loaders, Cobalt Strike stagers). The -EncodedCommand flag accepts a
    Base64-encoded string and decodes/executes it at runtime.
    
    MITRE ATT&CK:
      - T1059.001 (Command and Scripting Interpreter: PowerShell)
      - T1027 (Obfuscated Files or Information)
    
    Author: SOC Threat Hunting System
    Date: 2026-07-01
*/

rule PowerShell_Encoded_Command
{
    meta:
        description = "Detects PowerShell execution with encoded/obfuscated commands"
        author = "SOC Threat Hunting System"
        mitre_technique = "T1059.001"
        severity = "medium"
        confidence = "0.70"

    strings:
        // PowerShell encoded command flags (case-insensitive, multiple short forms)
        $enc1 = "-EncodedCommand" ascii nocase
        $enc2 = "-EnC " ascii nocase
        $enc3 = "-Enc " ascii nocase
        $enc4 = "-e " ascii nocase
        $enc5 = "-encoded" ascii nocase
        
        // PowerShell execution policy bypass (often paired with encoded commands)
        $byp1 = "-ExecutionPolicy Bypass" ascii nocase
        $byp2 = "-ep bypass" ascii nocase
        $byp3 = "-noprofile" ascii nocase
        $byp4 = "-windowstyle hidden" ascii nocase
        
        // PowerShell download cradle patterns (IEX + download)
        $dl1 = "IEX" ascii nocase
        $dl2 = "Invoke-Expression" ascii nocase
        $dl3 = "DownloadString" ascii nocase
        $dl4 = "Net.WebClient" ascii nocase
        $dl5 = "WebRequest" ascii nocase

    condition:
        // Encoded command with any bypass flag = high confidence attack
        (any of ($enc*) and any of ($byp*)) or
        // Download cradle pattern = high confidence stager
        ($dl1 or $dl2) and ($dl3 or $dl4 or $dl5) or
        // Simple encoded command detection
        ($enc1 or $enc2)
}


rule PowerShell_Obfuscation_Patterns
{
    meta:
        description = "Detects common PowerShell obfuscation techniques in log text"
        author = "SOC Threat Hunting System"
        mitre_technique = "T1027"
        severity = "medium"
        confidence = "0.65"

    strings:
        // Character substitution obfuscation (e.g. I`EX, I^EX)
        $obf1 = "I`EX" ascii
        $obf2 = "I^EX" ascii
        // String concatenation obfuscation
        $obf3 = "'Invoke'+'Ex'" ascii nocase
        $obf4 = "[char]" ascii nocase
        // Reversed string execution
        $obf5 = "-join''|iex" ascii nocase
        $obf6 = "[string]::join" ascii nocase
        // Common after-obfuscation payloads
        $payload1 = "FromBase64String" ascii nocase
        $payload2 = "Convert]::FromBase64" ascii nocase

    condition:
        any of ($obf*) or
        (any of ($payload*) and ($obf4 or $obf6))
}
