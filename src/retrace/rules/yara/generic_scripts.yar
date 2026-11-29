rule Suspicious_Script_Launcher
{
    meta:
        description = "Script that spawns a shell / PowerShell with encoded or bypass options"
        severity = "high"
        mitre = "T1059.001"
        confidence = 70
    strings:
        $wsh = "WScript.Shell" nocase
        $ax = "ActiveXObject" nocase
        $ps = "powershell" nocase
        $bypass = "-ExecutionPolicy" nocase
        $b64 = "FromBase64String" nocase
        $hidden = "-WindowStyle Hidden" nocase
    condition:
        3 of them
}

rule PHP_Webshell_Generic
{
    meta:
        description = "PHP code evaluating attacker-controlled request parameters"
        severity = "high"
        mitre = "T1505.003"
        confidence = 75
    strings:
        $a = "eval($_POST" nocase
        $b = "eval($_REQUEST" nocase
        $c = "system($_GET" nocase
        $d = "shell_exec($_" nocase
        $e = "passthru($_" nocase
    condition:
        any of them
}

rule Credential_Phish_Form
{
    meta:
        description = "HTML page with a password form posting to an absolute URL (phishing kit)"
        severity = "medium"
        mitre = "T1598.003"
        confidence = 60
    strings:
        $form = "<form" nocase
        $pw = "type=\"password\"" nocase
        $act = /action\s*=\s*["']https?:\/\//i
    condition:
        all of them
}

rule Ransom_Note_Generic
{
    meta:
        description = "Text typical of ransomware ransom notes"
        severity = "critical"
        mitre = "T1486"
        confidence = 70
    strings:
        $a = "your files have been encrypted" nocase
        $b = "bitcoin" nocase
        $c = ".onion" nocase
        $d = "decrypt" nocase
    condition:
        3 of them
}
