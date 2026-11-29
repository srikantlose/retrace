rule MacOS_LaunchAgent_Suspicious_Path
{
    meta:
        description = "launchd job that auto-starts a program from a world-writable or hidden location"
        severity = "high"
        mitre = "T1543.001"
        confidence = 80
    strings:
        $k1 = "<key>ProgramArguments</key>"
        $k2 = "<key>RunAtLoad</key>"
        $p1 = "/Users/Shared/"
        $p2 = "/tmp/"
        $p3 = "/private/var/tmp/"
        $p4 = /\/\.[A-Za-z0-9_-]+\//
    condition:
        all of ($k*) and any of ($p*)
}
