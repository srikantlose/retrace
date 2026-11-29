// Family rule for the AcmeSync loader investigated in the bundled scenario.
// Matches configuration strings that the loader carries in its dropper script and binary.
rule AcmeSync_Loader
{
    meta:
        description = "AcmeSync loader configuration strings (C2 gate path, user agent, mutex)"
        family = "AcmeSync"
        severity = "critical"
        mitre = "T1204.002,T1071.001"
        confidence = 95
    strings:
        $ua = "AcmeUpdater/2.1"
        $mutex = "Global\AcmeSyncMtx_7731" wide ascii
        $gate = "/gate.php?id="
        $c2 = "cdn-acmesync" nocase
    condition:
        2 of them
}
