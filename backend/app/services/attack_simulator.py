import uuid

class AttackSimulator:
    """
    Defines hardcoded, deterministic telemetry attack sequences.
    This guarantees exact testing variables without randomness.
    """
    SCENARIOS = {
        "Brute Force -> Credential Dump": {
            "mitre": ["T1110.001", "T1003.001"],
            "sequence": [
                {"type": "failed_login", "user": "admin", "ip": "45.22.10.1", "delay_ms": 100},
                {"type": "failed_login", "user": "admin", "ip": "45.22.10.1", "delay_ms": 100},
                {"type": "failed_login", "user": "admin", "ip": "45.22.10.1", "delay_ms": 100},
                {"type": "failed_login", "user": "admin", "ip": "45.22.10.1", "delay_ms": 100},
                {"type": "successful_login", "user": "admin", "ip": "45.22.10.1", "delay_ms": 500},
                {"type": "suspicious_process_execution", "process": "procdump.exe", "host": "DC-PROD-01", "delay_ms": 0}
            ]
        },
        "Ransomware Encryption Burst": {
            "mitre": ["T1486", "T1059.001"],
            "sequence": [
                {"type": "suspicious_process_execution", "process": "powershell.exe -enc", "host": "FINANCE-SRV-01", "delay_ms": 200},
                {"type": "file_activity", "action": "mass_delete", "host": "FINANCE-SRV-01", "delay_ms": 200},
                {"type": "file_activity", "action": "mass_write", "extension": ".locked", "host": "FINANCE-SRV-01", "delay_ms": 0}
            ]
        },
        "C2 Beacon -> Lateral Movement": {
            "mitre": ["T1071.001", "T1021.002"],
            "sequence": [
                {"type": "unusual_outbound_traffic", "ip": "99.88.77.66", "port": 443, "host": "HR-LAPTOP-17", "delay_ms": 2000},
                {"type": "successful_login", "user": "j.smith", "ip": "192.168.1.17", "target": "DB-NODE-02", "delay_ms": 500},
                {"type": "suspicious_process_execution", "process": "psexec.exe", "host": "DB-NODE-02", "delay_ms": 0}
            ]
        }
    }

    @staticmethod
    def get_scenario(name: str):
        return AttackSimulator.SCENARIOS.get(name)
