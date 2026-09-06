def map_suricata_event(alert: dict) -> tuple[float, float]:
    """
    Suricata severity: 1=high, 2=medium, 3=low (inverted from ours).
    Map to our S_i in [1,10]. Confidence reflects rule maturity - a bare
    custom test rule (sid 1000001) is deliberately lower-confidence than a
    real Emerging Threats signature match.
    """
    sig_id = alert["alert"]["signature_id"]
    sev = alert["alert"].get("severity", 3)

    severity_map = {1: 9.0, 2: 6.0, 3: 3.0}
    S = severity_map.get(sev, 3.0)

    # Phase 9b tuning (Section 4.4 proportionality): Suricata tags ET SCAN
    # and protocol-anomaly rules severity-1 (critical), but recon is NOT an
    # exploit. Downweight so a bare scan dwells at read-only CPL 3 instead
    # of bounding to CPL 1 on event volume alone.
    signature = alert["alert"].get("signature", "")
    if "ET SCAN" in signature:
        S = 2.0
    elif signature.startswith("SURICATA"):
        S = 1.5

    # Our own hand-written test rule vs. a real ET Open signature
    C = 0.5 if sig_id == 1000001 else 0.85

    return S, C


def map_wazuh_event(alert: dict) -> tuple[float, float]:
    """
    Wazuh rule.level runs roughly 0-15. Scale to our S_i in [1,10].
    Confidence bumped up when Wazuh has already attached a MITRE ATT&CK
    mapping, since that reflects Wazuh's own higher-confidence
    classification, not just a raw log match.
    """
    level = alert["rule"].get("level", 3)
    S = max(1.0, min(10.0, (level / 15.0) * 10.0))

    has_mitre = "mitre" in alert["rule"]
    C = 0.75 if has_mitre else 0.55

    return S, C
