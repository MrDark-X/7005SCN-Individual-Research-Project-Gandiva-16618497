"""Synthetic completed assessment used by presentation-layer tests."""


def sample_result():
    service = {"target_address": "192.0.2.10", "hostname": "host.test", "port_number": 443,
               "protocol": "tcp", "service_name": "https", "product": "nginx", "version": "1.24",
               "port_state": "open"}
    recommendation = "Enable secure transport controls."
    return {
        "input_target": "host.test", "scan_target": "host.test", "scanned_at": "20260808T001139Z",
        "hosts": [{"target_address": "192.0.2.10", "hostname": "host.test", "host_status": "up", "services": [service]}],
        "services": [service],
        "http_assessments": [{"url": "https://host.test/", "status_code": 200,
                              "final_url": "https://host.test/", "content_type": "text/html",
                              "response_length": 123, "tls_verification_bypassed": False,
                              "response_headers": {"Cookie": "cookie-secret", "Set-Cookie": "set-cookie-secret",
                                                   "Authorization": "authorization-secret"}}],
        "tls_assessments": [{"target": "192.0.2.10", "hostname": "host.test", "port": 443,
                             "certificate_trusted": True, "hostname_matches": True,
                             "negotiated_tls_version": "TLSv1.3", "negotiated_cipher": "AES_256_GCM",
                             "certificate_subject": "CN=host.test", "certificate_issuer": "CN=Test CA",
                             "certificate_not_after": "2027-08-08", "certificate_days_remaining": 365,
                             "supported_tls_versions": ["TLSv1.2", "TLSv1.3"]}],
        "traffic_assessments": [{"source_file": "capture.pcapng", "application_protocol": "http",
                                 "src_ip": "192.0.2.20", "src_port": 50000, "dst_ip": "192.0.2.10",
                                 "dst_port": 80, "evidence_type": "http_basic_auth",
                                 "username_present": True, "password_present": True,
                                 "password": "password-secret", "tls_version": ""}],
        "traffic_source": {"mode": "offline", "source_file": "capture.pcapng"},
        "findings": [
            {"finding_id": "GDV-WEB-003", "title": "Missing CSP", "description": "Hardening issue",
             "target": "host.test", "port": 443, "protocol": "https", "severity": "medium",
             "confidence": "high", "source": "http", "evidence": "Header absent",
             "recommendation": recommendation},
            {"finding_id": "GDV-TLS-001", "title": "Expired certificate", "description": "Expired",
             "target": "host.test", "port": 443, "protocol": "tls", "severity": "high",
             "confidence": "high", "source": "tls", "evidence": "Expiry observed",
             "recommendation": recommendation},
        ],
        "correlations": [{"correlation_id": "GDV-COR-005", "title": "Web weaknesses",
                          "description": "Multiple weaknesses", "target": "host.test", "port": 443,
                          "protocol": "https", "severity": "high", "confidence": "high",
                          "sources": ["nmap", "http"], "correlation_reason": "Evidence agrees",
                          "evidence": [{"source": "http", "finding_id": "GDV-WEB-003", "summary": "CSP absent"}],
                          "related_finding_ids": ["GDV-WEB-003"], "recommendation": recommendation}],
        "summary": {"total_findings": 2, "total_correlations": 1,
                    "by_severity": {"critical": 0, "high": 1, "medium": 1, "low": 0, "informational": 0},
                    "correlations_by_severity": {"critical": 0, "high": 1, "medium": 0, "low": 0, "informational": 0}},
    }
