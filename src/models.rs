#[derive(Debug)]
pub struct VulnerabilityHit {
    pub url: String,
    pub payload: String,
    pub evidence: String,
    pub vuln_type: String,  // e.g., "XSS", "SQLi"
    pub mitigation: String, // Brief advice
    pub docs_url: String,   // Link to OWASP
}

impl VulnerabilityHit {
    pub fn new(url: String, payload: String, evidence: String, vuln_type: &str) -> Self {
        let (mitigation, docs_url) = crate::utils::get_vuln_meta(vuln_type);
        Self {
            url,
            payload,
            evidence,
            vuln_type: vuln_type.to_string(),
            mitigation: mitigation.to_string(),
            docs_url: docs_url.to_string(),
        }
    }
}
