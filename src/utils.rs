use std::io::{self, Write};

use reqwest::{Client, header};
use url::Url;

use crate::models::VulnerabilityHit;

pub fn print_report(hits: &[VulnerabilityHit]) {
    println!("\n\n{}", "=".repeat(50));
    println!("             SCAN SUMMARY");
    println!("{}", "=".repeat(50));

    if hits.is_empty() {
        println!("  [✓] No vulnerabilities detected.");
        println!("      Target looks secure against current payloads.");
    } else {
        println!("  [!] {} vulnerabilities found!", hits.len());
        println!("{}", "-".repeat(50));

        for (index, hit) in hits.iter().enumerate() {
            println!("ISSUE #{}", index + 1);
            println!("TYPE:    {}", hit.evidence);
            println!("PAYLOAD: {}", hit.payload);
            println!("URL:     {}", hit.url);
            println!("MITIGATION: {}", hit.mitigation);
            println!("LEARN MORE: {}", hit.docs_url);
            println!("{}", "-".repeat(50));
        }
    }
    println!("{}\n", "=".repeat(50));
}

pub async fn run_test(client: &Client, url: Url, payload: &str) -> Option<VulnerabilityHit> {
    println!("[*] Testing: {}", url);

    let response_result = client
        .get(url.as_str())
        .header(header::USER_AGENT, "RustSecurityScanner/1.0")
        .send()
        .await;

    let response = match response_result {
        Ok(res) => res,
        Err(e) => {
            eprintln!("    [X] Connection Error: {}", e);
            return None;
        }
    };

    // Extract Metadata
    let status = response.status();
    let headers = response.headers().clone();

    // Check for Server Errors (HTTP 500-599)
    if status.is_server_error() {
        return Some(VulnerabilityHit::new(
            url.to_string(),
            payload.to_string(),
            format!("Internal Server Error: HTTP {}", status),
            "SQLi",
        ));
    }

    // Check for Open Redirect
    if status.is_redirection() {
        if let Some(location) = headers.get(header::LOCATION) {
            let loc_str = location.to_str().unwrap_or("");
            if loc_str.contains(payload) {
                return Some(VulnerabilityHit::new(
                    url.to_string(),
                    payload.to_string(),
                    format!("Redirected to: {}", loc_str),
                    "OpenRedirect",
                ));
            }
        }
    }

    // Consume the body and handle errors
    let body_result = response.text().await;
    let body = match body_result {
        Ok(text) => text,
        Err(e) => {
            eprintln!("    [X] Failed to read response body: {}", e);
            return None;
        }
    };

    let body_lower = body.to_lowercase();

    // --- Vulnerability Detection Logic ---

    // Reflection (XSS)
    if body.contains(payload) {
        return Some(VulnerabilityHit::new(
            url.to_string(),
            payload.to_string(),
            "Payload reflected in response body".to_string(),
            "XSS",
        ));
    }

    // SQLi Data Dumps
    if body.len() > 10000 && body.contains("\"status\":\"success\"") {
        return Some(VulnerabilityHit::new(
            url.to_string(),
            payload.to_string(),
            "Large JSON data dump detected".to_string(),
            "SQLi",
        ));
    }

    // DB Errors
    let db_errors = [
        "sql syntax;",
        "mysql_fetch_array()",
        "postgresql query failed",
    ];
    for error in db_errors {
        if body_lower.contains(error) {
            return Some(VulnerabilityHit::new(
                url.to_string(),
                payload.to_string(),
                format!("Database error leaked: {}", error),
                "SQLi",
            ));
        }
    }

    // Sensitive Files (LFI)
    if body_lower.contains("root:x:0:0:") || body_lower.contains("[extensions]") {
        return Some(VulnerabilityHit::new(
            url.to_string(),
            payload.to_string(),
            "System file content detected".to_string(),
            "LFI",
        ));
    }

    None // No vulnerabilities found in this run
}
pub fn get_vuln_meta(vuln_type: &str) -> (&'static str, &'static str) {
    match vuln_type {
        "XSS" => (
            "Use context-aware output encoding and implement a Content Security Policy (CSP).",
            "https://cheatsheetseries.owasp.org/cheatsheets/Cross_Site_Scripting_Prevention_Cheat_Sheet.html",
        ),
        "SQLi" => (
            "Use Prepared Statements (with parameterized queries) and Object-Relational Mapping (ORM).",
            "https://cheatsheetseries.owasp.org/cheatsheets/SQL_Injection_Prevention_Cheat_Sheet.html",
        ),
        "LFI" => (
            "Validate user input against a whitelist and avoid passing user input directly to filesystem APIs.",
            "https://owasp.org/www-project-web-security-testing-guide/v42/4-Web_Application_Security_Testing/05-Authorization_Testing/01-Testing_Directory_Traversal_File_Include",
        ),
        "OpenRedirect" => (
            "Avoid using user-provided input in redirects. Use a whitelist of allowed URLs.",
            "https://cheatsheetseries.owasp.org/cheatsheets/Unvalidated_Redirects_and_Forwards_Cheat_Sheet.html",
        ),
        _ => (
            "Check OWASP top 10 for general security best practices.",
            "https://owasp.org/www-project-top-ten/",
        ),
    }
}

pub async fn save_report(hits: &[VulnerabilityHit], target_url: &str) -> std::io::Result<()> {
    print!("Save report to file? (y/N): ");
    io::stdout().flush()?;
    let mut save_input = String::new();

    io::stdin()
        .read_line(&mut save_input)
        .expect("Failed to read line.");

    if save_input.trim().eq_ignore_ascii_case("y") {
        let timestamp = chrono::Local::now().format("%Y-%m-%d_%H-%M-%S").to_string();
        let filename = format!("scan_report_{}.md", timestamp);

        let content = generate_markdown_report(hits, target_url);
        std::fs::write(&filename, content)?;
        println!("Report saved to {}", filename);
    }

    Ok(())
}

pub fn generate_markdown_report(hits: &[VulnerabilityHit], target_url: &str) -> String {
    let mut report = String::new();

    // Header
    report.push_str("# Vulnerability Scan Report\n\n");
    report.push_str(&format!("- **Target URL:** {}\n", target_url));
    report.push_str(&format!("- **Total Findings:** {}\n", hits.len()));
    report.push_str("---\n\n");

    if hits.is_empty() {
        report.push_str("### [✓] No Vulnerabilities Found\n");
        report.push_str("The target appears secure against the provided payloads.\n");
    } else {
        report.push_str("## Detailed Findings\n\n");
        for (index, hit) in hits.iter().enumerate() {
            report.push_str(&format!("### Finding #{}: {}\n", index + 1, hit.vuln_type));
            report.push_str(&format!("- **Evidence:** {}\n", hit.evidence));
            report.push_str(&format!("- **Mitigation:** {}\n", hit.mitigation));
            report.push_str(&format!(
                "- **Documentation:** [OWASP Guide]({})\n",
                hit.docs_url
            ));
            report.push_str(&format!("- **Payload:** `{}`\n", hit.payload));
            report.push_str(&format!("- **URL:** `{}`\n\n", hit.url));
            report.push_str("---\n");
        }
    }

    report.push_str("\n*Generated by Rust-Fuzzer*\n");
    report
}
