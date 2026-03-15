# **🦀 Rust Web Fuzzer (RWF)**

**RWF** is an asynchronous, high-performance security fuzzer designed to identify critical web vulnerabilities through automated payload injection and response analysis.

## **🚀 Core Capabilities**

- **Asynchronous Engine:** Leverages Tokio and Reqwest to handle concurrent requests without blocking.
- **Smart Blind Fuzzing:** Automatically attempts parameter discovery using a common-name wordlist if the target URL lacks query strings.
- **Resilient Error Handling:** Internalized logic handles timeouts, DNS issues, and connection resets gracefully, ensuring the scan continues.
- **Professional Reporting:** Generates timestamped Markdown reports including:
  - **Evidence:** Specific HTTP status codes or body fragments that triggered the hit.
  - **Remediation:** Actionable advice for developers to patch the bug.
  - **Documentation:** Direct links to **OWASP Cheat Sheets** for deep-dive learning.

## **🔍 Vulnerability Coverage**

| **Vulnerability** | **Detection Method** | **OWASP Reference** |

| **XSS** | Reflection detection in HTML/JSON body. | [A03:2021-Injection](https://owasp.org/Top10/A03_2021-Injection/) |

| **SQL Injection** | Server errors (500), DB error strings, and anomalous data dumps. | [A03:2021-Injection](https://owasp.org/Top10/A03_2021-Injection/) |

| **LFI** | OS-level file content detection (e.g., /etc/passwd). | [A01:2021-Broken Access Control](https://owasp.org/Top10/A01_2021-Broken_Access_Control/) |

| **Open Redirect** | Location header manipulation and status code analysis. | [Unvalidated Redirects](https://cheatsheetseries.owasp.org/cheatsheets/Unvalidated_Redirects_and_Forwards_Cheat_Sheet.html) |

## **🛠️ Installation & Setup**

1. **Clone the Repo**  
   git clone \[https://github.com/mart-anthony-stark/rust-web-fuzzer.git\](https://github.com/your-username/rust-web-fuzzer.git)  
   cd rust-web-fuzzer

2. **Build**  
   cargo build \--release

3. **Run**  
   cargo run \--release

## **📄 Project Structure**

.  
├── src/  
│ ├── main.rs \# Main execution loop and CLI handling  
│ ├── models.rs \# Data structures and VulnerabilityHit implementation  
│ ├── payloads.rs \# Security payloads and common parameter wordlists  
│ └── utils.rs \# Scanning engine, report generation, and OWASP mapping  
└── Cargo.toml

## **⚖️ Legal Disclaimer**

**For educational and authorized security auditing purposes only.** Unauthorized scanning of third-party assets is illegal and unethical. The developer assumes no liability for misuse or damage caused by this tool.
