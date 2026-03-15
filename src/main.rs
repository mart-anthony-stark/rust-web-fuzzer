mod models;
mod payloads;
mod utils;

use reqwest::Client;
use std::io::{self, Write};
use url::Url;

use models::VulnerabilityHit;

use crate::utils::{print_report, run_test, save_report};

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    let client = Client::builder()
        .timeout(std::time::Duration::from_secs(10))
        .build()?;
    let mut hits: Vec<VulnerabilityHit> = Vec::new();

    print!("Enter target URL (http://example.com/search?q=test): ");
    io::stdout().flush()?;
    let mut input = String::new();
    io::stdin()
        .read_line(&mut input)
        .expect("Failed to read line.");

    let target = input.trim();

    // parse and manipulate URL
    let url = Url::parse(target)?;

    println!(
        "\n -- Starting fuzzing with {} payloads --",
        payloads::LIST.len()
    );

    let query_pairs: Vec<(String, String)> = url
        .query_pairs()
        .map(|(k, v)| (k.into_owned(), v.into_owned()))
        .collect();

    let is_blind_fuzz = query_pairs.is_empty();

    if is_blind_fuzz {
        println!("[!] No parameters found. Attempting discovery with common parameter names...");
    }

    let total_payloads = payloads::LIST.len();
    for (index, &payload) in payloads::LIST.iter().enumerate() {
        print!(
            "\r[*] Progress: {}/{} payloads tested...",
            index + 1,
            total_payloads
        );
        io::stdout().flush()?;

        if is_blind_fuzz {
            for &param in payloads::COMMON_PARAMS {
                let mut new_url = url.clone();
                new_url.query_pairs_mut().append_pair(param, payload);

                if let Some(hit) = run_test(&client, new_url, payload).await {
                    println!("    >> [!] MATCH FOUND!");
                    hits.push(hit);
                }
            }
        } else {
            // swap their values with the payload
            let mut new_url = url.clone();

            {
                let mut query_modifier = new_url.query_pairs_mut();
                query_modifier.clear();
                for (key, _) in &query_pairs {
                    query_modifier.append_pair(key, payload);
                }
            }

            if let Some(hit) = run_test(&client, new_url, payload).await {
                println!("    >> [!] MATCH FOUND!");
                hits.push(hit);
            }
        }
    }

    print_report(&hits);
    save_report(&hits, target).await?;

    Ok(())
}
