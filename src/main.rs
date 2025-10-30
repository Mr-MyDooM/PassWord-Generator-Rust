// use blake3;
use clap::Parser;
use rand::{seq::SliceRandom, Rng};
use sha3::{Digest, Sha3_512};
use std::fs;
use std::path::Path;

/// Generate secure, readable passwords
#[derive(Parser, Debug)]
#[command(author, version, about, long_about = None)]
struct Args {
    /// Number of passwords to generate
    #[arg(short = 'n', long, default_value_t = 5)]
    count: usize,

    /// Number of words per password
    #[arg(short = 'w', long, default_value_t = 4)]
    words: usize,

    /// Number of hash characters to append
    #[arg(short = 'c', long, default_value_t = 8)]
    hash: usize,
}

const FALLBACK_WORDS: &[&str] = &[
    "apple", "orange", "banana", "mango", "cherry", "grape", "lemon", "lime", "peach", "plum",
    "river", "mountain", "forest", "valley", "ocean", "desert", "comet", "galaxy", "nebula",
    "silver", "bronze", "copper", "golden", "crystal", "ember", "spark", "shadow", "dawn", "dusk",
];

fn load_words() -> Vec<String> {
    let dict_path = "/usr/share/dict/words";
    if Path::new(dict_path).exists() {
        if let Ok(data) = fs::read_to_string(dict_path) {
            return data
                .lines()
                .filter(|w| !w.is_empty() && w.chars().all(|c| c.is_ascii_alphabetic()))
                .map(|w| w.to_lowercase())
                .collect();
        }
    }
    eprintln!(
        "Warning: '{}' not found. Using fallback word list.",
        dict_path
    );
    FALLBACK_WORDS.iter().map(|s| s.to_string()).collect()
}

fn capitalize_first(word: &str) -> String {
    let mut chars = word.chars();
    match chars.next() {
        None => String::new(),
        Some(first) => first.to_uppercase().collect::<String>() + chars.as_str(),
    }
}

fn random_capitalize_extra(s: &str, count: usize) -> String {
    let mut rng = rand::thread_rng();
    let mut chars: Vec<char> = s.chars().collect();
    let len = chars.len();
    if len == 0 {
        return s.to_string();
    }

    let mut indices = vec![];
    while indices.len() < count {
        let i = rng.gen_range(0..len);
        if chars[i] != '-' && !indices.contains(&i) {
            indices.push(i);
        }
    }

    for &i in &indices {
        chars[i] = chars[i].to_ascii_uppercase();
    }
    chars.into_iter().collect()
}

fn generate_password(words: &[String], words_per_pass: usize, hash_chars: usize) -> String {
    let mut rng = rand::thread_rng();

    let chosen: Vec<String> = words
        .choose_multiple(&mut rng, words_per_pass)
        .map(|w| capitalize_first(w))
        .collect();

    let joined = chosen.join("-");

    // Random hash from 32 bytes by Blake3
    // let mut random_bytes = [0u8; 32];
    // rng.fill(&mut random_bytes);
    // let hash = blake3::hash(&random_bytes).to_hex();
    // let hash_part = &hash[..hash_chars.min(hash.len())];

    let mut random_bytes = [0u8; 64]; // SHA3-512 can take arbitrary length
    rng.fill(&mut random_bytes);
    let mut hasher = Sha3_512::new();
    hasher.update(&random_bytes);
    let hash = hasher.finalize();
    let hash_hex = hex::encode(hash); // convert to hex string
    let hash_part = &hash_hex[..hash_chars.min(hash_hex.len())];

    // Combine and add extra random caps
    let base = format!("{}-{}", joined, hash_part);
    random_capitalize_extra(&base, 3)
}

fn main() {
    // Parse args or use defaults if no flags provided
    let args = Args::parse();

    let words = load_words();

    println!("Generating {} passwords...\n", args.count);
    for _ in 0..args.count {
        println!("{}", generate_password(&words, args.words, args.hash));
    }
}
