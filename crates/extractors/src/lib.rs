pub mod entities;
pub mod hackathon;
pub mod heuristic;
pub mod html;
pub mod lexicon;
pub mod normalize_text;

pub use entities::{BanksConfig, extract_entities, validate_llm_payment_mention};
pub use hackathon::{extract_hackathon_forensics, merge_hackathon_forensics};
pub use heuristic::{BrandsConfig, HeuristicContext, HeuristicResult, score_heuristics};
pub use html::{ParsedHtml, compute_simhash, extract_cta_links, parse_html, simhash_distance};
pub use lexicon::{LexiconEngine, LexiconMatchHit, LexiconTerm};
pub use normalize_text::{
    DocumentLocation, enrich_reasons_with_locations, extract_excerpt, extract_excerpt_distinct,
    locate_in_document, normalize_for_lexicon, truncate_chars,
};
