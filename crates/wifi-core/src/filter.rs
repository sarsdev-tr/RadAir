// SPDX-License-Identifier: GPL-3.0-or-later
//! Filter Query DSL v2 recursive-descent parser and boolean AST evaluator.
//!
//! Supports parenthesized boolean grouping (`(band:5 OR band:6) !ssid:"Guest WiFi"`),
//! negated subexpressions (`!(band:2.4 OR ch:1)`), quoted values (`ssid:"Guest WiFi"`),
//! negation (`!ssid:Guest`, `-band:2.4`), disjunction (`OR`, `||`), and RF/WIDS/frame predicates:
//! `ssid:`, `bssid:`, `sta:`, `vendor:`, `ch:`, `band:`, `bw:`, `phy:`, `sec:`,
//! `rssi>`, `rssi<`, `retry>`, `airtime>`, `ie:0xdd`, `oui:`, `warn:any`, `wids:any`,
//! `type:mgmt|data|ctrl`, `subtype:`, `decrypted:true`.

use crate::model::{Band, FrameKind, MacAddr, PhyMode, SecurityLevel};

#[derive(Debug, Clone, PartialEq)]
pub enum FilterPredicate {
    FreeText(String),
    SsidContains(String),
    BssidContains(String),
    StationContains(String),
    VendorContains(String),
    Channel(u8),
    Band(Band),
    ChannelWidthMhz(u16),
    PhyContains(String),
    SecurityContains(String),
    MinRssiDbm { dbm: i8, inclusive: bool },
    MaxRssiDbm { dbm: i8, inclusive: bool },
    MinRetryPct(f32),
    MinAirtimePct(f32),
    HasIeTag(u8),
    HasVendorOui([u8; 3]),
    HasWarning,
    HasWids,
    FrameKindMatch(FrameKind),
    SubtypeContains(String),
    DecryptedOnly,
}

#[derive(Debug, Clone, PartialEq)]
pub enum FilterExpr {
    Atom(FilterPredicate),
    Not(Box<FilterExpr>),
    And(Vec<FilterExpr>),
    Or(Vec<FilterExpr>),
}

impl FilterExpr {
    /// Evaluates the boolean AST under Strong Kleene 3-valued logic (`None` = not applicable at this layer).
    pub fn eval_kleene<F>(&self, eval_pred: &mut F) -> Option<bool>
    where
        F: FnMut(&FilterPredicate) -> Option<bool>,
    {
        match self {
            Self::Atom(pred) => eval_pred(pred),
            Self::Not(inner) => inner.eval_kleene(eval_pred).map(|b| !b),
            Self::And(items) => {
                let mut all_true = true;
                for item in items {
                    match item.eval_kleene(eval_pred) {
                        Some(false) => return Some(false),
                        Some(true) => {}
                        None => all_true = false,
                    }
                }
                if all_true { Some(true) } else { None }
            }
            Self::Or(items) => {
                let mut all_false = true;
                for item in items {
                    match item.eval_kleene(eval_pred) {
                        Some(true) => return Some(true),
                        Some(false) => {}
                        None => all_false = false,
                    }
                }
                if all_false { Some(false) } else { None }
            }
        }
    }
}

#[derive(Debug, Clone, Default)]
pub struct FilterQuery {
    pub raw: String,
    pub expr: Option<FilterExpr>,
    /// Flattened predicates across the AST (for quick inspection of referenced fields).
    pub predicates: Vec<FilterPredicate>,
    pub invalid_tokens: Vec<String>,
}

/// Context passed into predicate matching for a single BSSID network node.
pub struct BssidFilterContext<'a> {
    pub ssid: &'a str,
    pub bssid: MacAddr,
    pub vendor_short: &'a str,
    pub channel: u8,
    pub band: Band,
    pub channel_width_mhz: u16,
    pub max_phy: PhyMode,
    pub security: SecurityLevel,
    pub avg_rssi_dbm: Option<i8>,
    pub retry_pct: f32,
    pub airtime_pct: f32,
    pub ie_tags: &'a [u8],
    pub vendor_ouis: &'a [[u8; 3]],
    pub has_warnings: bool,
    pub has_wids: bool,
}

const MAX_FILTER_AST_DEPTH: usize = 64;

#[derive(Debug, Clone, PartialEq, Eq)]
enum DslToken {
    LParen,
    RParen,
    Bang,
    Word {
        text: String,
        quoted: bool,
        fully_quoted: bool,
    },
}

/// Quote-aware tokenizer emitting unquoted parentheses while keeping `ssid:"Guest (5G)"` intact.
fn tokenize_dsl(input: &str) -> Vec<DslToken> {
    let mut tokens = Vec::new();
    let mut cur = String::new();
    let mut cur_quoted = false;
    let mut cur_fully_quoted = false;
    let mut quote: Option<char> = None;
    let mut escaped = false;

    for ch in input.chars() {
        if escaped {
            cur.push(ch);
            escaped = false;
            continue;
        }
        if ch == '\\' && quote.is_some() {
            escaped = true;
            continue;
        }
        if let Some(q) = quote {
            if ch == q {
                quote = None;
            } else {
                cur.push(ch);
            }
            continue;
        }
        if ch == '"' || ch == '\'' {
            if !cur_quoted && !cur.is_empty() {
                if cur == "!" || cur == "-" {
                    cur.clear();
                    tokens.push(DslToken::Bang);
                } else if let Some(rest) = cur.strip_prefix('!').or_else(|| cur.strip_prefix('-'))
                    && !rest.is_empty()
                    && !rest.starts_with(|c: char| c.is_ascii_digit())
                {
                    cur = rest.to_owned();
                    tokens.push(DslToken::Bang);
                }
            }
            if !cur_quoted && cur.is_empty() {
                cur_fully_quoted = true;
            }
            quote = Some(ch);
            cur_quoted = true;
            continue;
        }
        if ch == '!' && !cur_quoted && cur.is_empty() {
            tokens.push(DslToken::Bang);
            continue;
        }
        if ch == '(' {
            if !cur_quoted && (cur == "!" || cur == "-") {
                cur.clear();
                tokens.push(DslToken::Bang);
            } else if !cur.is_empty() || cur_quoted {
                tokens.push(DslToken::Word {
                    text: std::mem::take(&mut cur),
                    quoted: std::mem::take(&mut cur_quoted),
                    fully_quoted: std::mem::take(&mut cur_fully_quoted),
                });
            }
            tokens.push(DslToken::LParen);
            continue;
        }
        if ch == ')' {
            if !cur.is_empty() || cur_quoted {
                tokens.push(DslToken::Word {
                    text: std::mem::take(&mut cur),
                    quoted: std::mem::take(&mut cur_quoted),
                    fully_quoted: std::mem::take(&mut cur_fully_quoted),
                });
            }
            tokens.push(DslToken::RParen);
            continue;
        }
        if ch.is_whitespace() {
            if !cur.is_empty() || cur_quoted {
                tokens.push(DslToken::Word {
                    text: std::mem::take(&mut cur),
                    quoted: std::mem::take(&mut cur_quoted),
                    fully_quoted: std::mem::take(&mut cur_fully_quoted),
                });
            }
        } else {
            cur.push(ch);
            cur_fully_quoted = false;
        }
    }
    if !cur.is_empty() || cur_quoted {
        tokens.push(DslToken::Word {
            text: cur,
            quoted: cur_quoted,
            fully_quoted: cur_fully_quoted,
        });
    }
    tokens
}

fn parse_single_predicate(token: &str, fully_quoted: bool) -> Result<FilterPredicate, ()> {
    let lower = token.to_ascii_lowercase();
    if fully_quoted {
        return Ok(FilterPredicate::FreeText(lower));
    }
    if let Some(val) = lower.strip_prefix("ssid:") {
        if !val.is_empty() {
            return Ok(FilterPredicate::SsidContains(val.to_owned()));
        }
        return Err(());
    }
    if let Some(val) = lower.strip_prefix("bssid:") {
        if !val.is_empty() {
            return Ok(FilterPredicate::BssidContains(val.to_owned()));
        }
        return Err(());
    }
    if let Some(val) = lower.strip_prefix("sta:") {
        if !val.is_empty() {
            return Ok(FilterPredicate::StationContains(val.to_owned()));
        }
        return Err(());
    }
    if let Some(val) = lower.strip_prefix("vendor:") {
        if !val.is_empty() {
            return Ok(FilterPredicate::VendorContains(val.to_owned()));
        }
        return Err(());
    }
    if let Some(val) = lower.strip_prefix("ch:") {
        if let Ok(ch) = val.parse::<u8>() {
            return Ok(FilterPredicate::Channel(ch));
        }
        return Err(());
    }
    if let Some(val) = lower.strip_prefix("band:") {
        return match val {
            "2.4" | "2.4ghz" | "24" => Ok(FilterPredicate::Band(Band::Band24Ghz)),
            "5" | "5ghz" => Ok(FilterPredicate::Band(Band::Band5Ghz)),
            "6" | "6ghz" => Ok(FilterPredicate::Band(Band::Band6Ghz)),
            _ => Err(()),
        };
    }
    if let Some(val) = lower.strip_prefix("bw:") {
        let num = val.trim_end_matches("mhz");
        if let Ok(bw) = num.parse::<u16>()
            && matches!(bw, 20 | 40 | 80 | 160 | 320)
        {
            return Ok(FilterPredicate::ChannelWidthMhz(bw));
        }
        return Err(());
    }
    if let Some(val) = lower.strip_prefix("phy:") {
        if !val.is_empty() {
            return Ok(FilterPredicate::PhyContains(val.to_owned()));
        }
        return Err(());
    }
    if let Some(val) = lower.strip_prefix("sec:") {
        if !val.is_empty() {
            return Ok(FilterPredicate::SecurityContains(val.to_owned()));
        }
        return Err(());
    }
    if let Some(val) = lower.strip_prefix("rssi>=") {
        if let Ok(dbm) = val.trim_end_matches("dbm").parse::<i8>() {
            return Ok(FilterPredicate::MinRssiDbm {
                dbm,
                inclusive: true,
            });
        }
        return Err(());
    }
    if let Some(val) = lower.strip_prefix("rssi>") {
        if let Ok(dbm) = val.trim_end_matches("dbm").parse::<i8>() {
            return Ok(FilterPredicate::MinRssiDbm {
                dbm,
                inclusive: false,
            });
        }
        return Err(());
    }
    if let Some(val) = lower.strip_prefix("rssi<=") {
        if let Ok(dbm) = val.trim_end_matches("dbm").parse::<i8>() {
            return Ok(FilterPredicate::MaxRssiDbm {
                dbm,
                inclusive: true,
            });
        }
        return Err(());
    }
    if let Some(val) = lower.strip_prefix("rssi<") {
        if let Ok(dbm) = val.trim_end_matches("dbm").parse::<i8>() {
            return Ok(FilterPredicate::MaxRssiDbm {
                dbm,
                inclusive: false,
            });
        }
        return Err(());
    }
    if let Some(val) = lower.strip_prefix("retry>") {
        if let Ok(pct) = val.trim_end_matches('%').parse::<f32>()
            && pct.is_finite()
        {
            return Ok(FilterPredicate::MinRetryPct(pct));
        }
        return Err(());
    }
    if let Some(val) = lower.strip_prefix("airtime>") {
        if let Ok(pct) = val.trim_end_matches('%').parse::<f32>()
            && pct.is_finite()
        {
            return Ok(FilterPredicate::MinAirtimePct(pct));
        }
        return Err(());
    }
    if let Some(val) = lower.strip_prefix("ie:") {
        let hex = val.strip_prefix("0x").unwrap_or(val);
        if let Ok(id) = u8::from_str_radix(hex, 16) {
            return Ok(FilterPredicate::HasIeTag(id));
        }
        return Err(());
    }
    if let Some(val) = lower.strip_prefix("oui:") {
        if let Some(oui) = wifi_oui::parse_oui_hex(val) {
            return Ok(FilterPredicate::HasVendorOui(oui));
        }
        return Err(());
    }
    if lower == "warn:any" || lower == "warn:true" {
        return Ok(FilterPredicate::HasWarning);
    }
    if lower.starts_with("warn:") {
        return Err(());
    }
    if lower == "wids:any" || lower == "wids:true" {
        return Ok(FilterPredicate::HasWids);
    }
    if lower.starts_with("wids:") {
        return Err(());
    }
    if let Some(val) = lower.strip_prefix("type:") {
        return match val {
            "mgmt" | "management" => Ok(FilterPredicate::FrameKindMatch(FrameKind::Management)),
            "ctrl" | "control" => Ok(FilterPredicate::FrameKindMatch(FrameKind::Control)),
            "data" => Ok(FilterPredicate::FrameKindMatch(FrameKind::Data)),
            _ => Err(()),
        };
    }
    if let Some(val) = lower.strip_prefix("subtype:") {
        if !val.is_empty() {
            return Ok(FilterPredicate::SubtypeContains(val.to_owned()));
        }
        return Err(());
    }
    if lower == "decrypted:true" || lower == "decrypted:any" || lower == "decrypted:yes" {
        return Ok(FilterPredicate::DecryptedOnly);
    }
    if lower.starts_with("decrypted:") {
        return Err(());
    }
    if lower.contains(':')
        && !lower
            .split(':')
            .all(|seg| !seg.is_empty() && seg.chars().all(|c| c.is_ascii_hexdigit()))
    {
        return Err(());
    }
    Ok(FilterPredicate::FreeText(lower))
}

struct AstParser<'a> {
    tokens: &'a [DslToken],
    pos: usize,
    depth: usize,
    predicates: Vec<FilterPredicate>,
    invalid_tokens: Vec<String>,
}

impl<'a> AstParser<'a> {
    fn peek(&self) -> Option<&DslToken> {
        self.tokens.get(self.pos)
    }

    fn is_or_word(tok: &DslToken) -> bool {
        matches!(tok, DslToken::Word { text, quoted: false, .. } if text == "||" || text.eq_ignore_ascii_case("OR"))
    }

    fn is_and_word(tok: &DslToken) -> bool {
        matches!(tok, DslToken::Word { text, quoted: false, .. } if text == "&&" || text.eq_ignore_ascii_case("AND"))
    }

    fn word_text(tok: &DslToken) -> String {
        match tok {
            DslToken::Word { text, .. } => text.clone(),
            DslToken::LParen => String::from("("),
            DslToken::RParen => String::from(")"),
            DslToken::Bang => String::from("!"),
        }
    }

    fn parse_top_level(&mut self) -> Option<FilterExpr> {
        let mut parts = Vec::new();
        while self.pos < self.tokens.len() {
            if let Some(expr) = self.parse_or() {
                parts.push(expr);
            }
            if matches!(self.peek(), Some(DslToken::RParen)) {
                self.invalid_tokens.push(String::from(")"));
                self.pos += 1;
            }
        }
        match parts.len() {
            0 => None,
            1 => parts.pop(),
            _ => Some(FilterExpr::And(parts)),
        }
    }

    fn parse_or(&mut self) -> Option<FilterExpr> {
        let mut branches = Vec::new();
        if let Some(first) = self.parse_and() {
            branches.push(first);
        }
        while let Some(op) = self.peek().filter(|t| Self::is_or_word(t)).cloned() {
            self.pos += 1;
            if branches.is_empty() {
                self.invalid_tokens.push(Self::word_text(&op));
                if let Some(rhs) = self.parse_and() {
                    branches.push(rhs);
                }
                continue;
            }
            let invalid_before = self.invalid_tokens.len();
            if let Some(rhs) = self.parse_and() {
                branches.push(rhs);
            } else if self.invalid_tokens.len() == invalid_before {
                self.invalid_tokens.push(Self::word_text(&op));
            }
        }
        match branches.len() {
            0 => None,
            1 => branches.pop(),
            _ => Some(FilterExpr::Or(branches)),
        }
    }

    fn parse_and(&mut self) -> Option<FilterExpr> {
        let mut factors = Vec::new();
        loop {
            while let Some(op) = self.peek().filter(|t| Self::is_and_word(t)).cloned() {
                self.pos += 1;
                if factors.is_empty()
                    || self.peek().is_none()
                    || self.peek().is_some_and(Self::is_or_word)
                    || self.peek().is_some_and(Self::is_and_word)
                    || matches!(self.peek(), Some(DslToken::RParen))
                {
                    self.invalid_tokens.push(Self::word_text(&op));
                }
            }
            if self.peek().is_none()
                || self.peek().is_some_and(Self::is_or_word)
                || matches!(self.peek(), Some(DslToken::RParen))
            {
                break;
            }
            if let Some(expr) = self.parse_unary() {
                factors.push(expr);
            }
        }
        match factors.len() {
            0 => None,
            1 => factors.pop(),
            _ => Some(FilterExpr::And(factors)),
        }
    }

    fn parse_unary(&mut self) -> Option<FilterExpr> {
        match self.peek().cloned() {
            Some(DslToken::Bang) => {
                self.pos += 1;
                if self.peek().is_none()
                    || self.peek().is_some_and(Self::is_or_word)
                    || self.peek().is_some_and(Self::is_and_word)
                    || matches!(self.peek(), Some(DslToken::RParen))
                {
                    self.invalid_tokens.push(String::from("!"));
                    return None;
                }
                if self.depth >= MAX_FILTER_AST_DEPTH {
                    self.invalid_tokens.push(String::from("!"));
                    return None;
                }
                self.depth += 1;
                let res = self.parse_unary().map(|e| FilterExpr::Not(Box::new(e)));
                self.depth -= 1;
                res
            }
            Some(DslToken::LParen) => {
                self.pos += 1;
                if self.depth >= MAX_FILTER_AST_DEPTH {
                    self.invalid_tokens.push(String::from("("));
                    return None;
                }
                self.depth += 1;
                let invalid_before = self.invalid_tokens.len();
                let inner = self.parse_or();
                self.depth -= 1;
                if matches!(self.peek(), Some(DslToken::RParen)) {
                    self.pos += 1;
                    if inner.is_none() && self.invalid_tokens.len() == invalid_before {
                        self.invalid_tokens.push(String::from("()"));
                    }
                } else {
                    self.invalid_tokens.push(String::from("("));
                }
                inner
            }
            Some(DslToken::RParen) => {
                self.invalid_tokens.push(String::from(")"));
                self.pos += 1;
                None
            }
            Some(DslToken::Word {
                text: token,
                quoted,
                fully_quoted,
            }) => {
                self.pos += 1;
                if !quoted && (token == "!" || token == "-") {
                    if self.peek().is_none()
                        || self.peek().is_some_and(Self::is_or_word)
                        || self.peek().is_some_and(Self::is_and_word)
                        || matches!(self.peek(), Some(DslToken::RParen))
                    {
                        self.invalid_tokens.push(token);
                        return None;
                    }
                    if self.depth >= MAX_FILTER_AST_DEPTH {
                        self.invalid_tokens.push(token);
                        return None;
                    }
                    self.depth += 1;
                    let res = self.parse_unary().map(|e| FilterExpr::Not(Box::new(e)));
                    self.depth -= 1;
                    return res;
                }
                let (negated, body) = if !quoted
                    && let Some(rest) = token.strip_prefix('!')
                    && !rest.is_empty()
                {
                    (true, rest)
                } else if !quoted
                    && let Some(rest) = token.strip_prefix('-')
                    && !rest.is_empty()
                    && !rest.chars().next().is_some_and(|c| c.is_ascii_digit())
                {
                    (true, rest)
                } else {
                    (false, token.as_str())
                };
                if quoted && token.is_empty() {
                    self.invalid_tokens.push(String::from("\"\""));
                    return None;
                }
                match parse_single_predicate(body, fully_quoted) {
                    Ok(pred) => {
                        self.predicates.push(pred.clone());
                        let atom = FilterExpr::Atom(pred);
                        Some(if negated {
                            FilterExpr::Not(Box::new(atom))
                        } else {
                            atom
                        })
                    }
                    Err(()) => {
                        self.invalid_tokens.push(token);
                        None
                    }
                }
            }
            None => None,
        }
    }
}

impl FilterQuery {
    pub fn parse(input: &str) -> Self {
        let tokens = tokenize_dsl(input);
        let mut parser = AstParser {
            tokens: &tokens,
            pos: 0,
            depth: 0,
            predicates: Vec::new(),
            invalid_tokens: Vec::new(),
        };
        let expr = parser.parse_top_level();

        Self {
            raw: input.to_owned(),
            expr,
            predicates: parser.predicates,
            invalid_tokens: parser.invalid_tokens,
        }
    }

    pub fn is_empty(&self) -> bool {
        self.expr.is_none()
    }

    /// Evaluates the boolean AST under Strong Kleene 3-valued logic (`None` = inapplicable at this layer).
    pub fn eval_kleene<F>(&self, mut eval_pred: F) -> Option<bool>
    where
        F: FnMut(&FilterPredicate) -> Option<bool>,
    {
        match &self.expr {
            Some(expr) => expr.eval_kleene(&mut eval_pred),
            None => Some(true),
        }
    }

    pub fn has_packet_level_predicates(&self) -> bool {
        self.predicates.iter().any(|p| {
            matches!(
                p,
                FilterPredicate::FrameKindMatch(_)
                    | FilterPredicate::SubtypeContains(_)
                    | FilterPredicate::StationContains(_)
                    | FilterPredicate::DecryptedOnly
            )
        })
    }

    pub fn matches_bssid(&self, ctx: &BssidFilterContext<'_>) -> bool {
        if self.is_empty() {
            return true;
        }
        let ssid_lower = ctx.ssid.to_ascii_lowercase();
        let bssid_lower = ctx.bssid.to_string().to_ascii_lowercase();
        let vendor_lower = ctx.vendor_short.to_ascii_lowercase();
        let phy_lower = ctx.max_phy.short_label().to_ascii_lowercase();
        let sec_lower = ctx.security.label().to_ascii_lowercase();

        self.eval_kleene(|pred| match pred {
            FilterPredicate::FreeText(q) => {
                Some(ssid_lower.contains(q) || bssid_lower.contains(q) || vendor_lower.contains(q))
            }
            FilterPredicate::SsidContains(q) => Some(ssid_lower.contains(q)),
            FilterPredicate::BssidContains(q) => Some(bssid_lower.contains(q)),
            FilterPredicate::VendorContains(q) => Some(vendor_lower.contains(q)),
            FilterPredicate::Channel(ch) => Some(ctx.channel == *ch),
            FilterPredicate::Band(b) => Some(ctx.band == *b),
            FilterPredicate::ChannelWidthMhz(bw) => Some(ctx.channel_width_mhz == *bw),
            FilterPredicate::PhyContains(q) => Some(phy_lower.contains(q)),
            FilterPredicate::SecurityContains(q) => Some(if q == "weak" {
                ctx.security.is_weak()
            } else {
                sec_lower.contains(q)
            }),
            FilterPredicate::MinRssiDbm { dbm, inclusive } => Some(ctx.avg_rssi_dbm.is_some_and(
                |r| {
                    if *inclusive { r >= *dbm } else { r > *dbm }
                },
            )),
            FilterPredicate::MaxRssiDbm { dbm, inclusive } => Some(ctx.avg_rssi_dbm.is_some_and(
                |r| {
                    if *inclusive { r <= *dbm } else { r < *dbm }
                },
            )),
            FilterPredicate::MinRetryPct(pct) => Some(ctx.retry_pct > *pct),
            FilterPredicate::MinAirtimePct(pct) => Some(ctx.airtime_pct > *pct),
            FilterPredicate::HasIeTag(tag) => Some(ctx.ie_tags.contains(tag)),
            FilterPredicate::HasVendorOui(oui) => Some(ctx.vendor_ouis.contains(oui)),
            FilterPredicate::HasWarning => Some(ctx.has_warnings),
            FilterPredicate::HasWids => Some(ctx.has_wids),
            // Packet-only predicates evaluate to Unknown (None) at the BSSID layer so `!type:ctrl` doesn't prune BSSIDs
            FilterPredicate::StationContains(_)
            | FilterPredicate::FrameKindMatch(_)
            | FilterPredicate::SubtypeContains(_)
            | FilterPredicate::DecryptedOnly => None,
        })
        .unwrap_or(true)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_ctx() -> BssidFilterContext<'static> {
        BssidFilterContext {
            ssid: "Guest WiFi 5G",
            bssid: MacAddr([0xAA, 0xBB, 0xCC, 0x11, 0x22, 0x33]),
            vendor_short: "Cisco",
            channel: 36,
            band: Band::Band5Ghz,
            channel_width_mhz: 80,
            max_phy: PhyMode::He11ax,
            security: SecurityLevel::Wpa3PersonalSae,
            avg_rssi_dbm: Some(-58),
            retry_pct: 12.5,
            airtime_pct: 22.0,
            ie_tags: &[0x00, 0x30, 0xDD],
            vendor_ouis: &[[0x00, 0x50, 0xF2]],
            has_warnings: true,
            has_wids: false,
        }
    }

    #[test]
    fn supports_quoted_ssid_negation_or_and_v2_rf_operators() {
        let ctx = sample_ctx();

        assert!(
            FilterQuery::parse("ssid:\"Guest WiFi\" bw:80 phy:ax sec:wpa3 rssi>-65")
                .matches_bssid(&ctx)
        );
        assert!(!FilterQuery::parse("!ssid:\"Guest WiFi\"").matches_bssid(&ctx));
        assert!(!FilterQuery::parse("-ssid:\"Guest WiFi\"").matches_bssid(&ctx));
        assert!(FilterQuery::parse("!type:ctrl").matches_bssid(&ctx));
        assert!(FilterQuery::parse("!(band:2.4 OR type:ctrl)").matches_bssid(&ctx));
        assert!(!FilterQuery::parse("!(band:5 OR type:ctrl)").matches_bssid(&ctx));
        assert!(FilterQuery::parse("-band:2.4 band:5").matches_bssid(&ctx));
        assert!(FilterQuery::parse("band:6 OR ch:36").matches_bssid(&ctx));
        assert!(FilterQuery::parse("band:6 || ch:36").matches_bssid(&ctx));
        assert!(!FilterQuery::parse("band:6 || ch:1").matches_bssid(&ctx));
        assert!(!FilterQuery::parse("rssi<-70").matches_bssid(&ctx));
        assert!(!FilterQuery::parse("wids:any").matches_bssid(&ctx));
        assert!(FilterQuery::parse("!wids:any warn:any").matches_bssid(&ctx));
        assert!(!FilterQuery::parse("sec:weak").matches_bssid(&ctx));

        let bad = FilterQuery::parse("bw:999 rssi>abc type:bogus ch:36");
        assert_eq!(bad.invalid_tokens, vec!["bw:999", "rssi>abc", "type:bogus"]);
        assert!(bad.matches_bssid(&ctx));
    }

    #[test]
    fn supports_parenthesized_grouping_negated_groups_and_quoted_parens() {
        let mut guest = sample_ctx();
        guest.ssid = "Guest WiFi 5G";

        let mut corp = sample_ctx();
        corp.ssid = "Corp-Voice (5G)";
        corp.channel = 44;

        let mut legacy = sample_ctx();
        legacy.ssid = "Corp-Legacy";
        legacy.band = Band::Band24Ghz;
        legacy.channel = 1;
        legacy.security = SecurityLevel::Wpa2Personal;

        let q = FilterQuery::parse("(band:5 OR band:6) !ssid:\"Guest WiFi\" rssi>-70");
        assert!(q.invalid_tokens.is_empty());
        assert!(!q.matches_bssid(&guest));
        assert!(q.matches_bssid(&corp));
        assert!(!q.matches_bssid(&legacy));

        let neg_group = FilterQuery::parse("!(band:2.4 OR ch:1) sec:wpa3");
        assert!(neg_group.matches_bssid(&corp));
        assert!(!neg_group.matches_bssid(&legacy));

        let nested = FilterQuery::parse("((ch:36 OR ch:44) AND !ssid:\"Guest WiFi\")");
        assert!(nested.matches_bssid(&corp));
        assert!(!nested.matches_bssid(&guest));

        let quoted_paren = FilterQuery::parse("ssid:\"Corp-Voice (5G)\"");
        assert!(quoted_paren.invalid_tokens.is_empty());
        assert!(quoted_paren.matches_bssid(&corp));

        let unmatched = FilterQuery::parse("(ch:44");
        assert_eq!(unmatched.invalid_tokens, vec!["("]);
        assert!(unmatched.matches_bssid(&corp));

        let extra_rparen = FilterQuery::parse("ch:44)");
        assert_eq!(extra_rparen.invalid_tokens, vec![")"]);
        assert!(extra_rparen.matches_bssid(&corp));

        // Double negation & quoted operator words
        let dbl_neg = FilterQuery::parse("!!(ch:44)");
        assert!(dbl_neg.invalid_tokens.is_empty());
        assert!(dbl_neg.matches_bssid(&corp));

        let mut or_ap = corp;
        or_ap.ssid = "Guest OR Corp";
        let q_lit_or = FilterQuery::parse("\"OR\"");
        assert!(q_lit_or.invalid_tokens.is_empty());
        assert!(q_lit_or.matches_bssid(&or_ap));
        let mut guest_only = guest;
        guest_only.vendor_short = "Acme";
        assert!(!q_lit_or.matches_bssid(&guest_only));

        // Dangling operators and malformed prefixes inside parens
        assert!(!FilterQuery::parse("OR ch:44").invalid_tokens.is_empty());
        assert!(!FilterQuery::parse("ch:44 OR").invalid_tokens.is_empty());
        assert_eq!(
            FilterQuery::parse("(bw:999)").invalid_tokens,
            vec!["bw:999"]
        );
        assert_eq!(
            FilterQuery::parse("ie:0x0xdd").invalid_tokens,
            vec!["ie:0x0xdd"]
        );
        assert_eq!(
            FilterQuery::parse("dead:xyz").invalid_tokens,
            vec!["dead:xyz"]
        );

        // Deeply nested parens/bangs must abort cleanly via depth guard without stack overflow
        let deep = format!("{}ch:44{}", "(".repeat(200), ")".repeat(200));
        let parsed_deep = FilterQuery::parse(&deep);
        assert!(!parsed_deep.invalid_tokens.is_empty());

        // Strict vs inclusive RSSI comparisons must be preserved.
        let at_65 = BssidFilterContext {
            avg_rssi_dbm: Some(-65),
            ..sample_ctx()
        };
        assert!(!FilterQuery::parse("rssi>-65").matches_bssid(&at_65));
        assert!(FilterQuery::parse("rssi>=-65").matches_bssid(&at_65));
        assert!(!FilterQuery::parse("rssi<-65").matches_bssid(&at_65));
        assert!(FilterQuery::parse("rssi<=-65").matches_bssid(&at_65));
    }
}
