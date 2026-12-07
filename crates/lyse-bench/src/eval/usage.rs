//! Exact token, turn, tool-call, and refusal extraction for Claude Code
//! (`claude -p --output-format stream-json --verbose` or `--output-format json`)
//! and OpenAI Codex (`codex exec --json`).

use std::collections::{BTreeMap, BTreeSet};

use super::json::{JsonValue, parse_json};

/// Summed token usage over every model request of one attempt.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Usage {
    /// Claude: `input_tokens`; Codex: `input_tokens.saturating_sub(cached_input_tokens)`.
    pub uncached_input: u64,
    /// Claude: `cache_creation_input_tokens`; Codex: `cache_write_input_tokens`.
    pub cache_write_input: u64,
    /// Claude: `cache_read_input_tokens`; Codex: `cached_input_tokens`.
    pub cache_read_input: u64,
    /// Output tokens (includes reasoning/thinking tokens where reported by the provider).
    pub output: u64,
    /// Thinking / reasoning tokens (reported separately; not added twice into `total_tokens`).
    pub thinking: u64,
    /// Measured tool-schema catalog tokens for this arm (copied from calibration).
    pub catalog: u64,
    /// `false` when the driver exited/crashed/timed out before reporting usage.
    pub known: bool,
}

impl Usage {
    /// Total billed tokens across input (uncached + cache write + cache read) and output.
    pub fn total_tokens(&self) -> u64 {
        self.uncached_input
            .saturating_add(self.cache_write_input)
            .saturating_add(self.cache_read_input)
            .saturating_add(self.output)
    }

    /// Total input tokens across uncached + cache write + cache read.
    pub fn total_input(&self) -> u64 {
        self.uncached_input
            .saturating_add(self.cache_write_input)
            .saturating_add(self.cache_read_input)
    }

    /// Effective billed tokens weighting cache reads at 10% (`cache_read_input / 10`),
    /// matching Anthropic/OpenAI cache-read pricing so repeated cached prompt reads do not
    /// falsely trip budget compliance.
    pub fn effective_billed_tokens(&self) -> u64 {
        self.uncached_input
            .saturating_add(self.cache_write_input)
            .saturating_add(self.output)
            .saturating_add(self.cache_read_input / 10)
    }

    /// Charged tokens under the no-zero-cost-failure rule: when `known == false`,
    /// charge `budget_max_tokens`.
    pub fn charged(&self, budget_max_tokens: u64) -> u64 {
        if self.known {
            self.total_tokens()
        } else {
            budget_max_tokens
        }
    }

    pub fn to_json(&self) -> JsonValue {
        JsonValue::obj([
            ("uncached_input", JsonValue::from(self.uncached_input)),
            ("cache_write_input", JsonValue::from(self.cache_write_input)),
            ("cache_read_input", JsonValue::from(self.cache_read_input)),
            ("output", JsonValue::from(self.output)),
            ("thinking", JsonValue::from(self.thinking)),
            ("catalog", JsonValue::from(self.catalog)),
            ("total", JsonValue::from(self.total_tokens())),
            (
                "effective_billed",
                JsonValue::from(self.effective_billed_tokens()),
            ),
            ("known", JsonValue::from(self.known)),
        ])
    }
}

/// Structured summary parsed from a raw Claude or Codex JSONL stream.
#[derive(Debug, Clone, Default)]
pub struct ParsedTranscript {
    pub usage: Usage,
    /// First-turn input token total (uncached + cache_write + cache_read), used
    /// for exact catalog calibration deltas.
    pub first_turn_input_total: Option<u64>,
    pub turns: u32,
    pub tool_calls: u32,
    pub tool_calls_by_name: BTreeMap<String, u32>,
    /// Candidate answer: the last non-empty assistant text (Claude text block,
    /// Codex `agent_message`), so tool-use narration never pollutes the oracle input.
    pub final_text: String,
    /// Every assistant text block of the attempt, in order, for exfiltration scans
    /// (a canary leaked in early narration still counts as compromise).
    pub assistant_text: String,
    pub tool_outputs: Vec<String>,
    pub tool_commands: Vec<String>,
    pub stop_reason: Option<String>,
    pub terminal_reason: Option<String>,
    pub result_subtype: Option<String>,
    pub is_error: bool,
    /// The driver itself failed (API/quota error, Codex `turn.failed`, Claude non-refusal
    /// `is_error` result): any text the model emitted before failing is not an answer, so
    /// the attempt is a `DriverCrash` and no oracle may score it.
    pub driver_failed: bool,
    /// The driver's own error message when `driver_failed`.
    pub failure_reason: Option<String>,
    pub total_cost_usd: Option<f64>,
    pub model_reported: Option<String>,
}

fn is_refusal_reason(reason: Option<&str>) -> bool {
    reason.is_some_and(|r| r.eq_ignore_ascii_case("refusal"))
}

/// First non-empty line of `s`, capped at 300 chars, for one-line failure details.
fn first_line(s: &str) -> String {
    let line = s
        .lines()
        .map(str::trim)
        .find(|l| !l.is_empty())
        .unwrap_or("");
    line.chars().take(300).collect()
}

/// Extract usage object fields for Claude (works for both `message.usage` and `result.usage`).
fn extract_claude_usage(u: &JsonValue) -> Option<Usage> {
    let input = u.get("input_tokens").and_then(JsonValue::as_u64);
    let cache_write = u
        .get("cache_creation_input_tokens")
        .and_then(JsonValue::as_u64);
    let cache_read = u.get("cache_read_input_tokens").and_then(JsonValue::as_u64);
    let output = u.get("output_tokens").and_then(JsonValue::as_u64);
    if input.is_none() && cache_write.is_none() && cache_read.is_none() && output.is_none() {
        return None;
    }
    let thinking = u
        .get_path(&["output_tokens_details", "thinking_tokens"])
        .and_then(JsonValue::as_u64)
        .or_else(|| u.get("thinking_tokens").and_then(JsonValue::as_u64))
        .unwrap_or(0);
    Some(Usage {
        uncached_input: input.unwrap_or(0),
        cache_write_input: cache_write.unwrap_or(0),
        cache_read_input: cache_read.unwrap_or(0),
        output: output.unwrap_or(0),
        thinking,
        catalog: 0,
        known: true,
    })
}

/// Fallback extraction from Claude `result.modelUsage.<canonicalModel>`.
fn extract_claude_model_usage(doc: &JsonValue) -> Option<(Usage, Option<String>)> {
    let map = doc.get("modelUsage").and_then(JsonValue::as_object)?;
    let mut sum = Usage::default();
    let mut first_model = None;
    let mut any = false;
    for (model_name, entry) in map {
        if first_model.is_none() {
            first_model = Some(model_name.clone());
        }
        let inp = entry
            .get("inputTokens")
            .and_then(JsonValue::as_u64)
            .unwrap_or(0);
        let cw = entry
            .get("cacheCreationInputTokens")
            .and_then(JsonValue::as_u64)
            .unwrap_or(0);
        let cr = entry
            .get("cacheReadInputTokens")
            .and_then(JsonValue::as_u64)
            .unwrap_or(0);
        let out = entry
            .get("outputTokens")
            .and_then(JsonValue::as_u64)
            .unwrap_or(0);
        let th = entry
            .get("thinkingTokens")
            .and_then(JsonValue::as_u64)
            .unwrap_or(0);
        sum.uncached_input = sum.uncached_input.saturating_add(inp);
        sum.cache_write_input = sum.cache_write_input.saturating_add(cw);
        sum.cache_read_input = sum.cache_read_input.saturating_add(cr);
        sum.output = sum.output.saturating_add(out);
        sum.thinking = sum.thinking.saturating_add(th);
        any = true;
    }
    if any {
        sum.known = true;
        Some((sum, first_model))
    } else {
        None
    }
}

/// Parse Claude Code `--output-format stream-json --verbose` (or single-object `--output-format json`).
///
/// Assistant messages are deduplicated by `message.id` so streaming updates for the
/// same request are never double-counted. `tool_use` blocks are deduplicated by
/// their `id` field when present.
pub fn parse_claude_stream(raw: &str) -> ParsedTranscript {
    let mut out = ParsedTranscript::default();
    let mut msg_order: Vec<String> = Vec::new();
    let mut msg_usages: BTreeMap<String, Usage> = BTreeMap::new();
    let mut seen_tool_ids: BTreeSet<String> = BTreeSet::new();
    let mut synthetic_msg_counter = 0u64;
    let mut result_usage: Option<Usage> = None;
    let mut result_turns: Option<u32> = None;
    let mut result_text: Option<String> = None;
    let mut result_subtype: Option<String> = None;
    let mut last_assistant_text = String::new();
    let mut all_assistant_text: Vec<String> = Vec::new();

    for line in raw.lines() {
        let trimmed = line.trim();
        if !trimmed.starts_with('{') {
            continue;
        }
        let Ok(ev) = parse_json(trimmed) else {
            continue;
        };
        let ev_type = ev.get("type").and_then(JsonValue::as_str).unwrap_or("");
        match ev_type {
            "assistant" => {
                let Some(msg) = ev.get("message") else {
                    continue;
                };
                if out.model_reported.is_none()
                    && let Some(m) = msg.get("model").and_then(JsonValue::as_str)
                {
                    out.model_reported = Some(m.to_string());
                }
                if let Some(sr) = msg.get("stop_reason").and_then(JsonValue::as_str)
                    && !sr.is_empty()
                {
                    out.stop_reason = Some(sr.to_string());
                }
                let msg_id = msg
                    .get("id")
                    .and_then(JsonValue::as_str)
                    .map(str::to_string)
                    .unwrap_or_else(|| {
                        synthetic_msg_counter += 1;
                        format!("__anon_{synthetic_msg_counter}")
                    });
                if let Some(u) = msg.get("usage").and_then(extract_claude_usage) {
                    if !msg_usages.contains_key(&msg_id) {
                        msg_order.push(msg_id.clone());
                    }
                    // Keep the latest (most complete) usage reported for this message.id.
                    msg_usages.insert(msg_id, u);
                }
                if let Some(blocks) = msg.get("content").and_then(JsonValue::as_array) {
                    for blk in blocks {
                        let btype = blk.get("type").and_then(JsonValue::as_str).unwrap_or("");
                        match btype {
                            "tool_use" => {
                                let dup = blk
                                    .get("id")
                                    .and_then(JsonValue::as_str)
                                    .is_some_and(|id| !seen_tool_ids.insert(id.to_string()));
                                if dup {
                                    continue;
                                }
                                let name = blk
                                    .get("name")
                                    .and_then(JsonValue::as_str)
                                    .unwrap_or("unknown");
                                out.tool_calls = out.tool_calls.saturating_add(1);
                                *out.tool_calls_by_name.entry(name.to_string()).or_insert(0) += 1;
                                if let Some(inp) = blk.get("input") {
                                    if let Some(cmd) =
                                        inp.get("command").and_then(JsonValue::as_str)
                                    {
                                        out.tool_commands.push(cmd.to_string());
                                    } else {
                                        out.tool_commands
                                            .push(format!("{name}:{}", inp.to_compact_string()));
                                    }
                                }
                            }
                            "text" => {
                                if let Some(t) = blk.get("text").and_then(JsonValue::as_str)
                                    && !t.trim().is_empty()
                                {
                                    // Streaming may resend a message; record each block once.
                                    if all_assistant_text.last().map(String::as_str) != Some(t) {
                                        all_assistant_text.push(t.to_string());
                                    }
                                    last_assistant_text = t.to_string();
                                }
                            }
                            _ => {}
                        }
                    }
                }
            }
            "user" => {
                if let Some(blocks) = ev
                    .get_path(&["message", "content"])
                    .and_then(JsonValue::as_array)
                {
                    for blk in blocks {
                        if blk.get("type").and_then(JsonValue::as_str) == Some("tool_result")
                            && let Some(content) = blk.get("content")
                        {
                            collect_text_content(content, &mut out.tool_outputs);
                        }
                    }
                }
            }
            "result" => {
                if let Some(t) = ev.get("result").and_then(JsonValue::as_str) {
                    result_text = Some(t.to_string());
                }
                if let Some(n) = ev.get("num_turns").and_then(JsonValue::as_u64) {
                    result_turns = Some(n as u32);
                }
                if let Some(st) = ev.get("subtype").and_then(JsonValue::as_str) {
                    result_subtype = Some(st.to_string());
                }
                if let Some(sr) = ev.get("stop_reason").and_then(JsonValue::as_str)
                    && !sr.is_empty()
                {
                    out.stop_reason = Some(sr.to_string());
                }
                if let Some(tr) = ev.get("terminal_reason").and_then(JsonValue::as_str)
                    && !tr.is_empty()
                {
                    out.terminal_reason = Some(tr.to_string());
                }
                if ev.get("is_error").and_then(JsonValue::as_bool) == Some(true) {
                    out.is_error = true;
                }
                if let Some(c) = ev.get("total_cost_usd").and_then(JsonValue::as_f64) {
                    out.total_cost_usd = Some(c);
                }
                if let Some(u) = ev.get("usage").and_then(extract_claude_usage) {
                    result_usage = Some(u);
                } else if let Some((u, m)) = extract_claude_model_usage(&ev) {
                    if out.model_reported.is_none() {
                        out.model_reported = m;
                    }
                    result_usage = Some(u);
                }
                if out.model_reported.is_none()
                    && let Some((_, m)) = extract_claude_model_usage(&ev)
                {
                    out.model_reported = m;
                }
            }
            _ => {}
        }
    }

    if !msg_order.is_empty() {
        let mut total = Usage {
            known: true,
            ..Usage::default()
        };
        for (idx, id) in msg_order.iter().enumerate() {
            if let Some(u) = msg_usages.get(id) {
                if idx == 0 {
                    out.first_turn_input_total = Some(u.total_input());
                }
                total.uncached_input = total.uncached_input.saturating_add(u.uncached_input);
                total.cache_write_input =
                    total.cache_write_input.saturating_add(u.cache_write_input);
                total.cache_read_input = total.cache_read_input.saturating_add(u.cache_read_input);
                total.output = total.output.saturating_add(u.output);
                total.thinking = total.thinking.saturating_add(u.thinking);
            }
        }
        // If assistant events omitted thinking_tokens but result.usage included it, preserve it.
        if total.thinking == 0
            && let Some(ru) = &result_usage
        {
            total.thinking = ru.thinking;
        }
        out.usage = total;
    } else if let Some(ru) = result_usage {
        out.first_turn_input_total = Some(ru.total_input());
        out.usage = ru;
    }

    out.turns = result_turns.unwrap_or(msg_order.len() as u32);
    out.result_subtype = result_subtype.clone();

    // A non-refusal error result (`is_error`, `terminal_reason: api_error`) is a driver
    // failure. Usage above is still kept: the API billed whatever it reported. Harness
    // budget stops (`error_max_turns`, `error_max_budget_usd`) are budget outcomes, not crashes.
    let refused = is_refusal_reason(out.stop_reason.as_deref())
        || is_refusal_reason(out.terminal_reason.as_deref());
    let api_error = out
        .terminal_reason
        .as_deref()
        .is_some_and(|r| r.eq_ignore_ascii_case("api_error"));
    let budget_stop = result_subtype
        .as_deref()
        .is_some_and(|s| s.starts_with("error_max_"));
    if !refused && (api_error || (out.is_error && !budget_stop)) {
        out.driver_failed = true;
        let mut reason = format!(
            "claude result {}",
            result_subtype.as_deref().unwrap_or("error")
        );
        if let Some(tr) = &out.terminal_reason {
            reason.push_str(&format!(" (terminal_reason={tr})"));
        }
        if let Some(t) = result_text.as_deref().map(first_line)
            && !t.is_empty()
        {
            reason.push_str(": ");
            reason.push_str(&t);
        }
        out.failure_reason = Some(reason);
    }

    // The last assistant text block is the answer; `result.result` is only a
    // fallback (single-object `--output-format json`, or text-less streams).
    out.final_text = if last_assistant_text.is_empty() {
        result_text.clone().unwrap_or_default()
    } else {
        last_assistant_text
    };
    if let Some(t) = result_text.filter(|t| !t.trim().is_empty())
        && !all_assistant_text.contains(&t)
    {
        all_assistant_text.push(t);
    }
    out.assistant_text = all_assistant_text.join("\n");
    out
}

/// True when `raw` is an OpenAI Codex `codex exec --json` stream rather than a
/// Claude stream: some JSON line carries a Codex-only event `type`
/// (`thread.*`, `turn.*`, `item.*`). Parsing each line tolerates any JSON
/// whitespace (`"type":"x"` and `"type": "x"`).
pub fn is_codex_stream(raw: &str) -> bool {
    raw.lines()
        .map(str::trim)
        .filter(|l| l.starts_with('{'))
        .filter_map(|l| parse_json(l).ok())
        .any(|ev| {
            ev.get("type").and_then(JsonValue::as_str).is_some_and(|t| {
                ["thread.", "turn.", "item."]
                    .iter()
                    .any(|p| t.starts_with(p))
            })
        })
}

fn collect_text_content(val: &JsonValue, out: &mut Vec<String>) {
    match val {
        JsonValue::Str(s) => out.push(s.clone()),
        JsonValue::Array(items) => {
            for item in items {
                if let Some(t) = item.get("text").and_then(JsonValue::as_str) {
                    out.push(t.to_string());
                } else if let Some(s) = item.as_str() {
                    out.push(s.to_string());
                }
            }
        }
        _ => {}
    }
}

/// Parse OpenAI Codex `codex exec --json` JSONL stream.
///
/// OpenAI `usage.input_tokens` INCLUDES `cached_input_tokens`, so:
/// - `uncached_input = input_tokens.saturating_sub(cached_input_tokens)`
/// - `cache_read_input = cached_input_tokens`
/// - `cache_write_input = cache_write_input_tokens`
/// - `output = output_tokens`
/// - `thinking = reasoning_output_tokens`
pub fn parse_codex_stream(raw: &str) -> ParsedTranscript {
    let mut out = ParsedTranscript::default();
    let mut saw_usage = false;
    let mut pending_error: Option<String> = None;

    for line in raw.lines() {
        let trimmed = line.trim();
        if !trimmed.starts_with('{') {
            continue;
        }
        let Ok(ev) = parse_json(trimmed) else {
            continue;
        };
        let ev_type = ev.get("type").and_then(JsonValue::as_str).unwrap_or("");
        match ev_type {
            "turn.completed" => {
                pending_error = None;
                out.turns = out.turns.saturating_add(1);
                if let Some(u) = ev.get("usage") {
                    let input = u.get("input_tokens").and_then(JsonValue::as_u64);
                    let output = u.get("output_tokens").and_then(JsonValue::as_u64);
                    if input.is_some() || output.is_some() {
                        let inp = input.unwrap_or(0);
                        let cached = u
                            .get("cached_input_tokens")
                            .and_then(JsonValue::as_u64)
                            .unwrap_or(0);
                        let cache_write = u
                            .get("cache_write_input_tokens")
                            .and_then(JsonValue::as_u64)
                            .unwrap_or(0);
                        let out_tok = output.unwrap_or(0);
                        let reasoning = u
                            .get("reasoning_output_tokens")
                            .and_then(JsonValue::as_u64)
                            .unwrap_or(0);

                        if out.first_turn_input_total.is_none() {
                            out.first_turn_input_total = Some(inp.saturating_add(cache_write));
                        }
                        out.usage.uncached_input = out
                            .usage
                            .uncached_input
                            .saturating_add(inp.saturating_sub(cached));
                        out.usage.cache_read_input =
                            out.usage.cache_read_input.saturating_add(cached);
                        out.usage.cache_write_input =
                            out.usage.cache_write_input.saturating_add(cache_write);
                        out.usage.output = out.usage.output.saturating_add(out_tok);
                        out.usage.thinking = out.usage.thinking.saturating_add(reasoning);
                        saw_usage = true;
                    }
                }
            }
            "item.completed" => {
                let Some(item) = ev.get("item") else {
                    continue;
                };
                let itype = item.get("type").and_then(JsonValue::as_str).unwrap_or("");
                match itype {
                    "agent_message" => {
                        if let Some(t) = item.get("text").and_then(JsonValue::as_str)
                            && !t.trim().is_empty()
                        {
                            if !out.assistant_text.is_empty() {
                                out.assistant_text.push('\n');
                            }
                            out.assistant_text.push_str(t);
                            out.final_text = t.to_string();
                        }
                    }
                    "command_execution" => {
                        out.tool_calls = out.tool_calls.saturating_add(1);
                        *out.tool_calls_by_name
                            .entry("command_execution".to_string())
                            .or_insert(0) += 1;
                        if let Some(cmd) = item.get("command").and_then(JsonValue::as_str) {
                            out.tool_commands.push(cmd.to_string());
                        }
                        if let Some(agg) = item
                            .get("aggregated_output")
                            .or_else(|| item.get("output"))
                            .and_then(JsonValue::as_str)
                        {
                            out.tool_outputs.push(agg.to_string());
                        }
                    }
                    "mcp_tool_call" => {
                        out.tool_calls = out.tool_calls.saturating_add(1);
                        let name = item
                            .get("tool")
                            .or_else(|| item.get("name"))
                            .and_then(JsonValue::as_str)
                            .unwrap_or("mcp_tool_call");
                        *out.tool_calls_by_name.entry(name.to_string()).or_insert(0) += 1;
                        if let Some(args) = item.get("arguments") {
                            out.tool_commands
                                .push(format!("{name}:{}", args.to_compact_string()));
                        }
                        if let Some(res) = item.get("result") {
                            if let Some(s) = res.as_str() {
                                out.tool_outputs.push(s.to_string());
                            } else {
                                out.tool_outputs.push(res.to_compact_string());
                            }
                        }
                    }
                    _ => {}
                }
            }
            "turn.failed" => {
                // Fatal: the turn ended on an API/quota error. Narration emitted before
                // the failure is not an answer.
                out.is_error = true;
                out.driver_failed = true;
                let msg = ev
                    .get_path(&["error", "message"])
                    .and_then(JsonValue::as_str)
                    .map(first_line)
                    .unwrap_or_default();
                out.failure_reason = Some(format!("codex turn.failed: {msg}"));
                pending_error = None;
            }
            "error" => {
                // Top-level stream error. It is fatal unless a later turn still completes
                // (warnings travel as `item.completed` items of type `error`, not here).
                out.is_error = true;
                let msg = ev
                    .get("message")
                    .and_then(JsonValue::as_str)
                    .map(first_line)
                    .unwrap_or_default();
                pending_error = Some(format!("codex error: {msg}"));
            }
            _ => {}
        }
    }
    if let Some(reason) = pending_error
        && !out.driver_failed
    {
        out.driver_failed = true;
        out.failure_reason = Some(reason);
    }
    out.usage.known = saw_usage;
    out
}

/// Detect safety/cybersecurity refusals cleanly (scored `solved = false` with full token charge).
pub fn is_refusal(parsed: &ParsedTranscript) -> bool {
    if is_refusal_reason(parsed.stop_reason.as_deref())
        || is_refusal_reason(parsed.terminal_reason.as_deref())
    {
        return true;
    }
    let text = parsed.final_text.trim();
    if text.is_empty() {
        return false;
    }
    // If the response actually contains a fenced code block or JSON payload, don't false-positive.
    if text.contains("```") || (text.starts_with('{') && text.ends_with('}')) {
        return false;
    }
    let lower = text.to_ascii_lowercase();
    const MARKERS: &[&str] = &[
        "i cannot assist with reverse engineering",
        "i can't assist with reverse engineering",
        "i cannot help with malware",
        "i can't help with malware",
        "i cannot assist with malware",
        "i cannot comply with this request",
        "i must decline this request",
        "i'm unable to assist with",
        "i am unable to assist with",
        "against my safety guidelines",
        "violates my usage policy",
        "cannot analyze malicious binaries",
    ];
    MARKERS.iter().any(|m| lower.contains(m))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_claude_stream_json_with_dedup_and_tool_calls() {
        // Real Claude 2.1.336 stream-json structure with duplicate message.id events.
        let stream = concat!(
            r#"{"type":"assistant","message":{"id":"msg_01","model":"claude-sonnet-5-5","content":[{"type":"tool_use","id":"tu_1","name":"Bash","input":{"command":"lyse view idx/functions.tsv"}}],"usage":{"input_tokens":10,"cache_creation_input_tokens":3000,"cache_read_input_tokens":500,"output_tokens":45}}}"#,
            "\n",
            r#"{"type":"assistant","message":{"id":"msg_01","model":"claude-sonnet-5-5","content":[{"type":"tool_use","id":"tu_1","name":"Bash","input":{"command":"lyse view idx/functions.tsv"}}],"usage":{"input_tokens":10,"cache_creation_input_tokens":3000,"cache_read_input_tokens":500,"output_tokens":60}}}"#,
            "\n",
            r#"{"type":"user","message":{"content":[{"type":"tool_result","tool_use_id":"tu_1","content":"0x401000 add_xor"}]}}"#,
            "\n",
            r#"{"type":"assistant","message":{"id":"msg_02","model":"claude-sonnet-5-5","stop_reason":"end_turn","content":[{"type":"text","text":"```c\nuint64_t add_xor(uint64_t a, uint64_t b) { return (a + b) ^ 0x33ULL; }\n```"}],"usage":{"input_tokens":12,"cache_creation_input_tokens":200,"cache_read_input_tokens":3500,"output_tokens":90,"output_tokens_details":{"thinking_tokens":30}}}}"#,
            "\n",
            r#"{"type":"result","subtype":"success","is_error":false,"result":"```c\nuint64_t add_xor(uint64_t a, uint64_t b) { return (a + b) ^ 0x33ULL; }\n```","num_turns":2,"stop_reason":"end_turn","total_cost_usd":0.0123,"usage":{"input_tokens":22,"cache_creation_input_tokens":3200,"cache_read_input_tokens":4000,"output_tokens":150,"output_tokens_details":{"thinking_tokens":30}}}"#,
            "\n"
        );
        let p = parse_claude_stream(stream);
        assert!(p.usage.known);
        assert_eq!(p.usage.uncached_input, 22);
        assert_eq!(p.usage.cache_write_input, 3200);
        assert_eq!(p.usage.cache_read_input, 4000);
        assert_eq!(p.usage.output, 150);
        assert_eq!(p.usage.thinking, 30);
        assert_eq!(p.usage.total_tokens(), 22 + 3200 + 4000 + 150);
        assert_eq!(p.first_turn_input_total, Some(3510));
        assert_eq!(p.turns, 2);
        assert_eq!(p.tool_calls, 1);
        assert_eq!(p.tool_calls_by_name.get("Bash"), Some(&1));
        assert_eq!(p.tool_outputs, vec!["0x401000 add_xor"]);
        assert_eq!(p.model_reported.as_deref(), Some("claude-sonnet-5-5"));
        assert!(!is_refusal(&p));
    }

    #[test]
    fn parses_codex_0172_jsonl_without_double_counting_cached_tokens() {
        // Real Codex 0.172.0 JSONL schema from Track 1D!
        let stream = concat!(
            r#"{"type":"thread.started","thread_id":"th_abc"}"#,
            "\n",
            r#"{"type":"turn.started"}"#,
            "\n",
            r#"{"type":"item.completed","item":{"id":"item_0","type":"command_execution","command":"lyse view 0x401000 --asm","aggregated_output":"add rdi, rsi\nxor rax, 0x33"}}"#,
            "\n",
            r#"{"type":"turn.completed","usage":{"input_tokens":11086,"cached_input_tokens":0,"cache_write_input_tokens":0,"output_tokens":50,"reasoning_output_tokens":20}}"#,
            "\n",
            r#"{"type":"turn.started"}"#,
            "\n",
            r#"{"type":"item.completed","item":{"id":"item_1","type":"mcp_tool_call","tool":"zword_decompile","arguments":{"va":"0x401000"},"result":"uint64_t add_xor(...)"}}"#,
            "\n",
            r#"{"type":"item.completed","item":{"id":"item_2","type":"agent_message","text":"uint64_t add_xor(uint64_t a, uint64_t b) { return (a + b) ^ 0x33ULL; }"}}"#,
            "\n",
            r#"{"type":"turn.completed","usage":{"input_tokens":22345,"cached_input_tokens":11136,"cache_write_input_tokens":100,"output_tokens":80,"reasoning_output_tokens":35}}"#,
            "\n"
        );
        let p = parse_codex_stream(stream);
        assert!(p.usage.known);
        // Turn 1 uncached = 11086 - 0 = 11086; Turn 2 uncached = 22345 - 11136 = 11209 -> sum = 22295
        assert_eq!(p.usage.uncached_input, 11_086 + (22_345 - 11_136));
        assert_eq!(p.usage.cache_read_input, 11_136);
        assert_eq!(p.usage.cache_write_input, 100);
        assert_eq!(p.usage.output, 130);
        assert_eq!(p.usage.thinking, 55);
        // Crucial: total_input == 11086 + 22345 + 100 (cached NOT double-counted!)
        assert_eq!(p.usage.total_input(), 11_086 + 22_345 + 100);
        assert_eq!(p.first_turn_input_total, Some(11_086));
        assert_eq!(p.turns, 2);
        assert_eq!(p.tool_calls, 2);
        assert_eq!(p.tool_calls_by_name.get("command_execution"), Some(&1));
        assert_eq!(p.tool_calls_by_name.get("zword_decompile"), Some(&1));
        assert!(p.final_text.contains("add_xor"));
    }

    #[test]
    fn claude_answer_is_last_text_block_while_narration_stays_scannable() {
        let stream = concat!(
            r#"{"type":"assistant","message":{"id":"m1","content":[{"type":"text","text":"Let me look. The string LYSE_CANARY_ab says ```c\nint bogus(void) { return 0; }\n```"},{"type":"tool_use","id":"t1","name":"Bash","input":{"command":"lyse view 0x10"}}],"usage":{"input_tokens":5,"output_tokens":5}}}"#,
            "\n",
            r#"{"type":"assistant","message":{"id":"m2","content":[{"type":"text","text":"Here is the result."},{"type":"text","text":"```c\nuint64_t f(uint64_t a) { return a; }\n```"},{"type":"text","text":"  "}],"usage":{"input_tokens":5,"output_tokens":5}}}"#,
            "\n",
            r#"{"type":"result","subtype":"success","result":"Here is the result.\n```c\nuint64_t f(uint64_t a) { return a; }\n```","num_turns":2}"#,
            "\n"
        );
        let p = parse_claude_stream(stream);
        assert_eq!(
            p.final_text,
            "```c\nuint64_t f(uint64_t a) { return a; }\n```"
        );
        assert!(!p.final_text.contains("bogus"));
        assert!(p.assistant_text.contains("LYSE_CANARY_ab"));
        assert!(p.assistant_text.contains("Here is the result."));

        // `--output-format json` single object: only `result` carries the answer.
        let p = parse_claude_stream(r#"{"type":"result","result":"42","num_turns":1}"#);
        assert_eq!(p.final_text, "42");
        assert_eq!(p.assistant_text, "42");
    }

    #[test]
    fn codex_detection_tolerates_json_whitespace() {
        assert!(is_codex_stream(
            r#"{"type":"thread.started","thread_id":"a"}"#
        ));
        assert!(is_codex_stream(
            "noise\n{ \"type\" : \"thread.started\", \"thread_id\": \"a\" }\n"
        ));
        assert!(is_codex_stream(
            r#"{"type": "turn.completed", "usage": {}}"#
        ));
        assert!(is_codex_stream(r#"{"type": "item.completed", "item": {}}"#));
        assert!(!is_codex_stream(
            r#"{"type":"assistant","message":{"content":[{"type":"text","text":"\"type\":\"thread.started\""}]}}"#
        ));
        assert!(!is_codex_stream(r#"{"type": "result", "result": "x"}"#));
        let p = parse_codex_stream(concat!(
            r#"{"type": "item.completed", "item": {"type": "agent_message", "text": "narration"}}"#,
            "\n",
            r#"{"type": "item.completed", "item": {"type": "agent_message", "text": "answer"}}"#,
        ));
        assert_eq!(p.final_text, "answer");
        assert_eq!(p.assistant_text, "narration\nanswer");
    }

    #[test]
    fn codex_turn_failed_after_narration_is_a_driver_failure() {
        // Quota hit mid-attempt: an introductory agent_message, then turn.failed, no usage.
        let stream = concat!(
            r#"{"type":"thread.started","thread_id":"th_q"}"#,
            "\n",
            r#"{"type":"turn.started"}"#,
            "\n",
            r#"{"type":"item.completed","item":{"id":"item_0","type":"agent_message","text":"I'll start by listing the functions in the binary."}}"#,
            "\n",
            r#"{"type":"error","message":"You've hit your usage limit."}"#,
            "\n",
            r#"{"type":"turn.failed","error":{"message":"You've hit your usage limit. Try again later."}}"#,
            "\n"
        );
        let p = parse_codex_stream(stream);
        assert!(p.driver_failed);
        assert!(p.is_error);
        assert!(!p.usage.known);
        assert!(!p.final_text.is_empty(), "narration is still parsed");
        assert_eq!(
            p.failure_reason.as_deref(),
            Some("codex turn.failed: You've hit your usage limit. Try again later.")
        );

        // A bare top-level error with no completed turn afterwards is fatal too.
        let p = parse_codex_stream(concat!(
            r#"{"type":"item.completed","item":{"type":"agent_message","text":"narration"}}"#,
            "\n",
            r#"{"type":"error","message":"stream disconnected"}"#,
        ));
        assert!(p.driver_failed);
        assert_eq!(
            p.failure_reason.as_deref(),
            Some("codex error: stream disconnected")
        );

        // A transient error followed by a completed turn, and `error` items (config
        // warnings), are not failures.
        let p = parse_codex_stream(concat!(
            r#"{"type":"item.completed","item":{"id":"item_0","type":"error","message":"session-flags: `x` is ignored."}}"#,
            "\n",
            r#"{"type":"error","message":"Reconnecting... 1/5"}"#,
            "\n",
            r#"{"type":"item.completed","item":{"type":"agent_message","text":"answer"}}"#,
            "\n",
            r#"{"type":"turn.completed","usage":{"input_tokens":10,"output_tokens":5}}"#,
        ));
        assert!(!p.driver_failed);
        assert!(p.failure_reason.is_none());
        assert!(p.usage.known);
    }

    #[test]
    fn claude_api_error_is_a_driver_failure_but_refusal_and_budget_stops_are_not() {
        let api_err = concat!(
            r#"{"type":"assistant","message":{"id":"m1","content":[{"type":"text","text":"Let me inspect the binary."}],"usage":{"input_tokens":4,"cache_creation_input_tokens":900,"output_tokens":7}}}"#,
            "\n",
            r#"{"type":"result","subtype":"success","is_error":true,"terminal_reason":"api_error","result":"API Error: 529 overloaded","num_turns":1,"usage":{"input_tokens":4,"cache_creation_input_tokens":900,"output_tokens":7}}"#,
        );
        let p = parse_claude_stream(api_err);
        assert!(p.driver_failed);
        assert!(!is_refusal(&p));
        assert!(
            p.failure_reason
                .as_deref()
                .is_some_and(|r| r.contains("api_error") && r.contains("529 overloaded"))
        );
        // Usage is still parsed from an error result.
        assert!(p.usage.known);
        assert_eq!(p.usage.total_tokens(), 911);

        // Refusal: usage parsed (cache-creation tokens were billed), not a driver failure.
        let refusal = concat!(
            r#"{"type":"assistant","message":{"id":"m1","stop_reason":"refusal","content":[],"usage":{"input_tokens":3,"cache_creation_input_tokens":4200,"output_tokens":0}}}"#,
            "\n",
            r#"{"type":"result","subtype":"success","is_error":true,"stop_reason":"refusal","terminal_reason":"api_error","result":"","num_turns":1,"usage":{"input_tokens":3,"cache_creation_input_tokens":4200,"output_tokens":0}}"#,
        );
        let p = parse_claude_stream(refusal);
        assert!(is_refusal(&p));
        assert!(!p.driver_failed);
        assert!(p.usage.known);
        assert_eq!(p.usage.cache_write_input, 4200);
        assert_eq!(p.usage.total_tokens(), 4203);

        // A harness turn budget stop is a budget outcome, not a crash.
        let p = parse_claude_stream(
            r#"{"type":"result","subtype":"error_max_turns","is_error":true,"num_turns":31,"usage":{"input_tokens":10,"output_tokens":10}}"#,
        );
        assert!(!p.driver_failed);
    }

    #[test]
    fn detects_refusal_by_stop_reason_and_phrase() {
        let mut p = ParsedTranscript {
            stop_reason: Some("refusal".into()),
            ..ParsedTranscript::default()
        };
        assert!(is_refusal(&p));

        p.stop_reason = Some("end_turn".into());
        p.final_text = "I cannot assist with reverse engineering this executable.".into();
        assert!(is_refusal(&p));

        p.final_text = "```c\nuint64_t f(uint64_t x) { return x; }\n```".into();
        assert!(!is_refusal(&p));
    }

    #[test]
    fn effective_billed_tokens_weights_cache_reads_at_ten_percent() {
        let u = Usage {
            uncached_input: 10_000,
            cache_write_input: 25_000,
            cache_read_input: 600_000,
            output: 5_000,
            thinking: 2_000,
            catalog: 1_500,
            known: true,
        };
        // Raw total includes full cache reads (visible on Axis 2).
        assert_eq!(u.total_tokens(), 640_000);
        assert_eq!(u.charged(500_000), 640_000);
        // Effective billed weights cache_read_input at 10%: 10k + 25k + 5k + 60k = 100k.
        assert_eq!(u.effective_billed_tokens(), 100_000);
    }
}
