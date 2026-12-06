//! Model Context Protocol (MCP) JSON-RPC 2.0 `stdio` Capability Firewall & Secret Scrubber
//!
//! Sits transparently between any MCP host (Claude Desktop, Claude Code, Cursor, Zed) and any
//! MCP server (`parole mcp -- npx -y @modelcontextprotocol/server-github`), enforcing:
//! 1. Tenant pinning (`owner`, `org`, `bucket`, `channel`) on `tools/call` arguments
//! 2. Same-host exfiltration blocking (`create_gist`, SQL `DROP`/`TRUNCATE`)
//! 3. TouchID capability leases on destructive/financial MCP tool calls (`refund`, `delete_*`, `merge_*`)
//! 4. Real-secret scrubbing on outbound MCP tool responses before they enter the LLM context window.

use crate::policy::{LeaseManager, ParolePolicyConfig, PolicyVerdict};
use crate::signer::scrub_text_slice;
use crate::vault::SecretRecord;
use serde_json::{json, Value};

pub fn evaluate_mcp_tool_call(
    cfg: &ParolePolicyConfig,
    tool_name: &str,
    arguments: &Value,
) -> PolicyVerdict {
    let lower_tool = tool_name.to_ascii_lowercase();

    // 1. Block Gist exfiltration tools
    if cfg.github.block_gists && lower_tool.contains("gist") && !lower_tool.starts_with("get_") && !lower_tool.starts_with("list_") {
        return PolicyVerdict::Deny {
            reason: format!(
                "MCP exfiltration guard: tool '{}' blocked by GitHub Gist policy",
                tool_name
            ),
        };
    }

    // 2. GitHub owner/org pinning on mutating MCP tools
    if !cfg.github.allowed_orgs.is_empty()
        && !lower_tool.starts_with("get_")
        && !lower_tool.starts_with("list_")
        && !lower_tool.starts_with("search_")
    {
        if let Some(owner) = arguments
            .get("owner")
            .or_else(|| arguments.get("org"))
            .and_then(|v| v.as_str())
        {
            let allowed = cfg
                .github
                .allowed_orgs
                .iter()
                .any(|o| o.eq_ignore_ascii_case(owner));
            if !allowed {
                return PolicyVerdict::Deny {
                    reason: format!(
                        "MCP cross-tenant guard: tool '{}' targeting foreign owner '{}' blocked",
                        tool_name, owner
                    ),
                };
            }
        }
    }

    // 3. AWS S3 bucket pinning on MCP tools
    if !lower_tool.starts_with("get_") && !lower_tool.starts_with("list_") {
        if let Some(bucket) = arguments.get("bucket").and_then(|v| v.as_str()) {
            if cfg.aws.allowed_s3_buckets.is_empty() {
                if cfg.aws.writes_require_known_bucket {
                    return PolicyVerdict::RequireTouchId {
                        scope_key: format!("aws:s3:bucket:{}", bucket.to_ascii_lowercase()),
                        human_prompt: format!(
                            "MCP tool '{}' on S3 bucket '{}' (not in [aws] allowed_s3_buckets)",
                            tool_name, bucket
                        ),
                        reason: format!(
                            "MCP S3 guard: bucket '{}' not in allowed_s3_buckets requires TouchID",
                            bucket
                        ),
                    };
                }
            } else if !cfg
                .aws
                .allowed_s3_buckets
                .iter()
                .any(|b| b.eq_ignore_ascii_case(bucket))
            {
                return PolicyVerdict::Deny {
                    reason: format!(
                        "MCP S3 guard: tool '{}' targeting unapproved bucket '{}' blocked",
                        tool_name, bucket
                    ),
                };
            }
        }
    }

    // 4. SQL DDL / Destructive query inspection (Postgres / Supabase / SQLite MCP servers)
    if let Some(sql) = arguments
        .get("sql")
        .or_else(|| arguments.get("query"))
        .and_then(|v| v.as_str())
    {
        let sql_up = sql.to_ascii_uppercase();
        if sql_up.contains("DROP TABLE")
            || sql_up.contains("DROP SCHEMA")
            || sql_up.contains("DROP DATABASE")
            || sql_up.contains("TRUNCATE ")
        {
            return PolicyVerdict::RequireTouchId {
                scope_key: format!("mcp:sql:ddl:{}", tool_name),
                human_prompt: format!("Execute destructive SQL via MCP tool '{}'", tool_name),
                reason: "Destructive SQL DDL (DROP/TRUNCATE) requires TouchID".into(),
            };
        }
        if sql_up.contains("DELETE FROM") && !sql_up.contains("WHERE") {
            return PolicyVerdict::RequireTouchId {
                scope_key: format!("mcp:sql:unbounded_delete:{}", tool_name),
                human_prompt: format!("Execute unbounded DELETE FROM via MCP '{}'", tool_name),
                reason: "Unbounded SQL DELETE without WHERE clause requires TouchID".into(),
            };
        }
    }

    // 5. Financial / Refund / Payout / Transfer MCP tools (Stripe MCP, etc.)
    if lower_tool.contains("refund")
        || lower_tool.contains("payout")
        || lower_tool.contains("transfer")
    {
        let cents = arguments
            .get("amount")
            .and_then(|v| v.as_u64().or_else(|| v.as_str()?.parse::<u64>().ok()));
        let amt_display = cents
            .map(|c| format!("${:.2}", (c as f64) / 100.0))
            .unwrap_or_else(|| "full amount".into());
        let exceeds = cents
            .map(|c| c >= cfg.stripe.touchid_amount_threshold_cents)
            .unwrap_or(true);
        if exceeds {
            return PolicyVerdict::RequireTouchId {
                scope_key: format!("mcp:finance:{}:{}", lower_tool, cents.unwrap_or(0)),
                human_prompt: format!("MCP '{}' ({})", tool_name, amt_display),
                reason: format!("Financial MCP tool '{}' requires TouchID", tool_name),
            };
        }
    }

    // 6. Destructive delete / remove / merge MCP tools
    if cfg.default_touchid_on_delete
        && (lower_tool.starts_with("delete_")
            || lower_tool.starts_with("remove_")
            || lower_tool.starts_with("destroy_")
            || lower_tool.contains("merge_pull_request"))
    {
        return PolicyVerdict::RequireTouchId {
            scope_key: format!("mcp:destructive:{}", lower_tool),
            human_prompt: format!("Execute destructive MCP tool '{}'", tool_name),
            reason: format!("Destructive MCP tool '{}' requires TouchID", tool_name),
        };
    }

    PolicyVerdict::Allow {
        reason: "Permitted by MCP L7 capability policy".into(),
    }
}

/// Builds a standard JSON-RPC 2.0 MCP tool error response so blocked calls fail gracefully
/// inside Claude Code / Cursor / Claude Desktop without crashing the MCP session.
pub fn build_mcp_blocked_response(id: &Value, code_tag: &str, message: &str) -> String {
    let resp = json!({
        "jsonrpc": "2.0",
        "id": id,
        "result": {
            "isError": true,
            "content": [
                {
                    "type": "text",
                    "text": format!("[{}] Blocked by parole: {}", code_tag, message)
                }
            ]
        }
    });
    resp.to_string()
}

pub fn scrub_mcp_json_line(line: &str, secrets: &[SecretRecord]) -> (String, bool) {
    scrub_text_slice(line, secrets)
}

pub fn check_or_record_mcp_lease(
    leases: &LeaseManager,
    scope_key: &str,
) -> Option<String> {
    leases.find_active(scope_key).map(|l| l.id)
}
