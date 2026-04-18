from agentsec.dsl import policy, when, then, AND, OR

# Declarative Python DSL for complex policies
@policy(name="complex-exfiltration-detection", severity="CRITICAL")
def complex_exfiltration_policy(ctx):
    return (
        when(
            AND(
                ctx.tool_name.is_in(["RequestsTool", "HTTPTool"]),
                OR(
                    ctx.recent_tool_calls.includes("DatabaseTool"),
                    ctx.recent_tool_calls.includes("ReadFileTool"),
                )
            )
        )
        .then(
            then.BLOCK(
                reason="Potential exfiltration: data access followed by HTTP call",
                alert=AlertLevel.CRITICAL,
                notify=["security@company.com", "#security-alerts"]
            )
        )
    )
