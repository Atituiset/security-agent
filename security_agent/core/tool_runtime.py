"""Unified tool invocation: schema, role, structured errors, remaining budget."""
from .contracts import ContractError, validate
from .executor import SecurityTool

EVIDENCE_ROLES = frozenset({"investigator"})


def remaining_budget(access):
    if access is None:
        return {"tool_calls": 0, "source_bytes": 0}
    return {
        "tool_calls": max(0, access.max_calls - access.calls),
        "source_bytes": max(0, access.max_bytes - access.bytes),
    }


def tool_error(code, reason, fix, access=None):
    return {
        "error": {
            "code": code,
            "reason": reason,
            "fix": fix,
            "remaining_budget": remaining_budget(access),
        }
    }


def is_tool_error(result):
    return isinstance(result, dict) and "error" in result


def normalize_result(result, access=None):
    """Keep a stable model-readable shape even when a tool still returns a string error."""
    if not isinstance(result, dict):
        return tool_error("TOOL_FAILED", "tool returned a non-object result",
                          "Retry the same tool with schema-valid arguments.", access)
    error = result.get("error")
    if isinstance(error, str):
        code = "BUDGET_EXHAUSTED" if "budget exhausted" in error else "TOOL_ERROR"
        fix = ("Stop gathering new facts; the investigation budget is exhausted."
               if code == "BUDGET_EXHAUSTED" else
               "Adjust the arguments using the reason and retry with a narrower request.")
        normalized = tool_error(code, error, fix, access)
        extra = {k: v for k, v in result.items() if k != "error"}
        return {**normalized, **extra} if extra else normalized
    if isinstance(error, dict):
        error.setdefault("remaining_budget", remaining_budget(access))
        error.setdefault("code", "TOOL_ERROR")
        error.setdefault("reason", "tool error")
        error.setdefault("fix", "Adjust the arguments using the reason and retry.")
        result = {**result, "error": error}
    return result


def bind_tool(tool, *, role, access=None):
    """Every backend must execute tools through this Core wrapper."""

    def execute(args):
        if role not in EVIDENCE_ROLES:
            return tool_error(
                "FORBIDDEN",
                "Judge cannot call evidence-gathering tools",
                "Return a verdict from the supplied evidence packet only.",
                access,
            )
        if not isinstance(args, dict):
            return tool_error(
                "INVALID_ARGUMENTS",
                "arguments must be an object",
                "Resubmit a JSON object that matches the tool schema.",
                access,
            )
        try:
            validate(args, tool.schema)
        except ContractError as exc:
            return tool_error(
                "INVALID_ARGUMENTS",
                str(exc),
                "Resubmit arguments that match the tool schema exactly.",
                access,
            )
        try:
            result = tool.execute(args)
        except ContractError as exc:
            return tool_error(
                "INVALID_ARGUMENTS",
                str(exc),
                "Resubmit arguments that match the tool schema exactly.",
                access,
            )
        except Exception as exc:
            return tool_error(
                "TOOL_FAILED",
                f"{type(exc).__name__}: {exc}",
                "Retry with a narrower request or a different allowed tool.",
                access,
            )
        return normalize_result(result, access)

    return SecurityTool(tool.name, tool.description, tool.schema, execute)


def bind_tools(tools, *, role, access=None):
    return tuple(bind_tool(tool, role=role, access=access) for tool in tools)
