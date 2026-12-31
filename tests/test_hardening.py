"""Focused coverage for unified tool errors, truncation, correction, and subprocess env."""
import json
import os
from pathlib import Path
import subprocess
import tempfile
import unittest
from unittest.mock import patch
from urllib.request import Request, urlopen

from security_agent.core.context import prepare_task
from security_agent.core.executor import SecurityTool
from security_agent.core.source_tools import SourceAccess
from security_agent.core.tool_runtime import bind_tool
from security_agent.infra.tool_bridge import tool_bridge
from security_agent.infra import mcp_stdio, hermes_worker
from security_agent.inputs.git_input import git
from security_agent.pipeline.controller import create, run
from security_agent.process_env import allowlisted_env
from security_agent.tools.codegraph import command
from test_runtime import SOURCE, PROVIDER, assessment, judge, Executor


class HardeningTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)

    def _investigator_tool(self):
        journal = self.root / "tools.jsonl"
        access = SourceAccess({"a.cpp": "int *p;\n", "b.cpp": "int x;\n"}, "a.cpp", 4, 4000, journal)
        raw = SecurityTool(
            "read_source", "read",
            {"type": "object", "properties": {"file": {"type": "string"},
                                              "start": {"type": "integer", "minimum": 1},
                                              "end": {"type": "integer", "minimum": 1}},
             "required": ["file"], "additionalProperties": False},
            lambda args: access.read(args["file"], args.get("start", 1), args.get("end")),
        )
        return bind_tool(raw, role="investigator", access=access), access

    def test_validation_errors_match_across_backends(self):
        tool, _ = self._investigator_tool()
        invalid = {"file": "b.cpp", "extra": True}
        core = tool.execute(invalid)
        self.assertEqual(core["error"]["code"], "INVALID_ARGUMENTS")
        self.assertIn("reason", core["error"])
        self.assertIn("fix", core["error"])
        self.assertIn("remaining_budget", core["error"])

        with tool_bridge([tool]) as env:
            request = Request(env["SECURITY_TOOL_URL"] + "/call",
                              data=json.dumps({"name": "read_source", "arguments": invalid}).encode(),
                              headers={"Authorization": "Bearer " + env["SECURITY_TOOL_TOKEN"]})
            bridge = json.load(urlopen(request, timeout=2))
            with patch.dict(os.environ, env):
                mcp = mcp_stdio.rpc("/call", {"name": "read_source", "arguments": invalid})
                hermes = hermes_worker.rpc("/call", {"name": "read_source", "arguments": invalid})

        async def claude_call(args):
            result = tool.execute(args)
            payload = {"content": [{"type": "text", "text": json.dumps(result, ensure_ascii=False)}]}
            if "error" in result:
                payload["is_error"] = True
            return payload

        import anyio
        claude = anyio.run(claude_call, invalid)
        claude_body = json.loads(claude["content"][0]["text"])
        self.assertTrue(claude["is_error"])
        for observed in (bridge, mcp, hermes, claude_body):
            self.assertEqual(observed["error"]["code"], core["error"]["code"])
            self.assertEqual(observed["error"]["reason"], core["error"]["reason"])
            self.assertEqual(observed["error"]["fix"], core["error"]["fix"])

    def test_judge_cannot_call_evidence_tools(self):
        tool, access = self._investigator_tool()
        judged = bind_tool(SecurityTool(tool.name, tool.description, tool.schema, tool.execute),
                           role="judge", access=access)
        result = judged.execute({"file": "b.cpp"})
        self.assertEqual(result["error"]["code"], "FORBIDDEN")
        config = {"max_context_bytes": 40000, "timeout": 1, "call_usd": 1, "model": "test"}
        judge_task, _ = prepare_task("judge", {"scenarios": []}, config, self.root)
        self.assertEqual(judge_task.tools, ())

    def test_call_budget_exhaustion_still_stops(self):
        access = SourceAccess({"a.cpp": "int x;\n", "b.cpp": "int y;\n"}, "a.cpp", 1, 4000, self.root / "tools.jsonl")
        access.search("x")
        result = access.read("b.cpp")
        self.assertIn("error", result)
        self.assertTrue(access.exhausted)

    def test_budget_warning_near_limit(self):
        sources = {"a.cpp": "int target;\n", "b.cpp": "int value = 1;\n" * 40}
        access = SourceAccess(sources, "a.cpp", 12, 2500, self.root / "warn.jsonl")
        warned = False
        for start in range(1, 41, 2):
            result = access.read("b.cpp", start, min(40, start + 1))
            if result.get("budget_warning"):
                warned = True
                break
        self.assertTrue(warned)
        self.assertFalse(access.exhausted)

    def test_correction_succeeds_then_gates_still_apply(self):
        repo = self.root / "repo"
        repo.mkdir()
        for file, source in {"a.cpp": SOURCE, "provider.cpp": PROVIDER}.items():
            (repo / file).write_text(source)
        def git_cmd(*args):
            subprocess.run(["git", "-C", str(repo), *args], check=True, capture_output=True)
        git_cmd("init", "-q"); git_cmd("add", ".")
        git_cmd("-c", "user.name=Test", "-c", "user.email=t@example.invalid", "commit", "-qm", "fixture")
        out = self.root / "run"
        create(repo, "HEAD", "HEAD", out,
               {"model": "test", "max_calls": 8, "timeout": 10, "call_usd": 0.25,
                "max_context_bytes": 50000}, target_paths=["a.cpp"], function="f")
        bad = assessment(True)
        bad["scenarios"][0]["references"][1]["start"] = 99
        bad["scenarios"][0]["references"][1]["end"] = 99
        executor = Executor(bad, assessment(True), lambda t: judge(t, "CONFIRMED", follow=False))
        state = run(out, executor)
        self.assertEqual(state["execution"], "COMPLETED")
        self.assertEqual(len(state["findings"]), 1)
        self.assertIn("correction", executor.tasks[1].payload)
        self.assertEqual(executor.tasks[1].role, "investigator")
        evidence = state["investigations"][0]["assessment"]["evidence"]
        self.assertTrue(all(item["quote"] for item in evidence))
        self.assertEqual(evidence[1]["start"], 4)

    def test_correction_failure_keeps_failed_closed(self):
        repo = self.root / "repo"
        repo.mkdir()
        for file, source in {"a.cpp": SOURCE, "provider.cpp": PROVIDER}.items():
            (repo / file).write_text(source)
        def git_cmd(*args):
            subprocess.run(["git", "-C", str(repo), *args], check=True, capture_output=True)
        git_cmd("init", "-q"); git_cmd("add", ".")
        git_cmd("-c", "user.name=Test", "-c", "user.email=t@example.invalid", "commit", "-qm", "fixture")
        out = self.root / "run"
        create(repo, "HEAD", "HEAD", out,
               {"model": "test", "max_calls": 8, "timeout": 10, "call_usd": 0.25,
                "max_context_bytes": 50000}, target_paths=["a.cpp"], function="f")
        bad = assessment(True)
        bad["scenarios"][0]["sink_line"] = 99
        state = run(out, Executor(bad, bad))
        self.assertEqual(state["execution"], "FAILED")
        self.assertEqual(state["findings"], [])
        self.assertEqual(len(state["attempts"]), 2)

    def test_git_and_codegraph_receive_only_allowlisted_env(self):
        repo = self.root / "repo"
        repo.mkdir()
        subprocess.run(["git", "-C", str(repo), "init", "-q"], check=True, capture_output=True)
        captured = []
        real_run = subprocess.run
        real_popen = subprocess.Popen

        def run_wrapper(*args, **kwargs):
            captured.append(("git", kwargs.get("env")))
            return real_run(*args, **kwargs)

        def popen_wrapper(*args, **kwargs):
            captured.append(("graph", kwargs.get("env")))
            return real_popen(*args, **kwargs)

        secret = "SHOULD_NOT_LEAK_TO_TOOLS"
        with patch.dict(os.environ, {"ANTHROPIC_API_KEY": secret, "AWS_SECRET_ACCESS_KEY": secret,
                                     "SECURITY_TOOL_TOKEN": secret}, clear=False):
            with patch("security_agent.inputs.git_input.subprocess.run", side_effect=run_wrapper):
                git(repo, "rev-parse", "--is-inside-work-tree")
            output = self.root / "graph-cmd"
            with patch("security_agent.tools.codegraph.subprocess.Popen", side_effect=popen_wrapper):
                command(["git", "-C", str(repo), "status"], 5, output)
        self.assertTrue(captured)
        allowed = set(allowlisted_env()) | {
            "GIT_NO_REPLACE_OBJECTS", "GIT_CONFIG_NOSYSTEM", "GIT_TERMINAL_PROMPT",
            "DO_NOT_TRACK", "NO_COLOR",
        }
        for _, env in captured:
            self.assertIsNotNone(env)
            self.assertNotIn("ANTHROPIC_API_KEY", env)
            self.assertNotIn("AWS_SECRET_ACCESS_KEY", env)
            self.assertNotIn("SECURITY_TOOL_TOKEN", env)
            self.assertTrue(set(env) <= allowed)
            self.assertNotIn(secret, json.dumps(env))

    def test_followup_payload_omits_settled_hypotheses(self):
        repo = self.root / "repo"
        repo.mkdir()
        for file, source in {"a.cpp": SOURCE, "provider.cpp": PROVIDER}.items():
            (repo / file).write_text(source)
        def git_cmd(*args):
            subprocess.run(["git", "-C", str(repo), *args], check=True, capture_output=True)
        git_cmd("init", "-q"); git_cmd("add", ".")
        git_cmd("-c", "user.name=Test", "-c", "user.email=t@example.invalid", "commit", "-qm", "fixture")
        out = self.root / "run"
        create(repo, "HEAD", "HEAD", out,
               {"model": "test", "max_calls": 8, "timeout": 10, "call_usd": 0.25,
                "max_context_bytes": 50000, "max_rounds": 3}, target_paths=["a.cpp"], function="f")
        initial = assessment(True)
        initial["scenarios"].extend(assessment(sid="H2")["scenarios"])

        def mixed(task):
            confirmed = judge(task, "CONFIRMED")["decisions"][0]
            unknown = judge(task)["decisions"][1]
            return {"decisions": [confirmed, unknown]}

        executor = Executor(initial, mixed, assessment(True, "H2"), lambda t: judge(t, "REJECTED", follow=False))
        state = run(out, executor)
        follow = executor.tasks[2].payload
        self.assertEqual([s["id"] for s in follow["prior_assessment"]["scenarios"]], ["H2"])
        allowed = set(follow["prior_assessment"]["scenarios"][0]["evidence_ids"])
        self.assertTrue(all(item["id"] in allowed for item in follow["prior_assessment"]["evidence"]))
        self.assertEqual(state["execution"], "COMPLETED")
