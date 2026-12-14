"""Manual CLI additions stay literal, validated, and identical in preview/run paths."""

import asyncio
from dataclasses import replace
from pathlib import Path
import shutil
import subprocess
import sys
from tempfile import TemporaryDirectory
import unittest

from nullbound_execution import AdapterRegistry, ExecutionError, ExecutionManager, ProxyConfig, RunRequest, RunState, RunStore
from nullbound_execution.arguments import parse_additional_arguments, prepare_request
from nullbound_scope import ExecutionContext, Target, TargetSelection
from nullbound_evidence import EvidenceStore, ProjectRunIngestor
from nullbound_projects import ProjectStore
from recon_modules import ModuleDefinition, load_default_catalog
from tests.test_execution import PythonTestAdapter, request_for


def request(module_id, arguments=(), options=()):
    module = load_default_catalog().get(module_id)
    return RunRequest(
        module, module.default_profile,
        ExecutionContext(TargetSelection.direct((Target.parse("https://example.com/"),))),
        options=options, additional_arguments=arguments,
    )


class AdditionalArgumentTests(unittest.TestCase):
    def test_profile_wordlists_and_limits_use_the_same_validation_as_manual_arguments(self):
        with TemporaryDirectory() as root:
            words = (Path(root) / "word list.txt").resolve()
            words.write_text("synthetic\n")
            manager = ExecutionManager(store=RunStore(Path(root) / "runs"))
            for module_id, profile_args, executable in (
                ("07", ("-w", str(words), "-recursion-depth", "3"), "ffuf"),
                ("10", ("--password-file", str(words), "--username", "alice", "--threads", "3"), sys.executable),
            ):
                original = request(module_id)
                original = replace(original, profile=replace(
                    original.profile, arguments=(*original.profile.arguments, *profile_args),
                ))
                prepared = prepare_request(original)
                self.assertEqual(prepare_request(prepared), prepared)
                command = manager.preview_command(original, executable)
                self.assertEqual(command.arguments[-len(profile_args):], profile_args)
                self.assertEqual(command.arguments.count(profile_args[0]), 1)
                if module_id == "10":
                    self.assertEqual(dict(prepared.options)["identity"], "alice")
                    self.assertEqual(dict(prepared.options)["password_file"], str(words))
                invalid = replace(original, profile=replace(original.profile, arguments=(
                    *original.profile.arguments, "--threads" if module_id == "10" else "-recursion-depth", "99",
                )))
                with self.assertRaises(ExecutionError):
                    manager.preview_command(invalid, executable)

    def test_quotes_windows_paths_equals_and_shell_characters_remain_literal(self):
        self.assertEqual(parse_additional_arguments(
            '-w "C:\\Lists Here\\common.txt" --header="Cookie: a=b" -name \'$(echo literal); #value\''
        ), ("-w", "C:\\Lists Here\\common.txt", "--header=Cookie: a=b", "-name", "$(echo literal); #value"))
        for text in ('"unclosed', '-H "line\nbreak"', "-x bad\0value"):
            with self.subTest(text=text), self.assertRaises(ExecutionError):
                parse_additional_arguments(text)

    def test_additions_are_last_after_artifact_and_proxy_arguments(self):
        with TemporaryDirectory() as root:
            manager = ExecutionManager(store=RunStore(Path(root)))
            original = replace(request("04", ("-H", "X-Test: literal value")), proxy=ProxyConfig("http", "127.0.0.1", 8080))
            command = manager.preview_command(original, "httpx")
        self.assertEqual(command.arguments[-2:], ("-H", "X-Test: literal value"))
        self.assertLess(command.arguments.index("-o"), command.arguments.index("-proxy"))
        self.assertLess(command.arguments.index("-proxy"), command.arguments.index("-H"))

    def test_managed_targets_outputs_and_proxy_flags_cannot_be_overridden(self):
        for module_id, arguments in (
            ("04", ("--target=outside.example",)), ("04", ("-o", "/tmp/elsewhere")),
            ("04", ("-proxy", "http://elsewhere:8080")),
            ("03", ("-oXelsewhere.xml",)), ("08", ("-jle=elsewhere.jsonl",)),
            ("09", ("--output-dir=elsewhere",)), ("07", ("-of=html",)),
        ):
            with self.subTest(module=module_id, args=arguments), self.assertRaises(ExecutionError):
                prepare_request(request(module_id, arguments))

    def test_ffuf_manual_wordlist_is_validated_once_and_appended_last(self):
        with TemporaryDirectory() as root:
            words = (Path(root) / "word list.txt").resolve()
            words.write_text("admin\n")
            manager = ExecutionManager(store=RunStore(Path(root) / "runs"))
            original = request("07", ("-w", str(words), "-recursion-depth", "3"))
            command = manager.preview_command(original, "ffuf")
            self.assertEqual(command.arguments[-4:], original.additional_arguments)
            self.assertEqual(command.arguments.count("-w"), 1)
            self.assertEqual(dict(prepare_request(original).options)["wordlist"], str(words))
            with self.assertRaises(ExecutionError):
                manager.preview_command(request("07", ("-w", str(words), "-recursion-depth", "11")), "ffuf")

    def test_password_wordlist_identity_and_limits_keep_validation_and_metadata(self):
        with TemporaryDirectory() as root:
            words = (Path(root) / "passwords.txt").resolve()
            words.write_text("synthetic\n")
            manager = ExecutionManager(store=RunStore(Path(root) / "runs"))
            original = request("10", ("--password-file", str(words), "--username", "alice", "-t", "3"))
            prepared = prepare_request(original)
            self.assertEqual(dict(prepared.options)["identity"], "alice")
            self.assertEqual(dict(prepared.options)["password_file"], str(words))
            command = manager.preview_command(original, sys.executable)
            self.assertEqual(command.arguments[-6:], original.additional_arguments)
            self.assertNotIn("-p", command.arguments)
            self.assertNotIn("--threads", command.arguments)
            with self.assertRaises(ExecutionError):
                manager.preview_command(replace(original, additional_arguments=(*original.additional_arguments, "-t", "21")), sys.executable)

    def test_relative_wordlists_are_resolved_before_run_working_directory_changes(self):
        original = request("07", ("-w=lists/common.txt",))
        prepared = prepare_request(original)
        expected = str(Path("lists/common.txt").resolve())
        self.assertEqual(prepared.additional_arguments, ("-w=" + expected,))
        self.assertEqual(dict(prepared.options)["wordlist"], expected)
        repeated = prepare_request(request("07", ("-w", "first.txt", "-w", "second.txt")))
        self.assertEqual(repeated.additional_arguments, (
            "-w", str(Path("first.txt").resolve()), "-w", str(Path("second.txt").resolve()),
        ))


class AdditionalArgumentExecutionTests(unittest.IsolatedAsyncioTestCase):
    async def test_manual_password_options_still_index_console_evidence(self):
        with TemporaryDirectory() as root:
            root = Path(root)
            words = (root / "words.txt").resolve()
            words.write_text("synthetic-value\n")
            tool = root / "fixture_tool.py"
            tool.write_text(
                "import sys\n"
                "if '-h' in sys.argv:\n"
                "    print('--password-file'); sys.exit(0)\n"
                "print('[+] Candidate: status=200 length=20 password=synthetic-value', flush=True)\n",
                encoding="utf-8",
            )
            project = ProjectStore(root / "projects").create_project("Fixture")
            mapping = load_default_catalog().get("10").to_mapping()
            mapping["path"] = str(tool)
            module = ModuleDefinition.from_mapping(mapping)
            original = RunRequest(
                module, module.default_profile,
                ExecutionContext(TargetSelection.direct((Target.parse("https://example.com/login"),)), project.id, project.name),
                additional_arguments=("-p", str(words), "--username", "alice"),
            )
            manager = ExecutionManager(store=RunStore(root / "runs"), post_run_processor=ProjectRunIngestor())
            started = await manager.start(original, project.path)
            finished = await manager.wait(started.id)
            self.assertEqual(finished.state, RunState.COMPLETED)
            self.assertEqual(finished.evidence_state, "indexed")
            self.assertEqual(dict(finished.options)["identity"], "alice")
            finding = EvidenceStore(project.path).list_findings()[0]
            self.assertEqual(finding.metadata["password"], "synthetic-value")
            self.assertEqual(finding.metadata["wordlist_line"], 1)
            self.assertIn("password=synthetic-value", (finished.run_path / "console.log").read_text())

    async def test_real_process_gets_literal_arguments_and_still_collects_artifacts(self):
        with TemporaryDirectory() as root:
            manager = ExecutionManager(store=RunStore(Path(root)), adapters=AdapterRegistry((PythonTestAdapter(),)))
            original = request_for("import sys; from pathlib import Path; print(repr(sys.argv[1:])); Path('artifacts/result.txt').write_text('proof')")
            additions = ("--marker", "value with spaces; $(not-a-shell)")
            original = replace(original, additional_arguments=additions)
            preview = manager.preview_command(original, sys.executable)
            started = await manager.start(original)
            finished = await manager.wait(started.id)
            self.assertEqual(finished.state, RunState.COMPLETED)
            self.assertEqual(preview.arguments, finished.arguments)
            self.assertEqual(finished.arguments[-2:], additions)
            self.assertIn("value with spaces; $(not-a-shell)", (finished.run_path / "console.log").read_text())
            self.assertEqual(finished.artifacts[0].path, "artifacts/result.txt")


class InspectorResizeTests(unittest.TestCase):
    def test_drag_keyboard_bounds_and_reset_without_server_callbacks(self):
        node = shutil.which("node")
        if not node:
            self.skipTest("Node is unavailable for the client-side resize regression")
        script = Path(__file__).parents[1] / "app_gui.js"
        harness = r'''
const assert = require('node:assert/strict');
const listeners = {}, properties = {}, attributes = {};
const shell = {clientWidth:1440, classList:{add(){},remove(){}},
  style:{setProperty(k,v){properties[k]=v},removeProperty(k){delete properties[k]}},
  querySelector(selector){return {getBoundingClientRect(){return {width:selector==='.rail'?208:parseFloat(properties['--inspector-width']||350)}}}}};
const handle = {closest(selector){
  assert.equal(selector,'.app-shell:not(.inspector-collapsed):not(.nyi-mode)');
  return shell;
},setAttribute(k,v){attributes[k]=v},setPointerCapture(){},hasPointerCapture(){return false}};
const target = {closest(){return handle}};
global.window = {innerWidth:1440};
global.document = {addEventListener(name,fn){listeners[name]=fn}};
global.requestAnimationFrame = fn => {fn(); return 1};
global.cancelAnimationFrame = () => {};
require(process.argv[1]);
function send(name, data={}) { listeners[name]({target, preventDefault(){}, ...data}); }
send('pointerdown',{button:0,pointerId:1,clientX:1090});
send('pointermove',{pointerId:1,clientX:990});
send('pointerup',{pointerId:1,clientX:990});
assert.equal(properties['--inspector-width'],'450px');
send('keydown',{key:'ArrowLeft'});
assert.equal(properties['--inspector-width'],'470px');
for(let i=0;i<50;i++)send('keydown',{key:'ArrowLeft'});
assert.equal(properties['--inspector-width'],'800px');
for(let i=0;i<50;i++)send('keydown',{key:'ArrowRight'});
assert.equal(properties['--inspector-width'],'300px');
send('keydown',{key:'Home'});
assert.equal(properties['--inspector-width'],undefined);
assert.equal(attributes['aria-valuenow'],350);
window.innerWidth=800;
send('keydown',{key:'ArrowLeft'});
assert.equal(properties['--inspector-width'],undefined);
'''
        result = subprocess.run([node, "-e", harness, str(script)], capture_output=True, text=True, timeout=10)
        self.assertEqual(result.returncode, 0, result.stderr)
