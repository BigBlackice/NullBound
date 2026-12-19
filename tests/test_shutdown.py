"""Exercise real server shutdown in isolated processes, without external tools."""

import json
import os
from pathlib import Path
import socket
import subprocess
import sys
from tempfile import TemporaryDirectory
import unittest


ROOT = Path(__file__).resolve().parents[1]
CHILD = r'''
import asyncio, json, os, runpy, signal, sys, _thread
from pathlib import Path
from unittest.mock import patch
repo, mode, port = sys.argv[1:]
sys.path.insert(0, repo)
from nicegui import app, ui, background_tasks
from execution import AdapterRegistry, ExecutionManager, RunStore
from projects import ProjectStore
from settings.app_settings import OperatorSettingsStore
from tests.test_execution import PythonTestAdapter, request_for
root = Path.cwd()
manager = ExecutionManager(store=RunStore(root/'runs'), adapters=AdapterRegistry((PythonTestAdapter(),)), max_concurrent=1)
spawned = []
async def stop_later():
    await asyncio.sleep(.2)
    import urllib.request
    await asyncio.to_thread(lambda: urllib.request.urlopen('http://127.0.0.1:'+port+'/', timeout=5).read())
    if mode == 'programmatic':
        app.shutdown()
    elif os.name == 'nt':
        _thread.interrupt_main()
    else:
        os.kill(os.getpid(), signal.SIGINT)
async def started():
    if mode in {'active', 'programmatic'}:
        run = await manager.start(request_for("from pathlib import Path; import time; Path('artifacts/partial.txt').write_text('kept'); print('ready',flush=True); time.sleep(5)"))
        async with asyncio.timeout(5):
            while not (run.run_path/'artifacts/partial.txt').exists():
                await asyncio.sleep(.01)
        spawned.append(manager._processes[run.id])
        background_tasks.create(manager.wait(run.id))
        await manager.start(request_for("raise RuntimeError('queued run executed')"))
    asyncio.create_task(stop_later())
app.on_startup(started)
sys.argv = [str(Path(repo)/'nullbound.py'), '--port', port]
with patch('app.app_tool_setup.check_startup_tools'), patch('projects.ProjectStore', return_value=ProjectStore(root/'projects')), patch('settings.app_settings.OperatorSettingsStore', return_value=OperatorSettingsStore(root/'settings.json')), patch('execution.ExecutionManager', return_value=manager):
    if mode == 'error':
        with patch.object(ui, 'run', side_effect=RuntimeError('unexpected-startup-fixture')):
            runpy.run_path(sys.argv[0], run_name='__main__')
    else:
        runpy.run_path(sys.argv[0], run_name='__main__')
runs = list(manager._runs.values())
print('SHUTDOWN_REPORT=' + json.dumps({
    'states': [run.state.value for run in runs],
    'persisted_states': [manager.store.load(run.run_path).state.value for run in runs],
    'tasks_done': all(task.done() for task in manager._tasks.values()),
    'exit_codes': [process.returncode for process in spawned],
    'partial': any((run.run_path/'artifacts/partial.txt').is_file() for run in runs),
}))
'''


class ServerShutdownTests(unittest.TestCase):
    def run_app(self, mode):
        with socket.socket() as sock:
            sock.bind(('127.0.0.1', 0))
            port = str(sock.getsockname()[1])
        with TemporaryDirectory(prefix='nullbound-shutdown-') as name:
            return subprocess.run(
                [sys.executable, '-c', CHILD, str(ROOT), mode, port],
                cwd=name, stdin=subprocess.DEVNULL, capture_output=True, text=True, timeout=25,
                creationflags=subprocess.CREATE_NO_WINDOW if os.name == 'nt' else 0,
            )

    def test_ctrl_c_and_programmatic_shutdown_exit_cleanly(self):
        for mode in ('idle', 'active', 'programmatic'):
            with self.subTest(mode=mode):
                result = self.run_app(mode)
                self.assertEqual(result.returncode, 0, result.stderr)
                self.assertNotIn('Traceback', result.stderr)
                self.assertNotIn('CancelledError', result.stderr)
                self.assertNotIn('Exception ignored', result.stderr)
                self.assertEqual(result.stdout.count('\nKeyboard Interupt: Exiting...'),
                                 0 if mode == 'programmatic' else 1)
                report = json.loads(next(line.partition('=')[2] for line in result.stdout.splitlines()
                                         if line.startswith('SHUTDOWN_REPORT=')))
                self.assertTrue(report['tasks_done'])
                if mode != 'idle':
                    self.assertEqual(report['states'], ['cancelled', 'cancelled'])
                    self.assertEqual(report['persisted_states'], ['cancelled', 'cancelled'])
                    self.assertTrue(report['partial'])
                    self.assertTrue(all(code is not None and code != 0 for code in report['exit_codes']))

    def test_unexpected_startup_errors_still_have_a_traceback(self):
        result = self.run_app('error')
        self.assertNotEqual(result.returncode, 0)
        self.assertIn('Traceback', result.stderr)
        self.assertIn('unexpected-startup-fixture', result.stderr)


if __name__ == '__main__':
    unittest.main()
