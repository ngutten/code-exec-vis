"""
Execution tracer using sys.monitoring (Python 3.12+).
Streams events to a visualization frontend via websocket.

Usage:
    python tracer.py <script.py> [args...]
"""

import sys
import os
import ast
import json
import time
import queue
import threading
import asyncio
import importlib.util
from collections import defaultdict

# Types to skip when inspecting arguments for object flow tracing
_BUILTIN_TYPES = frozenset({
    'int', 'float', 'str', 'bytes', 'bool', 'NoneType', 'list', 'dict',
    'set', 'frozenset', 'tuple', 'range', 'slice', 'complex', 'bytearray',
    'memoryview', 'type', 'function', 'builtin_function_or_method',
    'method', 'module', 'code', 'frame', 'generator', 'coroutine',
    'ndarray', 'dtype',  # numpy
})


class ExecutionTracer:
    def __init__(self, target_script: str):
        self.target_script = os.path.abspath(target_script)
        self.target_dir = os.path.dirname(self.target_script)
        self.exclude_prefixes = [
            '<frozen', '<string>', 'importlib', '/usr/lib', '/usr/local/lib'
        ]

        # Thread-safe queue instead of list+lock
        self.event_queue = queue.Queue(maxsize=200_000)
        self.start_time = None
        self.done = False

        # Static analysis
        self.source_map = {}
        self.structure = {}
        self.hierarchy = {}
        self.call_graph = defaultdict(lambda: defaultdict(int))
        self.line_hits = defaultdict(lambda: defaultdict(int))
        self.func_hits = defaultdict(int)
        self._call_stack = []

        # Line-level subsampling: track counts to skip hot lines
        self._line_counts = defaultdict(int)
        # self_type subsampling: only emit first N per (filename, func_name)
        self._self_type_counts = defaultdict(int)
        # arg_type subsampling
        self._arg_type_counts = defaultdict(int)

        # Websocket
        self.clients = set()
        self.ws_loop = None
        self._event_count = 0

    def _should_trace(self, filename):
        if not filename:
            return False
        for p in self.exclude_prefixes:
            if filename.startswith(p):
                return False
        return filename.startswith(self.target_dir)

    def _analyze_source(self, filename):
        if filename in self.source_map:
            return
        try:
            with open(filename, 'r') as f:
                source = f.read()
            self.source_map[filename] = source.splitlines()
            tree = ast.parse(source, filename)
            funcs, classes, h_classes, method_owners = [], [], [], {}

            for node in ast.iter_child_nodes(tree):
                if isinstance(node, ast.ClassDef):
                    classes.append({'name': node.name, 'lineno': node.lineno,
                                    'end_lineno': node.end_lineno or node.lineno})
                    hc = {'name': node.name, 'lineno': node.lineno,
                          'end_lineno': node.end_lineno or node.lineno, 'methods': []}
                    for child in ast.walk(node):
                        if isinstance(child, (ast.FunctionDef, ast.AsyncFunctionDef)) and child is not node:
                            hc['methods'].append(child.name)
                            method_owners[f"{node.name}.{child.name}"] = node.name
                            funcs.append({'name': child.name, 'lineno': child.lineno,
                                          'end_lineno': child.end_lineno or child.lineno})
                    h_classes.append(hc)
                elif isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
                    funcs.append({'name': node.name, 'lineno': node.lineno,
                                  'end_lineno': node.end_lineno or node.lineno})

            self.structure[filename] = {'functions': funcs, 'classes': classes}
            class_methods = set()
            for c in h_classes:
                class_methods.update(c['methods'])
            self.hierarchy[filename] = {
                'classes': h_classes,
                'standalone_funcs': [f['name'] for f in funcs if f['name'] not in class_methods],
                'method_owners': method_owners,
            }
        except Exception as e:
            self.source_map[filename] = [f"<error: {e}>"]
            self.structure[filename] = {'functions': [], 'classes': []}
            self.hierarchy[filename] = {'classes': [], 'standalone_funcs': [], 'method_owners': {}}

    def _emit(self, ev_type, filename, lineno, func_name):
        """Put event on the queue (non-blocking, drops if full)."""
        t = time.monotonic() - self.start_time
        self._event_count += 1
        try:
            self.event_queue.put_nowait((t, ev_type, filename, lineno, func_name))
        except queue.Full:
            pass  # Drop events rather than block the traced program

    # --- sys.monitoring callbacks ---

    def _on_py_start(self, code, instruction_offset):
        filename = code.co_filename
        if not self._should_trace(filename):
            return sys.monitoring.DISABLE
        self._analyze_source(filename)
        func_name = self._fix_qualname(code)

        caller = self._call_stack[-1] if self._call_stack else None
        callee = (filename, func_name)
        self._call_stack.append(callee)
        if caller:
            self.call_graph[caller][callee] += 1
        self.func_hits[(filename, func_name)] += 1
        self._emit('call', filename, code.co_firstlineno, func_name)

        # Object flow: emit the class type involved in this method call.
        # For subclass polymorphism, try to get runtime type from frame.
        # Falls back to static qualname parsing.
        if '.' in func_name:
            parts = func_name.split('.')
            static_class = parts[-2] if len(parts) >= 2 else None
            runtime_class = None
            if code.co_varnames and code.co_varnames[0] in ('self', 'cls'):
                try:
                    frame = sys._getframe(0)
                    while frame and frame.f_code is not code:
                        frame = frame.f_back
                    if frame:
                        obj = frame.f_locals.get(code.co_varnames[0])
                        if obj is not None:
                            runtime_class = (type(obj).__name__
                                             if code.co_varnames[0] == 'self'
                                             else getattr(obj, '__name__', type(obj).__name__))
                except Exception:
                    pass
            cls_name = runtime_class or static_class
            if cls_name:
                key = (filename, func_name, cls_name)
                self._self_type_counts[key] += 1
                if self._self_type_counts[key] <= 3:  # only first 3 per unique combo
                    self._emit('self_type', filename, code.co_firstlineno, cls_name)

        # Argument flow: inspect non-self args to find user-defined class instances
        # being passed into this call. Emit 'arg_type' with "qualname|ClassName"
        # so the viz can attach it to the correct caller→callee edge.
        n_args = code.co_argcount + code.co_kwonlyargcount
        skip = 1 if (code.co_varnames and code.co_varnames[0] in ('self', 'cls')) else 0
        if n_args > skip:
            try:
                frame = sys._getframe(0)
                while frame and frame.f_code is not code:
                    frame = frame.f_back
                if frame:
                    for ai in range(skip, min(n_args, 6)):
                        argname = code.co_varnames[ai]
                        argval = frame.f_locals.get(argname)
                        if argval is None:
                            continue
                        argtype = type(argval).__name__
                        if argtype in _BUILTIN_TYPES:
                            continue
                        key = (filename, func_name, argtype)
                        self._arg_type_counts[key] += 1
                        if self._arg_type_counts[key] <= 3:
                            self._emit('arg_type', filename, code.co_firstlineno,
                                       f"{func_name}|{argtype}")
            except Exception:
                pass

    def _fix_qualname(self, code):
        """Map class body qualnames to ClassName.<body> for clarity."""
        qn = code.co_qualname
        if qn != '<module>' and '.' not in qn:
            h = self.hierarchy.get(code.co_filename, {})
            known_classes = {c['name'] for c in h.get('classes', [])}
            if qn in known_classes:
                return f"{qn}.<body>"
        return qn

    def _on_py_return(self, code, instruction_offset, retval):
        filename = code.co_filename
        if not self._should_trace(filename):
            return sys.monitoring.DISABLE
        if self._call_stack:
            self._call_stack.pop()
        self._emit('return', filename, code.co_firstlineno, self._fix_qualname(code))

    def _on_line(self, code, line_number):
        filename = code.co_filename
        if not self._should_trace(filename):
            return sys.monitoring.DISABLE

        self.line_hits[filename][line_number] += 1

        # Subsample hot lines: send first 20, then every 20th, then every 200th
        key = (filename, line_number)
        self._line_counts[key] += 1
        c = self._line_counts[key]
        if c <= 20 or (c <= 2000 and c % 20 == 0) or c % 200 == 0:
            self._emit('line', filename, line_number, self._fix_qualname(code))

    # --- WebSocket ---

    async def _ws_handler(self, websocket):
        self.clients.add(websocket)
        print(f"[tracer] Client connected ({len(self.clients)} total)")
        try:
            # Send initial structure (may be empty if target hasn't started yet)
            await websocket.send(json.dumps({
                'type': 'init',
                'source_map': dict(self.source_map),
                'structure': dict(self.structure),
                'hierarchy': dict(self.hierarchy),
            }))
            # Keep connection alive
            async for msg in websocket:
                pass  # We don't expect client messages, but this keeps the connection open
        except Exception:
            pass
        finally:
            self.clients.discard(websocket)
            print(f"[tracer] Client disconnected ({len(self.clients)} remaining)")

    async def _flush_loop(self):
        """Drain the event queue and send batches to clients."""
        while not self.done or not self.event_queue.empty():
            # Drain up to N events from the queue
            batch = []
            try:
                while len(batch) < 5000:
                    item = self.event_queue.get_nowait()
                    batch.append(item)
            except queue.Empty:
                pass

            if batch and self.clients:
                msg = json.dumps({
                    'type': 'events',
                    'events': [
                        {'t': round(t, 6), 'ev': ev, 'f': f, 'l': l, 'fn': fn}
                        for t, ev, f, l, fn in batch
                    ]
                })
                dead = set()
                for ws in list(self.clients):
                    try:
                        await ws.send(msg)
                    except Exception:
                        dead.add(ws)
                self.clients -= dead

            await asyncio.sleep(0.04)  # ~25 Hz

    async def _send_done(self):
        """Send final statistics."""
        stats = {
            'type': 'done',
            'source_map': dict(self.source_map),
            'structure': dict(self.structure),
            'hierarchy': dict(self.hierarchy),
            'line_hits': {f: dict(lh) for f, lh in self.line_hits.items()},
            'func_hits': {f"{f}::{fn}": c for (f, fn), c in self.func_hits.items()},
            'call_graph': {
                f"{cf}::{cfn}": {f"{tf}::{tfn}": c for (tf, tfn), c in targets.items()}
                for (cf, cfn), targets in self.call_graph.items()
            },
        }
        msg = json.dumps(stats)
        for ws in list(self.clients):
            try:
                await ws.send(msg)
            except Exception:
                pass

    async def _run_server(self):
        import websockets
        server = await websockets.serve(self._ws_handler, "localhost", 8765)
        print("[tracer] WebSocket server on ws://localhost:8765")

        # Run flush loop until done
        await self._flush_loop()

        # Send final stats
        await self._send_done()
        print("[tracer] Final stats sent")

        # Keep server alive for inspection
        try:
            while True:
                await asyncio.sleep(1)
        except asyncio.CancelledError:
            pass
        finally:
            server.close()

    def _start_server_thread(self):
        def run():
            self.ws_loop = asyncio.new_event_loop()
            asyncio.set_event_loop(self.ws_loop)
            self.ws_loop.run_until_complete(self._run_server())
        t = threading.Thread(target=run, daemon=True)
        t.start()
        time.sleep(0.5)

    def run(self):
        self._start_server_thread()

        # Pre-analyze the target so the init message has structure
        self._analyze_source(self.target_script)

        print(f"[tracer] Target: {self.target_script}")
        print(f"[tracer] Open the visualizer, click 'Live', then press Enter here to start...")
        input()

        self.start_time = time.monotonic()

        # Enable monitoring AFTER start_time is set
        TOOL_ID = sys.monitoring.DEBUGGER_ID
        sys.monitoring.use_tool_id(TOOL_ID, "exec_visualizer")
        sys.monitoring.register_callback(TOOL_ID, sys.monitoring.events.PY_START, self._on_py_start)
        sys.monitoring.register_callback(TOOL_ID, sys.monitoring.events.PY_RETURN, self._on_py_return)
        sys.monitoring.register_callback(TOOL_ID, sys.monitoring.events.LINE, self._on_line)
        sys.monitoring.set_events(TOOL_ID,
            sys.monitoring.events.PY_START |
            sys.monitoring.events.PY_RETURN |
            sys.monitoring.events.LINE
        )

        try:
            spec = importlib.util.spec_from_file_location("__main__", self.target_script)
            module = importlib.util.module_from_spec(spec)
            sys.modules['__main__'] = module
            module.__file__ = self.target_script
            module.__name__ = '__main__'
            if self.target_dir not in sys.path:
                sys.path.insert(0, self.target_dir)
            spec.loader.exec_module(module)
        except SystemExit:
            pass
        except Exception as e:
            print(f"[tracer] Error: {type(e).__name__}: {e}")
        finally:
            elapsed = time.monotonic() - self.start_time
            sys.monitoring.set_events(TOOL_ID, 0)
            sys.monitoring.free_tool_id(TOOL_ID)

            print(f"[tracer] Execution finished in {elapsed:.3f}s")
            print(f"[tracer] Events emitted: {self._event_count}, queue remaining: {self.event_queue.qsize()}")

            # Signal the flush loop to drain remaining events and send done
            self.done = True
            time.sleep(1)  # Give flush loop time to drain

            print("[tracer] Press Ctrl+C to exit.")
            try:
                while True:
                    time.sleep(1)
            except KeyboardInterrupt:
                pass


if __name__ == '__main__':
    if len(sys.argv) < 2:
        print(f"Usage: {sys.argv[0]} <script.py> [args...]")
        sys.exit(1)
    target = sys.argv[1]
    sys.argv = sys.argv[1:]
    ExecutionTracer(target).run()
