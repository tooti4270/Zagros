import atexit
import logging
import os
import re
import subprocess
import threading
import time
from collections import deque
from contextlib import contextmanager

from app import logger
from app.xray.config import XRayConfig
from config import DEBUG


class XRayCore:
    def __init__(self,
                 executable_path: str = "/var/lib/zagros/cores/xray/bin/xray",
                 assets_path: str = "/var/lib/zagros/cores/xray/assets"):
        self.executable_path = executable_path
        self.assets_path = assets_path

        # Zagros ships no baked-in core binaries: a missing xray executable
        # must NEVER prevent the panel from booting (multi-core drivers
        # self-install on demand). Degrade to version=None and let the
        # already-guarded start path report the core as down honestly.
        try:
            self.version = self.get_version()
        except (OSError, subprocess.SubprocessError) as exc:
            self.version = None
            logging.getLogger("uvicorn.error").warning(
                "xray binary not usable at '%s' (%s) — Start will restore it "
                "through the shared installer into the persistent core path.",
                executable_path, exc)
        self.process = None
        self.restarting = False
        # Canonical platform IDs whose running Xray document contains a
        # per-user SO_MARK outbound. Used by admission control for newly
        # created/changed limited users; never infer success from a restart
        # alone.
        self.bandwidth_user_ids: set[int] = set()

        self._logs_buffer = deque(maxlen=100)
        self._temp_log_buffers = {}
        self._on_start_funcs = []
        self._on_stop_funcs = []
        self._env = {
            "XRAY_LOCATION_ASSET": assets_path
        }

        atexit.register(lambda: self.stop() if self.started else None)

    def get_version(self):
        cmd = [self.executable_path, "version"]
        output = subprocess.check_output(cmd, stderr=subprocess.STDOUT).decode('utf-8')
        m = re.match(r'^Xray (\d+\.\d+\.\d+)', output)
        if m:
            return m.groups()[0]

    def get_x25519(self, private_key: str = None):
        cmd = [self.executable_path, "x25519"]
        if private_key:
            cmd.extend(['-i', private_key])
        output = subprocess.check_output(cmd, stderr=subprocess.STDOUT).decode('utf-8')
        m = re.match(r'Private key: (.+)\nPublic key: (.+)', output)
        if m:
            private, public = m.groups()
            return {
                "private_key": private,
                "public_key": public
            }

    def __capture_process_logs(self):
        def capture_and_debug_log():
            while self.process:
                output = self.process.stdout.readline()
                if output:
                    output = output.strip()
                    self._logs_buffer.append(output)
                    for buf in list(self._temp_log_buffers.values()):
                        buf.append(output)
                    logger.debug(output)

                elif not self.process or self.process.poll() is not None:
                    break

        def capture_only():
            while self.process:
                output = self.process.stdout.readline()
                if output:
                    output = output.strip()
                    self._logs_buffer.append(output)
                    for buf in list(self._temp_log_buffers.values()):
                        buf.append(output)

                elif not self.process or self.process.poll() is not None:
                    break

        # daemon=True (zagros hard-fork hardening): these threads block in
        # readline() for the whole lifetime of the xray process; a non-daemon
        # capture thread pins interpreter shutdown forever whenever a consumer
        # exits without an explicit stop() (observed in CI: pytest printed its
        # summary, the process then hung in threading._shutdown). Log capture
        # must never hold the interpreter hostage.
        if DEBUG:
            threading.Thread(target=capture_and_debug_log, daemon=True).start()
        else:
            threading.Thread(target=capture_only, daemon=True).start()

    @contextmanager
    def get_logs(self):
        buf = deque(self._logs_buffer, maxlen=100)
        buf_id = id(buf)
        try:
            self._temp_log_buffers[buf_id] = buf
            yield buf
        finally:
            del self._temp_log_buffers[buf_id]
            del buf

    @property
    def started(self):
        if not self.process:
            return False

        if self.process.poll() is None:
            return True

        return False

    def _ensure_binary(self) -> None:
        if os.path.isfile(self.executable_path) and os.access(
                self.executable_path, os.X_OK):
            return
        # The legacy singleton starts before CoreManager attaches the built-in
        # driver. Use that driver's shared, checksum-aware installer directly,
        # targeting the mounted data tree so an image update never discards it.
        from app.cores.drivers.xray.driver import _install_xray

        _install_xray({
            "executable_path": self.executable_path,
            "assets_path": self.assets_path,
            "release_version": "",
        })
        self.version = self.get_version()

    @staticmethod
    def _bandwidth_ids(config: XRayConfig) -> set[int]:
        """Read canonical IDs from the exact document handed to Xray."""
        explicit = getattr(config, "bandwidth_user_ids", None)
        if explicit:
            return {int(value) for value in explicit}
        found: set[int] = set()
        for outbound in config.get("outbounds", []):
            match = re.fullmatch(r"zg-bw-u(\d+)", str(outbound.get("tag", "")))
            if match:
                found.add(int(match.group(1)))
        return found

    def _validate_config(self, config: XRayConfig) -> None:
        """Make Xray compile the exact stdin document before live mutation.

        File-mode ``xray -test`` is not equivalent to the legacy stdin path:
        field evidence showed a candidate containing the nonexistent ``ssh``
        outbound codec pass a file check and then exit immediately on stdin.
        The process wrapper previously reported that dead child as started.
        """
        cmd = [self.executable_path, "run", "-test", "-config", "stdin:"]
        result = subprocess.run(
            cmd,
            env=self._env,
            input=config.to_json(),
            text=True,
            stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT,
            timeout=30,
            check=False,
        )
        if result.returncode == 0:
            return
        lines = [line.strip() for line in (result.stdout or "").splitlines()
                 if line.strip()]
        for line in lines[-20:]:
            self._logs_buffer.append(line)
        detail = lines[-1] if lines else "candidate configuration rejected"
        detail = re.sub(
            r'(?i)(password|passphrase|privatekey|secret|token)(["=: ]+)[^, }]+',
            r'\1\2[REDACTED]', detail,
        )
        raise RuntimeError(f"Xray configuration preflight failed: {detail[:700]}")

    def start(self, config: XRayConfig):
        if self.started is True:
            raise RuntimeError("Xray is started already")
        self._ensure_binary()

        if config.get('log', {}).get('logLevel') in ('none', 'error'):
            config['log']['logLevel'] = 'warning'
        self._validate_config(config)

        cmd = [
            self.executable_path,
            "run",
            '-config',
            'stdin:'
        ]
        self.process = subprocess.Popen(
            cmd,
            env=self._env,
            stdin=subprocess.PIPE,
            stderr=subprocess.PIPE,
            stdout=subprocess.PIPE,
            universal_newlines=True
        )
        self.process.stdin.write(config.to_json())
        self.process.stdin.flush()
        self.process.stdin.close()
        self.bandwidth_user_ids = self._bandwidth_ids(config)
        logger.warning(
            "Xray core %s started with %d canonical bandwidth identities",
            self.version, len(self.bandwidth_user_ids))

        self.__capture_process_logs()

        # execute on start functions (daemons: a stuck one-shot callback must
        # never block interpreter shutdown; see __capture_process_logs note)
        for func in self._on_start_funcs:
            threading.Thread(target=func, daemon=True).start()

    @contextmanager
    def _usage_flush_gate(self):
        """Bill xray's uncollected usage tail before the process dies.

        Xray counters live only in the daemon; the 60 s recorder sweep
        is the only collector, so a restart/stop between sweeps used
        to lose the tail permanently. The recorder's sync gate flushes
        first and holds the pass lock across the stop/start. It is a
        no-op when the gate is disabled (boot hydration, hostctl,
        shutdown teardown — the final shutdown flush covers that), when
        a manager gate already holds the lock (depth check), or when
        no platform runtime exists yet. Runtime lookup must never
        trigger the lazy app build, hence the vars() probe.
        """
        runtime = None
        if self.started:
            try:
                import app as _app_pkg

                fastapi_app = vars(_app_pkg).get("app")
                runtime = getattr(
                    getattr(fastapi_app, "state", None), "zagros", None)
            except Exception:  # noqa: BLE001 — flush is best-effort
                runtime = None
        if runtime is None:
            yield
            return
        from app.platform.usage_recorder import destructive_core_op_sync

        with destructive_core_op_sync(runtime, "xray"):
            yield

    def stop(self):
        if not self.started:
            return
        with self._usage_flush_gate():
            self._stop_locked()

    def _stop_locked(self):
        # Bug hunt §3 H4: terminate() alone is fire-and-forget — restart()
        # spawned the replacement immediately, racing the dying process
        # for its ports (address-in-use, or the old process surviving and
        # serving the old config), and the dropped handle was never
        # reaped. Wait for exit, escalate to kill, and reap.
        proc = self.process
        proc.terminate()
        try:
            proc.wait(timeout=5)
        except subprocess.TimeoutExpired:
            proc.kill()
            try:
                proc.wait(timeout=5)
            except subprocess.TimeoutExpired:
                logger.warning("Xray core process did not exit after kill")
        self.process = None
        self.bandwidth_user_ids = set()
        logger.warning("Xray core stopped")

        # execute on stop functions (daemons: same reasoning as start funcs)
        for func in self._on_stop_funcs:
            threading.Thread(target=func, daemon=True).start()

    def restart(self, config: XRayConfig):
        if self.restarting is True:
            return

        try:
            self.restarting = True
            logger.warning("Restarting Xray core...")
            self._ensure_binary()
            self._validate_config(config)  # keep the current process alive on rejection
            # Flush the usage tail as late as possible and hold the
            # recorder pass lock across stop+start; the inner stop()
            # sees the gate depth and does not flush twice.
            with self._usage_flush_gate():
                self.stop()
                self.start(config)
        finally:
            self.restarting = False

    def on_start(self, func: callable):
        self._on_start_funcs.append(func)
        return func

    def on_stop(self, func: callable):
        self._on_stop_funcs.append(func)
        return func
