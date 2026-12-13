"""门户启动与退出的资源所有权。使用真实匿名管道、隔离的信号注册表和模拟监听器。"""
import os
from pathlib import Path
import signal
import sys
import threading
from types import SimpleNamespace
import unittest
from unittest.mock import Mock, patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import portal  # noqa: E402


class PortalStartupCleanupTests(unittest.TestCase):
    def test_deadline_thread_start_failure_closes_the_listener(self):
        error = RuntimeError('thread unavailable')
        listener = Mock()
        listener.close.side_effect = OSError('cleanup also failed')

        def bind(server):
            server.socket = listener

        with patch.object(portal.HTTPServer, '__init__', bind), \
             patch.object(portal.threading.Thread, 'start', side_effect=error):
            with self.assertRaises(RuntimeError) as caught:
                portal.ThreadingHTTPServer()
        self.assertIs(caught.exception, error)
        listener.close.assert_called_once_with()

    def test_limiter_init_failure_closes_the_listener_and_watchdog(self):
        server = Mock()
        error = RuntimeError('limiter failed')
        with patch.object(portal, 'ThreadingHTTPServer', return_value=server), \
             patch.object(portal, 'AuthLimiter', side_effect=error):
            with self.assertRaises(RuntimeError) as caught:
                portal._bind_portal_server(0, object())
        self.assertIs(caught.exception, error)
        server.server_close.assert_called_once_with()


class PortalShutdownTests(unittest.TestCase):
    def setUp(self):
        self.server = Mock()
        self.save = Mock()
        self.initial = {signal.SIGTERM: signal.SIG_DFL, signal.SIGINT: signal.default_int_handler}
        self.handlers = self.initial.copy()
        self.signals = SimpleNamespace(SIGTERM=signal.SIGTERM, SIGINT=signal.SIGINT,
                                       signal=self.install)
        patch_signals = patch.object(portal, 'signal', self.signals)
        patch_signals.start()
        self.addCleanup(patch_signals.stop)
        self.fds = os.pipe()
        self.threads = []
        self.addCleanup(self.cleanup)
        # 不替换宿主进程的 os 或 signal 模块。
        self.pipe = SimpleNamespace(pipe=lambda: self.fds, read=os.read, write=os.write,
                                    close=os.close, set_blocking=Mock())
        patch_os = patch.object(portal, 'os', self.pipe)
        patch_os.start()
        self.addCleanup(patch_os.stop)
        real_thread = threading.Thread

        def launch(*args, **kwargs):
            thread = real_thread(*args, **kwargs)
            self.threads.append(thread)
            return thread

        module = SimpleNamespace(main_thread=threading.main_thread, current_thread=threading.current_thread,
                                 Thread=launch)
        patch_threads = patch.object(portal, 'threading', module)
        patch_threads.start()
        self.addCleanup(patch_threads.stop)

    def install(self, sig, callback):
        previous = self.handlers[sig]
        self.handlers[sig] = callback
        return previous

    def cleanup(self):
        for fd in reversed(self.fds):
            try:
                os.close(fd)
            except OSError:
                pass
        for thread in self.threads:
            if thread.is_alive():
                thread.join(2)

    def assert_clean(self):
        self.server.server_close.assert_called_once_with()
        self.assertEqual(self.handlers, self.initial)
        self.assertFalse(any(th.is_alive() for th in self.threads))
        for fd in self.fds:
            with self.assertRaises(OSError):
                os.fstat(fd)

    def test_watcher_start_failure_preserves_original_exception(self):
        error = RuntimeError('watcher not started')
        self.server.server_close.side_effect = OSError('close failed')
        with patch.object(threading.Thread, 'start', side_effect=error):
            with self.assertRaises(RuntimeError) as caught:
                portal._run_portal_server(self.server, self.save)
        self.assertIs(caught.exception, error)
        self.server.serve_forever.assert_not_called()
        self.save.assert_not_called()
        self.assert_clean()

    def test_second_signal_failure_restores_first(self):
        error = ValueError('cannot register SIGINT')

        def install(sig, callback):
            if sig == signal.SIGINT:
                raise error
            return self.install(sig, callback)

        self.signals.signal = install
        with self.assertRaises(ValueError) as caught:
            portal._run_portal_server(self.server, self.save)
        self.assertIs(caught.exception, error)
        self.server.serve_forever.assert_not_called()
        self.save.assert_not_called()
        self.assert_clean()

    def test_normal_return_restores_signal_handlers_without_extra_save(self):
        portal._run_portal_server(self.server, self.save)
        self.server.shutdown.assert_not_called()
        self.save.assert_not_called()
        self.assert_clean()

    def test_failed_serve_restores_signal_handlers_without_extra_save(self):
        error = OSError('serve failed')
        self.server.serve_forever.side_effect = error
        with self.assertRaises(OSError) as caught:
            portal._run_portal_server(self.server, self.save)
        self.assertIs(caught.exception, error)
        self.save.assert_not_called()
        self.assert_clean()

    def test_set_blocking_failure_falls_back_to_poll_and_flushes_once(self):
        self.pipe.set_blocking.side_effect = OSError('not supported')
        stopped = threading.Event()
        self.server.shutdown.side_effect = stopped.set

        def serve(**kwargs):
            for sig in (signal.SIGINT, signal.SIGTERM):
                self.handlers[sig](sig, None)
            self.assertTrue(stopped.wait(2))
            self.save.assert_not_called()

        self.server.serve_forever.side_effect = serve
        portal._run_portal_server(self.server, self.save)
        self.server.shutdown.assert_called_once_with()
        self.save.assert_called_once_with()
        self.assert_clean()
