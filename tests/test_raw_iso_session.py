import os
import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch
from src import raw_iso_session as session

class SessionTests(unittest.TestCase):
    def test_wrong_lock_refused_before_open(self):
        with tempfile.TemporaryDirectory() as d, tempfile.TemporaryFile() as lock:
            base = Path(d)
            (base / 'launch.lock').touch(mode=0o600)
            with patch.object(session.raw_integrity, 'open_target') as op:
                with self.assertRaises(ValueError):
                    session.deploy(SimpleNamespace(BASE=base), -1, {}, None, '', lock.fileno(), lambda:None, lambda:None, lambda *a:None)
                op.assert_not_called()
