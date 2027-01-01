import subprocess
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from engine.publication import changed_publication_paths


class PublicationTests(unittest.TestCase):
    def test_output_changes_are_detected_but_unrelated_changes_are_allowed(self):
        with tempfile.TemporaryDirectory() as tmp:
            def git(*args):
                return subprocess.run(
                    ["git", "-C", tmp, *args], check=True, capture_output=True, text=True
                ).stdout.strip()

            git("init", "-q")
            git("config", "user.name", "Test")
            git("config", "user.email", "test@example.invalid")
            root = Path(tmp)
            (root / "README.md").write_text("initial")
            git("add", ".")
            git("commit", "-qm", "initial")
            base = git("rev-parse", "HEAD")
            (root / "docs.txt").write_text("unrelated")
            git("add", ".")
            git("commit", "-qm", "docs")
            real_run = subprocess.run

            def in_repo(args, **kwargs):
                return real_run(args, cwd=tmp, **kwargs)

            with patch("engine.publication.subprocess.run", side_effect=in_repo):
                self.assertEqual(changed_publication_paths(base, "HEAD"), [])
                (root / "sub").mkdir()
                (root / "sub" / "gold.txt").write_text("new publication")
                git("add", ".")
                git("commit", "-qm", "feeds")
                self.assertEqual(changed_publication_paths(base, "HEAD"), ["sub/gold.txt"])
                (root / "README.md").write_text("new stats")
                git("add", ".")
                git("commit", "-qm", "stats")
                self.assertEqual(changed_publication_paths(base, "HEAD"), ["README.md", "sub/gold.txt"])
                with self.assertRaises(subprocess.CalledProcessError):
                    changed_publication_paths("HEAD", base)
