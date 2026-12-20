"""Tests for entry models, tree walking and baseline files."""

import hashlib
import json
import os
import tempfile
import unittest
from pathlib import Path

from fimwatch.models import Entry, FimError
from fimwatch.snapshot import (
    create_baseline,
    is_excluded,
    is_hidden,
    load_baseline,
    sha256_file,
    walk_tree,
    write_baseline,
)

from support import snapshot, write_tree

VALID_SHA = "a" * 64


class EntryModelTests(unittest.TestCase):
    def test_file_to_dict(self):
        entry = Entry(path="a.txt", type="file", mode="0644", size=3, sha256=VALID_SHA)
        self.assertEqual(
            entry.to_dict(),
            {"path": "a.txt", "type": "file", "mode": "0644", "size": 3, "sha256": VALID_SHA},
        )

    def test_symlink_to_dict(self):
        entry = Entry(path="link", type="symlink", target="a.txt")
        self.assertEqual(entry.to_dict(), {"path": "link", "type": "symlink", "target": "a.txt"})

    def test_from_dict_file_roundtrip(self):
        data = {"path": "dir/a.txt", "type": "file", "mode": "0644", "size": 10, "sha256": VALID_SHA}
        self.assertEqual(Entry.from_dict(data).to_dict(), data)

    def test_from_dict_symlink_roundtrip(self):
        data = {"path": "link", "type": "symlink", "target": "../a.txt"}
        self.assertEqual(Entry.from_dict(data).to_dict(), data)

    def test_rejects_non_dict(self):
        with self.assertRaises(ValueError):
            Entry.from_dict(["a.txt"])

    def test_rejects_missing_path(self):
        with self.assertRaises(ValueError):
            Entry.from_dict({"type": "symlink", "target": "a.txt"})

    def test_rejects_empty_path(self):
        with self.assertRaises(ValueError):
            Entry.from_dict({"path": "", "type": "symlink", "target": "a.txt"})

    def test_rejects_non_string_path(self):
        with self.assertRaises(ValueError):
            Entry.from_dict({"path": 7, "type": "symlink", "target": "a.txt"})

    def test_rejects_absolute_path(self):
        with self.assertRaises(ValueError):
            Entry.from_dict({"path": "/etc/passwd", "type": "symlink", "target": "a.txt"})

    def test_rejects_backslash_path(self):
        with self.assertRaises(ValueError):
            Entry.from_dict({"path": "dir\\a.txt", "type": "symlink", "target": "a.txt"})

    def test_rejects_parent_segment(self):
        with self.assertRaises(ValueError):
            Entry.from_dict({"path": "dir/../a.txt", "type": "symlink", "target": "a.txt"})

    def test_rejects_dot_segment(self):
        with self.assertRaises(ValueError):
            Entry.from_dict({"path": "./a.txt", "type": "symlink", "target": "a.txt"})

    def test_rejects_empty_segment(self):
        with self.assertRaises(ValueError):
            Entry.from_dict({"path": "dir//a.txt", "type": "symlink", "target": "a.txt"})

    def test_rejects_trailing_slash(self):
        with self.assertRaises(ValueError):
            Entry.from_dict({"path": "dir/", "type": "symlink", "target": "a.txt"})

    def test_rejects_bad_type(self):
        with self.assertRaises(ValueError):
            Entry.from_dict({"path": "a.txt", "type": "directory"})

    def test_rejects_non_string_mode(self):
        with self.assertRaises(ValueError):
            Entry.from_dict({"path": "a.txt", "type": "file", "mode": 644, "size": 0, "sha256": VALID_SHA})

    def test_rejects_non_octal_mode(self):
        with self.assertRaises(ValueError):
            Entry.from_dict({"path": "a.txt", "type": "file", "mode": "0648", "size": 0, "sha256": VALID_SHA})

    def test_rejects_short_mode(self):
        with self.assertRaises(ValueError):
            Entry.from_dict({"path": "a.txt", "type": "file", "mode": "644", "size": 0, "sha256": VALID_SHA})

    def test_rejects_long_mode(self):
        with self.assertRaises(ValueError):
            Entry.from_dict({"path": "a.txt", "type": "file", "mode": "00644", "size": 0, "sha256": VALID_SHA})

    def test_accepts_special_mode_bits(self):
        entry = Entry.from_dict(
            {"path": "a.txt", "type": "file", "mode": "4755", "size": 0, "sha256": VALID_SHA}
        )
        self.assertEqual(entry.mode, "4755")

    def test_rejects_negative_size(self):
        with self.assertRaises(ValueError):
            Entry.from_dict({"path": "a.txt", "type": "file", "mode": "0644", "size": -1, "sha256": VALID_SHA})

    def test_rejects_bool_size(self):
        with self.assertRaises(ValueError):
            Entry.from_dict({"path": "a.txt", "type": "file", "mode": "0644", "size": True, "sha256": VALID_SHA})

    def test_rejects_string_size(self):
        with self.assertRaises(ValueError):
            Entry.from_dict({"path": "a.txt", "type": "file", "mode": "0644", "size": "5", "sha256": VALID_SHA})

    def test_rejects_missing_size(self):
        with self.assertRaises(ValueError):
            Entry.from_dict({"path": "a.txt", "type": "file", "mode": "0644", "sha256": VALID_SHA})

    def test_rejects_short_sha(self):
        with self.assertRaises(ValueError):
            Entry.from_dict({"path": "a.txt", "type": "file", "mode": "0644", "size": 0, "sha256": "abc"})

    def test_rejects_uppercase_sha(self):
        with self.assertRaises(ValueError):
            Entry.from_dict({"path": "a.txt", "type": "file", "mode": "0644", "size": 0, "sha256": "A" * 64})

    def test_rejects_non_hex_sha(self):
        with self.assertRaises(ValueError):
            Entry.from_dict({"path": "a.txt", "type": "file", "mode": "0644", "size": 0, "sha256": "g" * 64})

    def test_rejects_missing_sha(self):
        with self.assertRaises(ValueError):
            Entry.from_dict({"path": "a.txt", "type": "file", "mode": "0644", "size": 0})

    def test_rejects_missing_symlink_target(self):
        with self.assertRaises(ValueError):
            Entry.from_dict({"path": "link", "type": "symlink"})

    def test_rejects_empty_symlink_target(self):
        with self.assertRaises(ValueError):
            Entry.from_dict({"path": "link", "type": "symlink", "target": ""})

    def test_rejects_non_string_symlink_target(self):
        with self.assertRaises(ValueError):
            Entry.from_dict({"path": "link", "type": "symlink", "target": 5})


class PathHelperTests(unittest.TestCase):
    def test_normal_path_is_not_hidden(self):
        self.assertFalse(is_hidden("config/app.conf"))

    def test_top_level_dotfile_is_hidden(self):
        self.assertTrue(is_hidden(".env"))

    def test_nested_dotfile_is_hidden(self):
        self.assertTrue(is_hidden("config/.env"))

    def test_hidden_directory_is_hidden(self):
        self.assertTrue(is_hidden(".config/app.conf"))

    def test_dot_inside_name_is_not_hidden(self):
        self.assertFalse(is_hidden("config/app.v2.conf"))

    def test_no_patterns_matches_nothing(self):
        self.assertFalse(is_excluded("app.log", []))

    def test_exact_relative_path_matches(self):
        self.assertTrue(is_excluded("config/app.conf", ["config/app.conf"]))

    def test_basename_pattern_matches_nested_file(self):
        self.assertTrue(is_excluded("logs/app.log", ["*.log"]))

    def test_basename_pattern_matches_top_level_file(self):
        self.assertTrue(is_excluded("app.log", ["*.log"]))

    def test_directory_name_excludes_children(self):
        self.assertTrue(is_excluded("cache/a/b.txt", ["cache"]))

    def test_directory_glob_excludes_children(self):
        self.assertTrue(is_excluded("cache/a/b.txt", ["cache/*"]))

    def test_prefix_name_is_not_excluded(self):
        self.assertFalse(is_excluded("cache2/a.txt", ["cache"]))

    def test_non_matching_pattern(self):
        self.assertFalse(is_excluded("app.txt", ["*.log"]))

    def test_empty_pattern_is_ignored(self):
        self.assertFalse(is_excluded("app.txt", ["", "   "]))

    def test_pattern_whitespace_is_stripped(self):
        self.assertTrue(is_excluded("app.log", [" *.log "]))


class WalkTreeTests(unittest.TestCase):
    def test_keys_are_sorted(self):
        with tempfile.TemporaryDirectory() as tmp:
            write_tree(tmp, {"b.txt": "b", "a.txt": "a", "dir/c.txt": "c"})
            entries = snapshot(tmp)
        self.assertEqual(list(entries), ["a.txt", "b.txt", "dir/c.txt"])

    def test_hash_size_and_mode_recorded(self):
        with tempfile.TemporaryDirectory() as tmp:
            write_tree(tmp, {"a.txt": "hello"}, modes={"a.txt": 0o644})
            entry = snapshot(tmp)["a.txt"]
        self.assertEqual(entry.type, "file")
        self.assertEqual(entry.sha256, hashlib.sha256(b"hello").hexdigest())
        self.assertEqual(entry.size, 5)
        self.assertEqual(entry.mode, "0644")

    def test_executable_mode_recorded(self):
        with tempfile.TemporaryDirectory() as tmp:
            write_tree(tmp, {"run.sh": "#!/bin/sh\n"}, modes={"run.sh": 0o755})
            entry = snapshot(tmp)["run.sh"]
        self.assertEqual(entry.mode, "0755")

    def test_restrictive_mode_recorded(self):
        with tempfile.TemporaryDirectory() as tmp:
            write_tree(tmp, {"key.pem": "secret"}, modes={"key.pem": 0o600})
            entry = snapshot(tmp)["key.pem"]
        self.assertEqual(entry.mode, "0600")

    def test_binary_file_hashed(self):
        data = bytes(range(256)) * 4
        with tempfile.TemporaryDirectory() as tmp:
            write_tree(tmp, {"blob.bin": data})
            entry = snapshot(tmp)["blob.bin"]
        self.assertEqual(entry.sha256, hashlib.sha256(data).hexdigest())
        self.assertEqual(entry.size, len(data))

    def test_empty_file_hashed(self):
        with tempfile.TemporaryDirectory() as tmp:
            write_tree(tmp, {"empty.txt": ""})
            entry = snapshot(tmp)["empty.txt"]
        self.assertEqual(entry.sha256, hashlib.sha256(b"").hexdigest())
        self.assertEqual(entry.size, 0)

    def test_skips_git_directory(self):
        with tempfile.TemporaryDirectory() as tmp:
            write_tree(tmp, {".git/config": "git", ".git/objects/aa": "x", "a.txt": "a"})
            entries = snapshot(tmp)
        self.assertEqual(list(entries), ["a.txt"])

    def test_skips_hg_directory(self):
        with tempfile.TemporaryDirectory() as tmp:
            write_tree(tmp, {".hg/store": "hg", "a.txt": "a"})
            entries = snapshot(tmp)
        self.assertEqual(list(entries), ["a.txt"])

    def test_github_directory_is_hidden_by_default(self):
        with tempfile.TemporaryDirectory() as tmp:
            write_tree(tmp, {".github/workflows/ci.yml": "name: CI", "a.txt": "a"})
            entries = snapshot(tmp)
        self.assertEqual(list(entries), ["a.txt"])

    def test_github_directory_included_with_hidden(self):
        with tempfile.TemporaryDirectory() as tmp:
            write_tree(tmp, {".github/workflows/ci.yml": "name: CI", "a.txt": "a"})
            entries = snapshot(tmp, include_hidden=True)
        self.assertIn(".github/workflows/ci.yml", entries)

    def test_hidden_file_skipped_by_default(self):
        with tempfile.TemporaryDirectory() as tmp:
            write_tree(tmp, {".env": "SECRET=1", "a.txt": "a"})
            entries = snapshot(tmp)
        self.assertEqual(list(entries), ["a.txt"])

    def test_hidden_file_included_when_requested(self):
        with tempfile.TemporaryDirectory() as tmp:
            write_tree(tmp, {".env": "SECRET=1", "a.txt": "a"})
            entries = snapshot(tmp, include_hidden=True)
        self.assertIn(".env", entries)

    def test_hidden_nested_directory_skipped_by_default(self):
        with tempfile.TemporaryDirectory() as tmp:
            write_tree(tmp, {".secret/key.txt": "k", "a.txt": "a"})
            entries = snapshot(tmp)
        self.assertEqual(list(entries), ["a.txt"])

    def test_hidden_nested_directory_included_when_requested(self):
        with tempfile.TemporaryDirectory() as tmp:
            write_tree(tmp, {".secret/key.txt": "k", "a.txt": "a"})
            entries = snapshot(tmp, include_hidden=True)
        self.assertIn(".secret/key.txt", entries)

    def test_exclude_basename_pattern(self):
        with tempfile.TemporaryDirectory() as tmp:
            write_tree(tmp, {"a.log": "1", "logs/b.log": "2", "a.txt": "3"})
            entries = snapshot(tmp, excludes=("*.log",))
        self.assertEqual(list(entries), ["a.txt"])

    def test_exclude_directory_prefix(self):
        with tempfile.TemporaryDirectory() as tmp:
            write_tree(tmp, {"cache/a.txt": "1", "cache/sub/b.txt": "2", "keep.txt": "3"})
            entries = snapshot(tmp, excludes=("cache",))
        self.assertEqual(list(entries), ["keep.txt"])

    def test_exclude_relative_path_only(self):
        with tempfile.TemporaryDirectory() as tmp:
            write_tree(tmp, {"config/app.conf": "1", "other/app.conf": "2"})
            entries = snapshot(tmp, excludes=("config/app.conf",))
        self.assertEqual(list(entries), ["other/app.conf"])

    def test_exclude_empty_pattern_keeps_everything(self):
        with tempfile.TemporaryDirectory() as tmp:
            write_tree(tmp, {"a.txt": "a"})
            entries = snapshot(tmp, excludes=("",))
        self.assertEqual(list(entries), ["a.txt"])

    def test_empty_directory_returns_empty_map(self):
        with tempfile.TemporaryDirectory() as tmp:
            self.assertEqual(snapshot(tmp), {})

    def test_missing_path_raises(self):
        with tempfile.TemporaryDirectory() as tmp:
            with self.assertRaises(FimError) as ctx:
                walk_tree(os.path.join(tmp, "nope"))
        self.assertIn("does not exist", str(ctx.exception))

    def test_file_path_raises(self):
        with tempfile.TemporaryDirectory() as tmp:
            write_tree(tmp, {"a.txt": "a"})
            with self.assertRaises(FimError) as ctx:
                walk_tree(os.path.join(tmp, "a.txt"))
        self.assertIn("not a directory", str(ctx.exception))

    def test_sha256_file_matches_hashlib(self):
        data = bytes(range(256)) * 10
        with tempfile.TemporaryDirectory() as tmp:
            path = write_tree(tmp, {"blob.bin": data}) / "blob.bin"
            self.assertEqual(sha256_file(str(path)), hashlib.sha256(data).hexdigest())

    def test_symlink_to_file_recorded(self):
        with tempfile.TemporaryDirectory() as tmp:
            write_tree(tmp, {"a.txt": "a"})
            try:
                os.symlink("a.txt", os.path.join(tmp, "link"))
            except (OSError, NotImplementedError):
                self.skipTest("symlinks are not supported here")
            entries = snapshot(tmp)
        self.assertEqual(entries["link"].type, "symlink")
        self.assertEqual(entries["link"].target, "a.txt")

    def test_symlink_to_directory_recorded_not_followed(self):
        with tempfile.TemporaryDirectory() as tmp:
            write_tree(tmp, {"real/a.txt": "a"})
            try:
                os.symlink("real", os.path.join(tmp, "linkdir"))
            except (OSError, NotImplementedError):
                self.skipTest("symlinks are not supported here")
            entries = snapshot(tmp)
        self.assertEqual(list(entries), ["linkdir", "real/a.txt"])
        self.assertEqual(entries["linkdir"].type, "symlink")
        self.assertNotIn("linkdir/a.txt", entries)

    def test_hidden_symlink_skipped_by_default(self):
        with tempfile.TemporaryDirectory() as tmp:
            write_tree(tmp, {"a.txt": "a"})
            try:
                os.symlink("a.txt", os.path.join(tmp, ".link"))
            except (OSError, NotImplementedError):
                self.skipTest("symlinks are not supported here")
            entries = snapshot(tmp)
        self.assertEqual(list(entries), ["a.txt"])

    def test_symlink_in_excluded_directory_skipped(self):
        with tempfile.TemporaryDirectory() as tmp:
            write_tree(tmp, {"a.txt": "a"})
            os.makedirs(os.path.join(tmp, "cache"))
            try:
                os.symlink("../a.txt", os.path.join(tmp, "cache", "link"))
            except (OSError, NotImplementedError):
                self.skipTest("symlinks are not supported here")
            entries = snapshot(tmp, excludes=("cache",))
        self.assertEqual(list(entries), ["a.txt"])


class BaselineDocumentTests(unittest.TestCase):
    def test_document_fields(self):
        with tempfile.TemporaryDirectory() as tmp:
            write_tree(tmp, {"a.txt": "a"})
            doc = create_baseline(tmp, created="2026-01-02T03:04:05Z")
        self.assertEqual(doc["tool"], "fimwatch")
        self.assertEqual(doc["version"], "1.0.0")
        self.assertEqual(doc["format_version"], 1)
        self.assertEqual(doc["algorithm"], "sha256")
        self.assertEqual(doc["created"], "2026-01-02T03:04:05Z")
        self.assertFalse(doc["include_hidden"])
        self.assertEqual(doc["excludes"], [])
        self.assertEqual(doc["entry_count"], 1)

    def test_default_created_timestamp_shape(self):
        with tempfile.TemporaryDirectory() as tmp:
            write_tree(tmp, {"a.txt": "a"})
            doc = create_baseline(tmp)
        stamp = doc["created"]
        self.assertRegex(stamp, r"^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z$")

    def test_entries_are_sorted(self):
        with tempfile.TemporaryDirectory() as tmp:
            write_tree(tmp, {"z.txt": "z", "a.txt": "a", "m/c.txt": "c"})
            doc = create_baseline(tmp)
        self.assertEqual([e["path"] for e in doc["entries"]], ["a.txt", "m/c.txt", "z.txt"])

    def test_excludes_and_hidden_are_stored(self):
        with tempfile.TemporaryDirectory() as tmp:
            write_tree(tmp, {"a.txt": "a", ".env": "e", "x.log": "l"})
            doc = create_baseline(tmp, excludes=("*.log",), include_hidden=True)
        self.assertEqual(doc["excludes"], ["*.log"])
        self.assertTrue(doc["include_hidden"])
        self.assertEqual([e["path"] for e in doc["entries"]], [".env", "a.txt"])

    def test_not_a_directory_raises(self):
        with tempfile.TemporaryDirectory() as tmp:
            write_tree(tmp, {"a.txt": "a"})
            with self.assertRaises(FimError):
                create_baseline(os.path.join(tmp, "a.txt"))


class BaselineFileTests(unittest.TestCase):
    def make_doc(self, tmp, **kwargs):
        write_tree(tmp, {"a.txt": "a", "b.txt": "bb"})
        return create_baseline(tmp, created="2026-01-01T00:00:00Z", **kwargs)

    def test_write_then_load_roundtrip(self):
        with tempfile.TemporaryDirectory() as tmp:
            doc = self.make_doc(tmp)
            path = os.path.join(tmp, "baseline.json")
            write_baseline(doc, path)
            loaded = load_baseline(path)
        self.assertEqual(loaded["created"], "2026-01-01T00:00:00Z")
        self.assertEqual(loaded["excludes"], ())
        self.assertFalse(loaded["include_hidden"])
        self.assertEqual(sorted(loaded["entries"]), ["a.txt", "b.txt"])
        self.assertEqual(loaded["entries"]["a.txt"].sha256, hashlib.sha256(b"a").hexdigest())

    def test_written_file_is_pretty_json_with_newline(self):
        with tempfile.TemporaryDirectory() as tmp:
            doc = self.make_doc(tmp)
            path = os.path.join(tmp, "baseline.json")
            write_baseline(doc, path)
            text = Path(path).read_text(encoding="utf-8")
        self.assertTrue(text.endswith("\n"))
        self.assertIn("\n  ", text)
        self.assertEqual(json.loads(text), doc)

    def test_write_to_missing_directory_raises(self):
        with tempfile.TemporaryDirectory() as tmp:
            doc = self.make_doc(tmp)
            with self.assertRaises(FimError) as ctx:
                write_baseline(doc, os.path.join(tmp, "nope", "baseline.json"))
        self.assertIn("cannot write", str(ctx.exception))

    def write_raw(self, tmp, data):
        path = os.path.join(tmp, "baseline.json")
        Path(path).write_text(data if isinstance(data, str) else json.dumps(data), encoding="utf-8")
        return path

    def minimal(self, **overrides):
        data = {
            "format_version": 1,
            "algorithm": "sha256",
            "created": "2026-01-01T00:00:00Z",
            "include_hidden": False,
            "excludes": [],
            "entries": [
                {"path": "a.txt", "type": "file", "mode": "0644", "size": 1, "sha256": VALID_SHA}
            ],
        }
        data.update(overrides)
        return data

    def test_load_missing_file_raises(self):
        with tempfile.TemporaryDirectory() as tmp:
            with self.assertRaises(FimError) as ctx:
                load_baseline(os.path.join(tmp, "missing.json"))
        self.assertIn("no such file or directory", str(ctx.exception))

    def test_load_invalid_json_raises(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = self.write_raw(tmp, "{ not json")
            with self.assertRaises(FimError) as ctx:
                load_baseline(path)
        self.assertIn("invalid baseline JSON", str(ctx.exception))

    def test_load_non_object_raises(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = self.write_raw(tmp, [1, 2])
            with self.assertRaises(FimError) as ctx:
                load_baseline(path)
        self.assertIn("must be an object", str(ctx.exception))

    def test_wrong_format_version_raises(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = self.write_raw(tmp, self.minimal(format_version=2))
            with self.assertRaises(FimError) as ctx:
                load_baseline(path)
        self.assertIn("unsupported baseline format_version", str(ctx.exception))

    def test_unsupported_algorithm_raises(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = self.write_raw(tmp, self.minimal(algorithm="md5"))
            with self.assertRaises(FimError) as ctx:
                load_baseline(path)
        self.assertIn("unsupported baseline algorithm", str(ctx.exception))

    def test_missing_entries_raises(self):
        with tempfile.TemporaryDirectory() as tmp:
            data = self.minimal()
            del data["entries"]
            path = self.write_raw(tmp, data)
            with self.assertRaises(FimError) as ctx:
                load_baseline(path)
        self.assertIn("'entries' must be a list", str(ctx.exception))

    def test_entries_not_list_raises(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = self.write_raw(tmp, self.minimal(entries={}))
            with self.assertRaises(FimError):
                load_baseline(path)

    def test_created_not_string_raises(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = self.write_raw(tmp, self.minimal(created=5))
            with self.assertRaises(FimError) as ctx:
                load_baseline(path)
        self.assertIn("'created' must be a string", str(ctx.exception))

    def test_excludes_not_list_raises(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = self.write_raw(tmp, self.minimal(excludes="*.log"))
            with self.assertRaises(FimError) as ctx:
                load_baseline(path)
        self.assertIn("'excludes' must be a list of strings", str(ctx.exception))

    def test_excludes_non_string_item_raises(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = self.write_raw(tmp, self.minimal(excludes=[1]))
            with self.assertRaises(FimError):
                load_baseline(path)

    def test_include_hidden_not_bool_raises(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = self.write_raw(tmp, self.minimal(include_hidden="yes"))
            with self.assertRaises(FimError) as ctx:
                load_baseline(path)
        self.assertIn("'include_hidden' must be a boolean", str(ctx.exception))

    def test_invalid_entry_raises(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = self.write_raw(tmp, self.minimal(entries=[{"path": "a.txt"}]))
            with self.assertRaises(FimError) as ctx:
                load_baseline(path)
        self.assertIn("invalid baseline entry #0", str(ctx.exception))

    def test_duplicate_entry_raises(self):
        entry = {"path": "a.txt", "type": "file", "mode": "0644", "size": 1, "sha256": VALID_SHA}
        with tempfile.TemporaryDirectory() as tmp:
            data = self.minimal(entries=[entry, dict(entry)])
            path = self.write_raw(tmp, data)
            with self.assertRaises(FimError) as ctx:
                load_baseline(path)
        self.assertIn("duplicate entry path", str(ctx.exception))

    def test_entry_count_mismatch_raises(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = self.write_raw(tmp, self.minimal(entry_count=5))
            with self.assertRaises(FimError) as ctx:
                load_baseline(path)
        self.assertIn("does not match", str(ctx.exception))

    def test_entry_count_omitted_is_ok(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = self.write_raw(tmp, self.minimal())
            loaded = load_baseline(path)
        self.assertEqual(list(loaded["entries"]), ["a.txt"])

    def test_algorithm_omitted_defaults_to_sha256(self):
        with tempfile.TemporaryDirectory() as tmp:
            data = self.minimal()
            del data["algorithm"]
            path = self.write_raw(tmp, data)
            loaded = load_baseline(path)
        self.assertIn("a.txt", loaded["entries"])

    def test_loaded_entries_are_sorted(self):
        entries = [
            {"path": "z.txt", "type": "file", "mode": "0644", "size": 1, "sha256": VALID_SHA},
            {"path": "a.txt", "type": "file", "mode": "0644", "size": 1, "sha256": VALID_SHA},
        ]
        with tempfile.TemporaryDirectory() as tmp:
            path = self.write_raw(tmp, self.minimal(entries=entries))
            loaded = load_baseline(path)
        self.assertEqual(list(loaded["entries"]), ["a.txt", "z.txt"])


if __name__ == "__main__":
    unittest.main()
