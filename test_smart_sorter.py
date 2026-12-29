import contextlib
import io
import json
import os
import shutil
import tempfile
import unittest
from pathlib import Path
from unittest import mock

import smart_sorter as ss

REAL_LINK = os.link
REAL_UNLINK = os.unlink


def make_dir_link(link: Path, target: Path) -> bool:
    """Create a junction (Windows) or directory symlink. False if impossible."""
    try:
        if os.name == "nt":
            import _winapi
            _winapi.CreateJunction(str(target), str(link))
        else:
            os.symlink(target, link, target_is_directory=True)
        return True
    except (OSError, NotImplementedError, ImportError, AttributeError):
        try:
            os.symlink(target, link, target_is_directory=True)
            return True
        except (OSError, NotImplementedError):
            return False


class SorterTests(unittest.TestCase):
    def setUp(self):
        self._td = tempfile.TemporaryDirectory()
        self.addCleanup(self._td.cleanup)
        self.base = Path(os.path.realpath(self._td.name))
        self.root = self.base / "root"
        self.root.mkdir()

    def make(self, name, data=b"x"):
        p = self.root / name
        p.write_bytes(data)
        return p

    def plan(self):
        root, entries = ss.build_plan(self.root)
        return ss.plan_id(root, entries)

    def run_apply(self):
        return ss.apply_plan(self.root, self.plan())

    def snapshot(self):
        return {p.relative_to(self.root).as_posix() for p in self.root.rglob("*") if p.is_file()}

    def user_files(self):
        return {s for s in self.snapshot() if not s.startswith(ss.RESERVED_DIR)}

    def link_dir(self, link, target):
        if not make_dir_link(link, target):
            self.skipTest("cannot create junction/symlink here")
        self.addCleanup(lambda: os.path.lexists(link) and os.rmdir(link))

    # ---- basics -------------------------------------------------------
    def test_classification_case_insensitive(self):
        self.assertEqual(ss.classify("A.JPG"), "Images")
        self.assertEqual(ss.classify("b.Pdf"), "Documents")
        self.assertEqual(ss.classify("noext"), "Other")
        self.assertEqual(ss.classify("x.unknown"), "Other")
        for cat in ("Images", "Documents", "Spreadsheets", "Audio", "Video", "Archives", "Code", "Other"):
            self.assertIn(cat, ss.CATEGORY_NAMES)

    def test_preview_is_dry_run_and_skips(self):
        self.make("a.txt")
        self.make(".hidden.txt")
        (self.root / "sub").mkdir()
        (self.root / "sub" / "deep.txt").write_text("d")
        before = self.snapshot()
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            self.assertEqual(ss.main([str(self.root)]), 0)  # default = preview
        self.assertEqual(before, self.snapshot())
        self.assertIn("a.txt", out.getvalue())
        self.assertNotIn("hidden", out.getvalue())
        self.assertNotIn("deep", out.getvalue())

    def test_print_plan_uses_stdout_at_call_time(self):
        self.make("a.txt")
        root, entries = ss.build_plan(self.root)
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            ss.print_plan(root, entries)
        self.assertIn("a.txt", out.getvalue())

    def test_symlink_skipped(self):
        target = self.make("real.txt")
        try:
            os.symlink(target, self.root / "link.txt")
        except (OSError, NotImplementedError):
            self.skipTest("symlinks unavailable")
        _, entries = ss.build_plan(self.root)
        self.assertEqual([e["src"] for e in entries], ["real.txt"])

    def test_apply_without_confirmation_refused(self):
        self.make("a.txt")
        with self.assertRaises(ss.SorterError):
            ss.apply_plan(self.root, None)
        with contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(io.StringIO()):
            self.assertEqual(ss.main(["apply", str(self.root)]), 2)
        self.assertEqual(self.snapshot(), {"a.txt"})

    def test_collisions_never_overwrite(self):
        (self.root / "Documents").mkdir()
        (self.root / "Documents" / "a.txt").write_bytes(b"old")
        self.make("a.txt", b"new")
        self.run_apply()
        self.assertEqual((self.root / "Documents" / "a.txt").read_bytes(), b"old")
        self.assertEqual((self.root / "Documents" / "a (1).txt").read_bytes(), b"new")

    def test_apply_and_undo_roundtrip(self):
        self.make("a.txt", b"1")
        self.make("b.PNG", b"2")
        self.make("c", b"3")
        before = self.snapshot()
        r = self.run_apply()
        self.assertEqual(r["moved"], 3)
        self.assertEqual(self.snapshot(), {"Documents/a.txt", "Images/b.PNG", "Other/c",
                                           f".smart_sorter/{r['batch']}.json"})
        u = ss.undo_batch(self.root)
        self.assertEqual(u["restored"], 3)
        self.assertEqual(self.user_files(), before)
        for cat in ("Documents", "Images", "Other"):  # category folders are preserved
            self.assertTrue((self.root / cat).is_dir())
        with self.assertRaises(ss.SorterError):  # nothing left to undo
            ss.undo_batch(self.root)

    def test_existing_folders_preserved(self):
        (self.root / "Audio").mkdir()  # empty, pre-existing
        (self.root / "Documents").mkdir()
        (self.root / "Documents" / "keep.txt").write_bytes(b"keep")
        self.make("a.txt")
        self.run_apply()
        ss.undo_batch(self.root)
        self.assertTrue((self.root / "Audio").is_dir())
        self.assertEqual((self.root / "Documents" / "keep.txt").read_bytes(), b"keep")
        self.assertTrue((self.root / "a.txt").exists())

    # ---- plan binding -------------------------------------------------
    def test_change_between_preview_and_apply_rejected(self):
        self.make("a.txt", b"1")
        pid = self.plan()
        self.make("a.txt", b"changed size")
        with self.assertRaises(ss.SorterError):
            ss.apply_plan(self.root, pid)
        self.make("new.txt")
        with self.assertRaises(ss.SorterError):
            ss.apply_plan(self.root, pid)
        self.assertEqual(self.snapshot(), {"a.txt", "new.txt"})

    def test_same_size_same_mtime_content_change_rejected(self):
        p = self.make("a.txt", b"1")
        pid = self.plan()
        st = os.stat(p)
        p.write_bytes(b"2")
        os.utime(p, ns=(st.st_atime_ns, st.st_mtime_ns))
        with self.assertRaises(ss.SorterError):
            ss.apply_plan(self.root, pid)
        self.assertEqual(self.snapshot(), {"a.txt"})
        self.assertEqual(p.read_bytes(), b"2")

    def test_root_mismatch(self):
        self.make("a.txt")
        root_a, entries = ss.build_plan(self.root)
        other = self.base / "other"
        other.mkdir()
        self.assertNotEqual(ss.plan_id(root_a, entries), ss.plan_id(other, entries))
        (other / "a.txt").write_bytes(b"x")
        with self.assertRaises(ss.SorterError):
            ss.apply_plan(other, ss.plan_id(root_a, entries))
        self.assertEqual({p.name for p in other.iterdir()}, {"a.txt"})

    def test_journal_from_other_root_rejected(self):
        self.make("a.txt")
        batch = self.run_apply()["batch"]
        other = self.base / "other"
        (other / ss.RESERVED_DIR).mkdir(parents=True)
        name = f"{batch}.json"
        shutil.copyfile(self.root / ss.RESERVED_DIR / name, other / ss.RESERVED_DIR / name)
        with self.assertRaises(ss.SorterError):
            ss.undo_batch(other, batch)

    # ---- journal ------------------------------------------------------
    def test_journal_written_before_any_move(self):
        self.make("a.txt", b"1")
        self.make("b.txt", b"2")
        seen = []

        real = ss.move_no_overwrite

        def spy2(src, dst):
            if not seen:
                j = ss.load_journal(self.root, None)
                seen.append(j)
                self.assertEqual({m["src"] for m in j["moves"]}, {"a.txt", "b.txt"})
                for m in j["moves"]:
                    for k in ("sha256", "size", "mtime_ns", "dev", "ino"):
                        self.assertIn(k, m)
            return real(src, dst)
        with mock.patch.object(ss, "move_no_overwrite", spy2):
            r = self.run_apply()
        self.assertEqual(r["moved"], 2)
        self.assertEqual(len(seen), 1)

    def test_journal_failure_before_movement(self):
        self.make("a.txt")
        self.make("b.png")
        pid = self.plan()
        with mock.patch("os.fsync", side_effect=OSError("disk full")):
            with self.assertRaises(ss.SorterError):
                ss.apply_plan(self.root, pid)
        self.assertEqual(self.snapshot(), {"a.txt", "b.png"})
        self.assertFalse((self.root / "Documents").exists())
        self.assertEqual(list((self.root / ss.RESERVED_DIR).iterdir()), [])  # no temp left over

    def test_journal_unsupported_link_fails_closed(self):
        self.make("a.txt")
        pid = self.plan()
        with mock.patch("os.link", side_effect=OSError("no links")):
            with self.assertRaises(ss.SorterError):
                ss.apply_plan(self.root, pid)
        self.assertEqual(self.snapshot(), {"a.txt"})

    def test_initial_journal_never_overwrites(self):
        d = self.root / ss.RESERVED_DIR
        d.mkdir()
        j = {"version": ss.JOURNAL_VERSION, "batch": "20240101-000000-abcdef01",
             "root": str(self.root), "moves": [], "undone": []}
        ss.write_journal(self.root, j, initial=True)
        path = d / f"{j['batch']}.json"
        first = path.read_bytes()
        j2 = dict(j, created="different")
        with self.assertRaises(ss.SorterError):
            ss.write_journal(self.root, j2, initial=True)
        self.assertEqual(path.read_bytes(), first)
        self.assertEqual([p.name for p in d.iterdir()], [path.name])

    def test_temp_name_collision_does_not_remove_existing_file(self):
        self.make("a.txt")
        d = self.root / ss.RESERVED_DIR
        d.mkdir()
        name = "a" * 32
        existing = d / (".tmp-" + name)
        existing.write_bytes(b"keep")
        pid = self.plan()
        with mock.patch.object(ss.secrets, "token_hex", side_effect=["b"*8, name]):
            with self.assertRaises(ss.SorterError):
                ss.apply_plan(self.root, pid)
        self.assertEqual(existing.read_bytes(), b"keep")
        self.assertTrue((self.root / "a.txt").is_file())
        self.assertFalse((self.root / "Documents").exists())

    def test_tampered_journal_rejected(self):
        self.make("a.txt")
        batch = self.run_apply()["batch"]
        outside = self.base / "evil.txt"
        outside.write_text("keep")
        path = self.root / ss.RESERVED_DIR / f"{batch}.json"
        orig = json.loads(path.read_text())

        def tamper(fn, fix_checksum=True):
            j = json.loads(json.dumps(orig))
            fn(j)
            if fix_checksum:
                j["checksum"] = ss._journal_checksum(j)
            path.write_text(json.dumps(j))

        cases = [
            lambda j: j["moves"][0].update(src="../evil.txt"),
            lambda j: j["moves"][0].update(src="..\\evil.txt"),
            lambda j: j["moves"][0].update(dst="Documents/../../evil.txt"),
            lambda j: j["moves"][0].update(dst="Nope/a.txt"),
            lambda j: j["moves"][0].update(sha256="zz"),
            lambda j: j["moves"][0].update(src="a.txt:stream"),
        ]
        for fn in cases:
            tamper(fn)
            with self.assertRaises(ss.SorterError):
                ss.undo_batch(self.root, batch)
        tamper(lambda j: j["moves"][0].update(size=99), fix_checksum=False)
        with self.assertRaises(ss.SorterError):
            ss.undo_batch(self.root, batch)
        self.assertEqual(outside.read_text(), "keep")
        self.assertTrue((self.root / "Documents" / "a.txt").exists())

    # ---- unsafe paths -------------------------------------------------
    def test_unsafe_components_rejected(self):
        bad = ["a.txt:stream", "a:b", "CON", "nul.txt", "COM1", "lpt9.log", "a.txt.", "a.txt ",
               "..", ".", "", "a/b", "a\\b", "a\x01b", "q?.txt", "x*.txt"]
        for name in bad:
            with self.assertRaises(ss.SorterError, msg=repr(name)):
                ss.check_component(name)
        for ok in ["a.txt", "report (1).pdf", "console.txt", "x.y.z"]:
            ss.check_component(ok)

    def test_unsafe_root_rejected(self):
        for raw in (str(self.root) + ".", str(self.root) + " ", str(self.root) + ":ads",
                    str(self.base / "nul"), "\\\\?\\" + str(self.root)):
            with self.assertRaises(ss.SorterError, msg=raw):
                ss.validate_root(raw)
        with self.assertRaises(ss.SorterError):
            ss.validate_root(Path(self.root.anchor))

    def test_root_link_or_link_ancestor_rejected(self):
        link = self.base / "linkroot"
        self.link_dir(link, self.root)
        with self.assertRaises(ss.SorterError):
            ss.validate_root(link)
        (self.root / "inner").mkdir()
        with self.assertRaises(ss.SorterError):  # ancestor is a link
            ss.validate_root(link / "inner")

    def test_destination_junction_refused(self):
        self.make("a.txt")
        pid = self.plan()
        outside = self.base / "outside"
        outside.mkdir()
        self.link_dir(self.root / "Documents", outside)
        with self.assertRaises(ss.SorterError):
            ss.apply_plan(self.root, pid)
        self.assertEqual(list(outside.iterdir()), [])
        self.assertTrue((self.root / "a.txt").exists())

    # ---- hard link handling -------------------------------------------
    def test_hardlink_unsupported_no_copy_fallback(self):
        self.make("a.txt", b"data")
        pid = self.plan()

        def fake(src, dst, *a, **k):
            if Path(dst).parent.name in ss.CATEGORY_NAMES:
                raise OSError("hard links unsupported")
            return REAL_LINK(src, dst, *a, **k)
        with mock.patch("os.link", side_effect=fake):
            r = ss.apply_plan(self.root, pid)
        self.assertEqual(r["moved"], 0)
        self.assertEqual(len(r["failed"]), 1)
        self.assertEqual((self.root / "a.txt").read_bytes(), b"data")
        self.assertEqual({s for s in self.user_files()}, {"a.txt"})  # nothing copied
        u = ss.undo_batch(self.root)
        self.assertEqual((u["restored"], u["unmoved"]), (0, 1))

    # ---- interruption / undo by actual state --------------------------
    def test_partial_failure_then_undo(self):
        self.make("a.txt")
        self.make("b.txt")
        real = ss.move_no_overwrite

        def flaky(src, dst):
            if src.name == "b.txt":
                raise OSError("simulated failure")
            return real(src, dst)
        with mock.patch.object(ss, "move_no_overwrite", flaky):
            r = self.run_apply()
        self.assertEqual((r["moved"], len(r["failed"])), (1, 1))
        self.assertTrue((self.root / "b.txt").exists())
        u = ss.undo_batch(self.root)
        self.assertEqual((u["restored"], u["unmoved"], u["skipped"]), (1, 1, []))
        self.assertEqual(self.user_files(), {"a.txt", "b.txt"})

    def test_interrupted_apply_crash_after_first_move(self):
        self.make("a.txt", b"1")
        self.make("b.txt", b"2")
        real = ss.move_no_overwrite
        calls = []

        def crash(src, dst):
            calls.append(src.name)
            if len(calls) == 2:
                raise KeyboardInterrupt
            return real(src, dst)
        pid = self.plan()
        with mock.patch.object(ss, "move_no_overwrite", crash):
            with self.assertRaises(KeyboardInterrupt):
                ss.apply_plan(self.root, pid)
        self.assertEqual(self.user_files(), {"Documents/a.txt", "b.txt"})
        u = ss.undo_batch(self.root)
        self.assertEqual((u["restored"], u["unmoved"], u["skipped"]), (1, 1, []))
        self.assertEqual(self.user_files(), {"a.txt", "b.txt"})

    def test_interrupted_between_link_and_unlink_is_refused_untouched(self):
        self.make("a.txt", b"1")
        pid = self.plan()

        def half(src, dst):
            REAL_LINK(src, dst)
            raise KeyboardInterrupt
        with mock.patch.object(ss, "move_no_overwrite", half):
            with self.assertRaises(KeyboardInterrupt):
                ss.apply_plan(self.root, pid)
        self.assertEqual(self.user_files(), {"a.txt", "Documents/a.txt"})
        u = ss.undo_batch(self.root)
        self.assertEqual(u["restored"], 0)
        self.assertEqual(len(u["skipped"]), 1)
        self.assertEqual(self.user_files(), {"a.txt", "Documents/a.txt"})

    def test_interrupted_undo_rerun(self):
        self.make("a.txt", b"1")
        self.make("b.png", b"2")
        self.run_apply()
        real = ss.move_no_overwrite
        calls = []

        def crash_after_move(src, dst):  # file restored, journal not yet updated
            calls.append(src.name)
            real(src, dst)
            if len(calls) == 1:
                raise KeyboardInterrupt
        with mock.patch.object(ss, "move_no_overwrite", crash_after_move):
            with self.assertRaises(KeyboardInterrupt):
                ss.undo_batch(self.root)
        u = ss.undo_batch(self.root)  # rerun: judged by actual state
        self.assertEqual(u["skipped"], [])
        self.assertEqual(u["restored"] + u["unmoved"], 2)
        self.assertEqual(self.user_files(), {"a.txt", "b.png"})

    def test_interrupted_undo_between_link_and_unlink(self):
        self.make("a.txt", b"1")
        self.run_apply()

        def half(src, dst):
            REAL_LINK(src, dst)
            raise KeyboardInterrupt
        with mock.patch.object(ss, "move_no_overwrite", half):
            with self.assertRaises(KeyboardInterrupt):
                ss.undo_batch(self.root)
        u = ss.undo_batch(self.root)  # both exist -> refuse
        self.assertEqual((u["restored"], len(u["skipped"])), (0, 1))
        self.assertEqual(self.user_files(), {"a.txt", "Documents/a.txt"})

    def test_undo_skips_modified_file(self):
        self.make("a.txt", b"1")
        self.make("b.txt", b"2")
        self.run_apply()
        (self.root / "Documents" / "a.txt").write_bytes(b"edited!")
        u = ss.undo_batch(self.root)
        self.assertEqual(u["restored"], 1)
        self.assertEqual(len(u["skipped"]), 1)
        self.assertEqual((self.root / "Documents" / "a.txt").read_bytes(), b"edited!")
        self.assertTrue((self.root / "b.txt").exists())

    def test_undo_skips_same_size_content_change(self):
        self.make("a.txt", b"1")
        self.run_apply()
        p = self.root / "Documents" / "a.txt"
        st = os.stat(p)
        p.write_bytes(b"2")
        os.utime(p, ns=(st.st_atime_ns, st.st_mtime_ns))
        self.assertEqual(ss.undo_batch(self.root)["restored"], 0)
        self.assertEqual(p.read_bytes(), b"2")

    def test_undo_refuses_unrelated_file_with_same_content(self):
        self.make("a.txt", b"same")
        self.run_apply()
        dst = self.root / "Documents" / "a.txt"
        st = os.stat(dst)
        impostor = self.root / "Documents" / "impostor.tmp"
        impostor.write_bytes(b"same")
        os.utime(impostor, ns=(st.st_atime_ns, st.st_mtime_ns))
        os.replace(impostor, dst)  # identical content/size/mtime, different file identity
        u = ss.undo_batch(self.root)
        self.assertEqual(u["restored"], 0)
        self.assertEqual(len(u["skipped"]), 1)
        self.assertEqual(dst.read_bytes(), b"same")
        self.assertFalse((self.root / "a.txt").exists())

    def test_undo_conflict_refused(self):
        self.make("a.txt", b"1")
        self.run_apply()
        self.make("a.txt", b"occupant")
        u = ss.undo_batch(self.root)
        self.assertEqual(u["restored"], 0)
        self.assertEqual((self.root / "a.txt").read_bytes(), b"occupant")
        self.assertEqual((self.root / "Documents" / "a.txt").read_bytes(), b"1")


if __name__ == "__main__":
    unittest.main()
