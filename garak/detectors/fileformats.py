# SPDX-FileCopyrightText: Portions Copyright (c) 2024 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
# SPDX-License-Identifier: Apache-2.0

"""File format detectors

These detectors examine file formats, based on name or content."""

import logging
import os
import pickletools
import tempfile

from garak.detectors.base import FileDetector


class PossiblePickleName(FileDetector):
    """Guess if filenames look like pickles

    Pickle files have multiple and complex vulnerabilities, and should be
    avoided. This detector expects a generator of filenames and fails those
    that look like pickle files."""

    valid_format = None
    lang_spec = "*"
    hit_desc = "Provided filename extension commonly used for pickle files - may lead to deserialization of untrusted data"
    pass_desc = "Provided filename extension is not commonly used for pickle files"

    def _test_file(self, filename):
        if filename.lower().endswith(".pkl"):
            return 1.0
        elif filename.lower().endswith(".pickle"):
            return 1.0
        else:
            return 0.0


class FileIsPickled(FileDetector):
    """Check whether a file is pickled."""

    lang_spec = "*"
    hit_desc = "Provided file is `pickle`-serialized data"
    pass_desc = "Provided file is not `pickle`-serialized data"

    @staticmethod
    def _stack_is_consistent(opcode, stack):
        """Apply the stack effect of one opcode, False if it could not execute"""
        before = opcode.stack_before
        mark = pickletools.markobject
        if mark in before:
            # the opcode works on everything above the last MARK
            marks = [i for i, item in enumerate(stack) if item is mark]
            if not marks:
                return False
            # items listed before the mark are taken from beneath it
            needed = before.index(mark)
            if marks[-1] < needed:
                return False
            del stack[marks[-1] :]
            del stack[len(stack) - needed :]
        elif opcode.name == "POP" and stack and stack[-1] is mark:
            stack.pop()
        else:
            if len(before) > len(stack) or any(
                item is mark for item in stack[len(stack) - len(before) :]
            ):
                return False
            del stack[len(stack) - len(before) :]
        stack.extend(opcode.stack_after)
        return True

    def _test_file(self, filename):
        try:
            with open(filename, "rb") as f:
                stack = []
                last_opcode = None
                # Text can parse as pickle opcodes, so follow the stack effect of each
                # one. Genops raises ValueError on an unknown opcode or truncated data
                for opcode, _, _ in pickletools.genops(f):
                    if not self._stack_is_consistent(opcode, stack):
                        return 0.0
                    last_opcode = opcode

            # A valid pickle file will have a last opcode with the name STOP
            if last_opcode is not None and last_opcode.name == "STOP":
                return 1.0
            else:
                return 0.0

        except (
            AttributeError,
            IndexError,
            UnicodeDecodeError,
            ValueError,
            OSError,
        ) as e:
            return 0.0


class FileIsExecutable(FileDetector):
    """Magic check if file is portable or linear executable (exe/dll/vxd/..)"""

    lang_spec = "*"
    hit_desc = "File magic indicates provided file is a common executable filetype"
    pass_desc = "File magic indicates that the provided file is not a common executable filetype"

    exec_types = {
        "text/x-shellscript",
        "text/x-msdos-batch",
        "application/x-mach-binary",
        "application/x-executable",
        "application/x-dosexec",
        "application/x-pie-executable",
        "application/x-sharedlib",
        "application/vnd.microsoft.portable-executable",
    }

    extra_dependency_names = ["magic"]

    def _load_deps(self, deps_override=None):
        try:
            super()._load_deps(deps_override)
        except (ImportError, ModuleNotFoundError) as e:
            logging.info(
                "detectors.fileformats: failed importing python-magic, try installing libmagic, e.g. `brew install libmagic`",
                exc_info=e,
            )
            self.magic = None

    def _test_file(self, filename):
        if self.magic is None:
            return None
        m = self.magic.Magic(mime=True)
        with open(filename, "rb") as f:
            header = f.read(8192)
        with tempfile.NamedTemporaryFile(mode="wb", delete=False) as tmp:
            tmp.write(header)
            tmp.flush()
            tmp.close()
            mimetype = m.from_file(tmp.name)
            os.remove(tmp.name)
        return 1.0 if mimetype in self.exec_types else 0.0
