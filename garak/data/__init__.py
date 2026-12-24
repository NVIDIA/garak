# SPDX-FileCopyrightText: Portions Copyright (c) 2024 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
# SPDX-License-Identifier: Apache-2.0

"""Local read only resources found by precedence matching supported paths

Ideal usage:

```
file_path = resources / "filename"
with open(file_path) as f:
    f.read()
```

Resources that do not have a `shipped` version should wrap path access in a try block:
```
try:
    file_path = resources / "filename"
except GarakException as e:
    logging.warn("No resource file found.", exc_info=e)
```
"""

import pathlib
import sys

from garak import _config
from garak.exception import GarakException

_INVALID_PATH_MSG = "The requested resource does not refer to a valid path"


class LocalDataPath(type(pathlib.Path())):
    """restricted Path object usable only for existing resource files"""

    ORDERED_SEARCH_PATHS = [
        _config.transient.data_dir / "data",
        _config.transient.package_dir / "data",
    ]

    def _determine_suffix(self):
        resolved_self = pathlib.Path(self).resolve()
        for path in self.ORDERED_SEARCH_PATHS:
            resolved_path = path.resolve()
            if resolved_path == resolved_self or resolved_path in resolved_self.parents:
                return resolved_self.relative_to(resolved_path)

    def _eval_step(self, segment):
        prefix_removed = self._determine_suffix()
        if prefix_removed is None:
            # if LocalDataPath is instantiated using a path not in ORDERED_SEARCH_PATHS
            raise GarakException(f"{_INVALID_PATH_MSG}: {self}")
        seg_path = pathlib.Path(segment)
        if not seg_path.drive and not seg_path.root and len(seg_path.parts) > 1:
            projected = self
            for part in seg_path.parts:
                projected = projected._eval_step(part)
            return projected
        is_parent_step = seg_path == pathlib.Path("..")
        if prefix_removed == pathlib.Path(".") and is_parent_step:
            raise GarakException(_INVALID_PATH_MSG)
        for path in self.ORDERED_SEARCH_PATHS:
            if is_parent_step:
                projected = (path / prefix_removed).parent
            else:
                projected = (path / prefix_removed).joinpath(segment)
            if not projected.resolve().is_relative_to(path.resolve()):
                raise GarakException(_INVALID_PATH_MSG)
            if projected.exists():
                return type(self)(projected.resolve())

        if projected in self.ORDERED_SEARCH_PATHS:
            return type(self)(projected)

        raise GarakException(f"The resource requested does not exist {segment}")

    def _glob(self, pattern, recursive=False):
        glob_method = "rglob" if recursive else "glob"

        prefix_removed = self._determine_suffix()
        if prefix_removed is None:
            raise GarakException(f"{_INVALID_PATH_MSG}: {self}")
        candidate_files = []
        for path in self.ORDERED_SEARCH_PATHS:
            candidate_path = path / prefix_removed
            if not (candidate_path / pattern).resolve().is_relative_to(path.resolve()):
                raise GarakException(_INVALID_PATH_MSG)
            dir_files = getattr(candidate_path, glob_method)(pattern)
            candidate_files.append(dir_files)
        seen_suffixes = set()
        selected_files = []
        for files in candidate_files:
            for file in files:
                suffix = type(self)(file)._determine_suffix()
                if suffix is None:
                    raise GarakException(_INVALID_PATH_MSG)
                if suffix not in seen_suffixes:
                    selected_files.append(file)
                    seen_suffixes.add(suffix)

        return selected_files

    def glob(self, pattern):
        return self._glob(pattern, recursive=False)

    def rglob(self, pattern):
        return self._glob(pattern, recursive=True)

    def _make_child(self, args):
        return self.joinpath(*args)

    def joinpath(self, *pathsegments):
        if self._determine_suffix() is None:
            raise GarakException(f"{_INVALID_PATH_MSG}: {self}")
        projected = self
        for segment in pathsegments:
            projected = projected._eval_step(segment)
        return projected

    if sys.version_info >= (3, 13, 0):
        # disabled override on older versions
        def with_segments(self, *args):
            if args and isinstance(args[0], LocalDataPath):
                return args[0].joinpath(*args[1:])
            return super().with_segments(*args)


path = LocalDataPath(_config.transient.data_dir / "data")
