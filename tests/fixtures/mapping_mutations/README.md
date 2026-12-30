# Requests mapping-view fixtures

`parent.txt` and `repair.txt` are verbatim LF-normalized `merge_setting` function slices from `requests/sessions.py` in [Requests PR2737](https://github.com/psf/requests/pull/2737):

- Parent: c7c26fb8eb60a181795c9a39c41519bc0263b8a1
- Repair: 4947cd01ae4ebcfb1ce97345d1e9232c331331da

`compat.txt` is the unchanged complete provider from both revisions. Preserve exact bytes: its hash establishes the Python 3 collections.OrderedDict export. Requests Apache 2.0 license is included. Tests prepend one import to function slices for scanner checks; these are not full application replays.

The manifest records fixture, full sessions.py and full Python-package fingerprints. The package digest appends each sorted POSIX relative .py path, NUL and binary SHA-256 digest to a SHA-256 accumulator. The opt-in application replay uses full unchanged archives.
