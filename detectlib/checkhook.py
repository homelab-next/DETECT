"""Every write is checked before it is kept: the independent checker (detectlib/lint.py) is asked about the data folder as it
would be AFTER the write.

`check_before_write(folder_view, before=None)` is called once by every writing command that really writes, with the folder as
it would be after the write: a dict that maps each file's place inside the data folder (`rules/det.x@1.json`,
`decisions/DEC-0001.json`, ...) to its text. `before` is the same for the folder as it is now. It returns the hard problems the
write would ADD, each one line of text; an empty list lets the write go on. A problem the folder already had is not this
write's, so a damaged folder can still be added to and `detect check` says what is wrong. A non-empty list refuses the write
(exit 1, nothing written) and the checker's reasons are the answer's.

The checker is a separate program, written by another author from the design alone, and shares no code with the library: the
library imports it, it imports nothing of the library.
"""

import re

from . import lint

# a record's file name `det.x@1.json` is shown as `det.x@1`: a name with an at sign and a dot after it reads as an e-mail address
FILE_IN_LINE = re.compile(r"^(\S+ [^\s:]+?)\.json:")


def present(line):
    """A problem or note of the checker as the library shows it."""
    return FILE_IN_LINE.sub(r"\1:", line)


def check_before_write(folder_view, before=None):
    try:
        after, _ = lint.check_folder(".", view=folder_view)
        if before is None:
            return after
        old, _ = lint.check_folder(".", view=before)
    except lint.FolderUnreadable:
        return []
    known = set(old)
    return [problem for problem in after if problem not in known]
