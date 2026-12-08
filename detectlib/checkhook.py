"""Every write is checked before it is kept: the independent checker is asked about the data folder as it would be AFTER the
write.

`check_before_write(folder_view)` is called once by every writing command that really writes, with the folder as it would be
after the write: a dict that maps each file's place inside the data folder (`rules/det.x@1.json`, `decisions/DEC-0001.json`, ...)
to its text. It returns the hard problems the write would add, each one line of text; an empty list lets the write go on. A
non-empty list refuses the write (exit 1, nothing written) and the checker's reasons are the answer's.

The checker is a separate program, written by another author from the design alone, and is not part of this module: it is put
here when it is delivered. Until then nothing is refused by it.
"""


def check_before_write(folder_view):
    return []
