# The rows' close-out campaigns

The darwin chunk (the Seatbelt row, landed from `3b0c5f8` to `123ef8f`)
and the windows chunk (the AppContainer row, from `123ef8f` on) each
closed without a completed `gomutant run` campaign over their
Linux-reachable deltas. The darwin chunk's run was aborted by a tree
change under measurement and then killed by the system for memory.
The windows chunk's could not start because the mutation server was
unreachable for the session that closed it, and a campaign is started
only when requested. Each chunk's invariants have their witnesses (the
darwin row's and windows row's own tests on CI, plus hand probes over
the portable resolution killed by `TestBarred`), but their
Linux-reachable deltas have no survivor list.

Resolution: one campaign covers both (`gomutant run --changed 3b0c5f8`
on Linux, since the darwin and windows files have no Linux oracle and
are outside its reach), and every survivor is dispositioned by
strengthening a vacuous or missing test rather than retaining a
mutation.

Lands: `gomutant run --changed 3b0c5f8` completed and its survivors
dispositioned.
