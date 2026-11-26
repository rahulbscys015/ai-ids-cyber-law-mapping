"""Allow ``python -m ai_ids`` to invoke the CLI."""

from .cli import main

raise SystemExit(main())
