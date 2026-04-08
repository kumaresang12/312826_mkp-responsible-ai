"""
Package-level initialization for the `agents` package.

This module configures early, global logging and warning filters so that
noisy third-party libraries (e.g. Great Expectations) and deprecation
notices (e.g. FastAPI `on_event`) don't flood developer consoles by
default. To re-enable verbose output set the environment variable
`RAI_VERBOSE_LOGS=1` before starting the services.
"""
import os
import warnings
import logging

# Only apply suppression when the developer hasn't explicitly asked for
# verbose logs. Useful during local development to reduce noise.
_VERBOSE = os.getenv("RAI_VERBOSE_LOGS", "0") not in ("1", "true", "True")
if _VERBOSE:
	# Suppress DeprecationWarning messages (like FastAPI on_event deprecation)
	warnings.filterwarnings("ignore", category=DeprecationWarning)

	# Reduce Great Expectations verbosity (its docs/decorator machinery is noisy)
	try:
		logging.getLogger("great_expectations").setLevel(logging.WARNING)
		logging.getLogger("great_expectations._docs_decorators").setLevel(logging.WARNING)
		logging.getLogger("great_expectations.expectations.registry").setLevel(logging.ERROR)
		# Prevent propagation to the root logger to avoid duplicates
		logging.getLogger("great_expectations").propagate = False
	except Exception:
		# Best-effort only; do not raise import-time errors
		pass

	# Optionally quiet other noisy libraries (add as needed)
	try:
		logging.getLogger("pdfminer").setLevel(logging.WARNING)
	except Exception:
		pass

	# Quiet presidio-analyzer (PII detection) messages that are noisy during
	# startup. If you want to keep presidio info/warnings, set
	# `RAI_VERBOSE_LOGS=1` in the environment before starting services.
	try:
		logging.getLogger("presidio-analyzer").setLevel(logging.WARNING)
		logging.getLogger("presidio-analyzer").propagate = False
		logging.getLogger("presidio_analyzer").setLevel(logging.WARNING)
		logging.getLogger("presidio_analyzer").propagate = False
	except Exception:
		pass

# Export nothing special; this file just runs at package import time

