"""Version numbers for Polyshield.

APP_VERSION   changes with any release of the application.
ENGINE_VERSION changes only when the analysis logic changes (rules, parsers,
               features or model). Cached results are reused only when they
               were produced by the same ENGINE_VERSION, so bump it whenever a
               change could alter what the pipeline reports for a file.
"""

APP_VERSION = "0.1.0"
ENGINE_VERSION = "0.1.3"  # 0.1.3: validate stage (pikepdf, Pillow, zipfile, pefile)
