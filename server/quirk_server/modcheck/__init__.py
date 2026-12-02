"""Server-side mod check.

The agent walks Minecraft / launcher / user folders and reports every
``.jar`` (hashes, mod metadata, zip entry names matching the spec's hints,
nested jars analysed at any depth, zip-bomb evidence; docs/nested-jars.md)
plus archives containing jars; everything below decides.

Public API:

* :func:`build_mod_scan_spec`: the ``mod_scan`` task spec;
* :class:`ModChecker`: ``ModChecker(db, settings).analyze(raw, ctx)`` -> ``StageReport``;
* :func:`match_names` / :class:`NameHit`: reusable red-name matcher for one text,
  :func:`match_jar` / :class:`JarNameHit`: a jar's file name, metadata name and mod id together;
* :class:`ModCache`: cross-scan cache and moderator overrides;
* :func:`get_hash_db` / :class:`HashDB`: the Fluddy MD5 database.

Module layout: ``names`` (name table + matcher), ``rules`` (package
signatures, popular mods, severity tables, ruleset version), ``hashdb``,
``modrinth``, ``cache``, ``spec``, ``checker``.
"""

from .cache import ModCache, Override
from .checker import ModChecker
from .hashdb import HashDB, get_hash_db
from .names import BANNED_UTILITY, CHEAT_CLIENT, NAME_RULES, REVIEW, JarNameHit, NameHit, NameRule, match_jar, match_names
from .rules import RULESET_VERSION
from .spec import build_mod_scan_spec

__all__ = [
    "BANNED_UTILITY",
    "CHEAT_CLIENT",
    "NAME_RULES",
    "RULESET_VERSION",
    "REVIEW",
    "HashDB",
    "JarNameHit",
    "ModCache",
    "ModChecker",
    "NameHit",
    "NameRule",
    "Override",
    "build_mod_scan_spec",
    "get_hash_db",
    "match_jar",
    "match_names",
]
